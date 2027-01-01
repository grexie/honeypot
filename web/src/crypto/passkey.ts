/**
 * Honeypot — WebAuthn PRF Passkey Initialisation & Zero-Knowledge Vault Encryption
 *
 * Security model (Post-Quantum Symmetric PRF Critical Path):
 * - Passkey creation/assertion evaluates W3C WebAuthn `prf` extension with frozen domain salt
 *   `honeypot:webauthn:prf:v1`. Honeypot NEVER relies on the classical WebAuthn ECDSA/RSA
 *   assertion signature for vault decryption or authorization — the authenticator computes
 *   hardware-bound HMAC-SHA-256 over the PRF salt, keeping the entire vault-key critical path
 *   purely symmetric (~128-bit post-quantum security after Grover).
 * - The 32-byte hardware-bound PRF output is expanded via WebCrypto HKDF-SHA256 into:
 *     1) AES-256-GCM encryption key (`honeypot:vault:enc:v1`) for encrypting the 24-word seed
 *        phrase, legacy 12-word phrases, accounts, custom tokens, and activity log.
 *     2) Cloud write-auth token (`honeypot:cloud:auth:v1`) whose SHA-256 hash authorizes
 *        updates/deletes in `solid:db` without ever revealing the encryption key to the server.
 * - `pubKeyCredParams` lists COSE ML-DSA-65 (`-49`), ML-DSA-87 (`-50`), and ML-DSA-44 (`-48`)
 *   ahead of ES256 (`-7`) and RS256 (`-257`) so new passkeys automatically adopt post-quantum
 *   WebAuthn attestation/assertion signatures as platform authenticators add ML-DSA support.
 * - Zero plaintext seed words or private keys EVER leave the browser.
 * - If a user loses their passkey, they restore from their 24-word (or 12-word) seed phrase
 *   and immediately bind a fresh Passkey to re-encrypt their cloud vault.
 */

import { argon2id } from "@noble/hashes/argon2";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "./bip";

const te = new TextEncoder();
const td = new TextDecoder();

const PRF_SALT_V1 = te.encode("honeypot:webauthn:prf:v1");
const HKDF_ENC_INFO = te.encode("honeypot:vault:enc:v1");
const HKDF_AUTH_INFO = te.encode("honeypot:cloud:auth:v1");
const SESSION_WRAP_INFO = te.encode("honeypot:session:wrap:v1");
const PASSPHRASE_ENC_INFO = te.encode("honeypot:vault:passphrase:enc:v2");
const PASSPHRASE_AUTH_INFO = te.encode("honeypot:vault:passphrase:auth:v2");
const PASSPHRASE_ARGON2_ENC_INFO = te.encode("honeypot:vault:passphrase:enc:v3");
const PASSPHRASE_ARGON2_AUTH_INFO = te.encode("honeypot:vault:passphrase:auth:v3");
const PBKDF2_ITERATIONS = 210_000;
export const MIN_NEW_PASSPHRASE_LEN = 12;
export const DEFAULT_ARGON2_PARAMS = { t: 2, m: 19_456, p: 1 } as const; // OWASP 2024 Argon2id (19 MiB, t=2, p=1)

export interface EncryptedVaultEnvelope {
  version: 1 | 2;
  scheme:
    | "webauthn-prf-aes256gcm"
    | "passphrase-pbkdf2-aes256gcm"
    | "passphrase-pbkdf2-hkdf-aes256gcm"
    | "passphrase-argon2id-hkdf-aes256gcm";
  encoding?: "gzip" | "padded-v1";
  kdfParams?: { t: number; m: number; p: number };
  vaultId?: string;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
}

export interface WrappedSessionSecrets {
  version: 1 | 2;
  ivB64: string;
  ciphertextB64: string;
}

export interface SessionSecretsPlaintext {
  /** Ephemeral in-session copy of decrypted vault payload (`WALLET-005` — never stores permanent `prfSecretB64` / `passphrase` in sessionStorage). */
  ephemeralPayload?: VaultPayload;
  /** Last known cloud/local vault revision timestamp matching `ephemeralPayload` for stale-tab detection. */
  serverUpdatedAt?: number;
  prfSecretB64?: string;
  passphrase?: string;
  passphraseSaltB64?: string;
  passphraseScheme?: EncryptedVaultEnvelope["scheme"];
  passphraseKdfParams?: EncryptedVaultEnvelope["kdfParams"];
  authToken: string;
  authHash: string;
}

export interface AddressRequestItem {
  id: string;
  kind: "evm" | "fortitude_native" | "fortitude_tag40";
  chainId?: number;
  chainName?: string;
  contract?: string;
  tokenSymbol?: string;
  label?: string;
  amount?: string;
}

export interface VaultContactFortitudeTag {
  chainId: number;
  contract: string;
  symbol?: string;
  label?: string;
  tag40: string;
  collectedAt: number;
}

export interface VaultContact {
  id: string;
  name: string;
  email?: string;
  social?: {
    x?: string;
    telegram?: string;
    note?: string;
  };
  evmAddress?: string;
  fortitudeForts3?: string;
  fortitudeTags: VaultContactFortitudeTag[];
  /** Contact lifecycle status: `pending` until first address is received, then `active` (or `rejected` if declined with no addresses). */
  status?: "pending" | "active" | "rejected";
  createdAt: number;
  updatedAt: number;
}

export interface VaultContactInboxKey {
  kty: "EC";
  crv: "P-256";
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
  createdAt: number;
}

export interface PendingAddressRequest {
  token: string;
  contactId?: string;
  contactName: string;
  recipientEmail?: string;
  channel: "email" | "social" | "link";
  note?: string;
  items: AddressRequestItem[];
  createdAt: number;
  expiresAt: number;
  status: "pending" | "approved" | "rejected" | "expired";
  respondedAt?: number;
}

export interface VerifiedEmailRecord {
  email: string;
  verifiedAt: number;
  displayName?: string;
}

export interface PendingEmailVerificationRecord {
  email: string;
  displayName?: string;
  requestedAt: number;
  expiresAt: number;
}

export interface VaultPayload {
  version: 1;
  createdAt: number;
  updatedAt: number;
  /** Primary 24-word BIP-39 seed phrase (or 12-word before upgrade). */
  mnemonic: string;
  wordCount: 12 | 24;
  /** Optional imported legacy 12-word seed phrases kept after upgrading to 24-word so user can sweep balances. */
  legacyMnemonics: {
    id: string;
    label: string;
    mnemonic: string;
    importedAt: number;
    upgradedTo24At?: number;
    accountIndices: number[];
  }[];
  /** Primary BIP-44 accounts derived from `mnemonic`. */
  accounts: {
    index: number;
    label: string;
    source: "primary24" | "legacy12";
    legacyId?: string;
    customEvmPath?: string;
  }[];
  /** Standalone imported EVM or Fortitude private key accounts. */
  importedKeys?: {
    id: string;
    label: string;
    kind: "evm" | "fortitude";
    privateKeyHex: string;
    importedAt: number;
  }[];
  /** Additional imported 12-word or 24-word BIP-39 seed phrase wallets. */
  importedWallets?: {
    id: string;
    label: string;
    mnemonic: string;
    wordCount: 12 | 24;
    importedAt: number;
    accountIndices: number[];
  }[];
  activeAccountId: string;
  activeChainKey: string;
  showTestnets: boolean;
  /** Optional inactivity auto-lock duration in minutes (default 15, min 1, max 60). */
  autoLockMinutes?: number;
  /** Optional single-chain EVM fee cap overrides persisted after explicit warning + Passkey confirmation (`H2` / `P1-5`). */
  evmFeeCapOverrides?: Record<
    number,
    {
      chainId: number;
      maxFeePerGasWei: string;
      maxPriorityFeePerGasWei: string;
      maxTotalFeeWei: string;
      updatedAt: number;
    }
  >;
  /** Per-vault opt-in flag indicating MCP public directory sync is authorized for THIS vault (`WALLET-015`). */
  mcpLinked?: boolean;
  /** Explicit per-account opt-in list for MCP directory sync (`PRIVACY-004`, defaults to active account only). */
  mcpSharedAccountIds?: string[];
  /** Explicit user opt-in toggle to sync non-secret contacts + public inbox key to MCP profile. */
  mcpShareContacts?: boolean;
  /** Passkey-encrypted Address Book contacts (never stored plaintext on server). */
  contacts?: VaultContact[];
  /** Persistent ECDH P-256 keypair inside encrypted vault for E2E-encrypted `/connect/...` replies. */
  contactInboxKey?: VaultContactInboxKey;
  /** Outgoing `/connect/XXXXX-XXXXX-XXXXX` address requests tracked locally in encrypted vault. */
  pendingAddressRequests?: PendingAddressRequest[];
  /** User's primary/default verified email address (verified via `noreply@grexie.com`) stored in encrypted vault. */
  verifiedEmail?: VerifiedEmailRecord;
  /** Additional verified sender emails stored in encrypted vault so the user can choose which sender to use. */
  verifiedEmails?: VerifiedEmailRecord[];
  /** Pending email verification started from this vault (encrypted in vault, never plaintext on server). */
  pendingEmailVerification?: PendingEmailVerificationRecord;
  customTokens: {
    chainKey: string;
    address: string;
    symbol: string;
    name: string;
    decimals: number;
    kind: "erc20" | "frc20" | "frc34";
    iconUrl?: string;
  }[];
  customNetworks: {
    key: string;
    name: string;
    chainId: number;
    symbol: string;
    rpcUrl: string;
    explorerUrl: string;
    isTestnet: boolean;
    kind: "evm" | "fortitude";
  }[];
  /** Optional passphrase verifier required before revealing or copying the seed phrase. */
  revealPassphrase?: {
    scheme: "pbkdf2-sha256-v1" | "argon2id-v1";
    saltB64: string;
    hashB64: string;
    iterations: number;
    kdfParams?: { t: number; m: number; p: number };
    updatedAt: number;
  };
  /** Persisted wallet-held shielded claim descriptors (B2: recoverable even if dApp storage is cleared). */
  savedClaims?: {
    id: string;
    chainId: number;
    genesisHash?: string;
    accountId: string;
    contractAddress: string;
    /** FortSwap v0.8.7 sender contract/pool that opened the claim (`fromPool` for Vault, `fromContract` for FRC-34 escrow). */
    fromContract?: string;
    kind: "vault" | "frc34";
    origin?: string;
    sessionTopic?: string;
    claimLabel: string;
    scopedLabel: string;
    domainSepHex: string;
    claimNonceHex: string;
    claimCommitmentHex: string;
    createdAt: number;
    redeemedTxHash?: string;
  }[];
  /** Resumable multi-step FortSwap Vault claim exits (B3: survives mid-step failures & reloads). */
  pendingVaultExits?: {
    id: string;
    chainId: number;
    genesisHash?: string;
    accountId: string;
    vaultAddress: string;
    /** FortSwap v0.8.7 pool/router address that opened the Vault claim (`fromPool`). */
    fromPool?: string;
    origin?: string;
    sessionTopic?: string;
    claimLabel: string;
    scopedLabel: string;
    claimCommitmentHex: string;
    claimNonceHex: string;
    assetAddress?: string;
    amountBaseUnits?: string;
    step: "claim_to_note" | "withdraw" | "claim_from_escrow" | "done";
    claimToNoteTxHash?: string;
    withdrawTxHash?: string;
    tokenClaimLabel?: string;
    tokenClaimNonceHex?: string;
    tokenClaimCommitmentHex?: string;
    settleTxHash?: string;
    updatedAt: number;
  }[];
  activity: {
    id: string;
    ts: number;
    chainKey: string;
    chainName: string;
    type: "send" | "swap" | "bridge" | "faucet" | "approve" | "sign" | "wc";
    summary: string;
    amount: string;
    symbol: string;
    to?: string;
    from: string;
    txHash?: string;
    status: "pending" | "confirmed" | "failed";
  }[];
}

export interface PasskeyAuthResult {
  credentialId: string;
  prfSecret: Uint8Array | null;
  prfSupported: boolean;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(str: string): Uint8Array {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator.credentials?.create === "function"
  );
}

/**
 * Registers a brand-new hardware Passkey with WebAuthn PRF enabled.
 * `passkeyName` is stored ONLY locally inside the user's device authenticator / passkey manager
 * so they can identify the passkey by a human name — it is NEVER transmitted to any server.
 */
export async function createPasskeyWithPrf(passkeyName = "Honeypot Wallet"): Promise<PasskeyAuthResult> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }
  const rpId = window.location.hostname;
  const challenge = new Uint8Array(32);
  const userId = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  crypto.getRandomValues(userId);
  const humanLabel = passkeyName.trim() || "Honeypot Wallet";

  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: "Honeypot" },
        user: {
          id: userId,
          name: humanLabel,
          displayName: humanLabel,
        },
        challenge,
        // Prefer IETF COSE post-quantum ML-DSA algorithms (FIPS 204: -49 ML-DSA-65, -50 ML-DSA-87,
        // -48 ML-DSA-44) when supported by platform authenticators, falling back cleanly to ES256 /
        // RS256. Note: vault security relies strictly on the symmetric HMAC-SHA-256 PRF output, not
        // on the WebAuthn signature algorithm.
        pubKeyCredParams: [
          { type: "public-key", alg: -49 }, // ML-DSA-65 (FIPS 204)
          { type: "public-key", alg: -50 }, // ML-DSA-87 (FIPS 204)
          { type: "public-key", alg: -48 }, // ML-DSA-44 (FIPS 204)
          { type: "public-key", alg: -7 },  // ES256 fallback
          { type: "public-key", alg: -257 }, // RS256 fallback
        ],
        authenticatorSelection: {
          residentKey: "required",
          requireResidentKey: true,
          userVerification: "required",
        },
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: PRF_SALT_V1 },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch (err: any) {
    console.error("[honeypot:passkey] createPasskey failed", {
      code: err?.name || "WEBAUTHN_CREATE_ERROR",
      status: 0,
      reason: err?.message || "WebAuthn create failed",
    });
    throw err;
  }

  if (!cred) throw new Error("Passkey registration was cancelled.");
  const credentialId = toBase64Url(new Uint8Array(cred.rawId));
  const ext = (cred.getClientExtensionResults?.() ?? {}) as any;
  const prfFirst: ArrayBuffer | undefined = ext?.prf?.results?.first;
  const prfSupported = Boolean(ext?.prf?.enabled || prfFirst);

  return {
    credentialId,
    prfSecret: prfFirst ? new Uint8Array(prfFirst) : null,
    prfSupported,
  };
}

/**
 * Authenticates an existing Passkey (discoverable or by credentialId) and evaluates WebAuthn PRF.
 */
export async function authenticateWithPasskey(credentialId?: string): Promise<PasskeyAuthResult> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }
  const rpId = window.location.hostname;
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);

  const allowCredentials: PublicKeyCredentialDescriptor[] | undefined = credentialId
    ? [{ type: "public-key", id: fromBase64Url(credentialId) as BufferSource }]
    : undefined;

  let assertion: PublicKeyCredential | null;
  try {
    const publicKey: PublicKeyCredentialRequestOptions = {
      rpId,
      challenge,
      ...(allowCredentials ? { allowCredentials } : {}),
      userVerification: "required",
      timeout: 60_000,
      extensions: {
        prf: {
          eval: { first: PRF_SALT_V1 },
        },
      } as AuthenticationExtensionsClientInputs,
    };
    assertion = (await navigator.credentials.get({
      publicKey,
    })) as PublicKeyCredential | null;
  } catch (err: any) {
    console.error("[honeypot:passkey] authenticateWithPasskey failed", {
      code: err?.name || "WEBAUTHN_GET_ERROR",
      status: 0,
      reason: err?.message || "WebAuthn get failed",
    });
    throw err;
  }

  if (!assertion) throw new Error("Passkey authentication was cancelled.");
  const resolvedId = toBase64Url(new Uint8Array(assertion.rawId));
  const ext = (assertion.getClientExtensionResults?.() ?? {}) as any;
  const prfFirst: ArrayBuffer | undefined = ext?.prf?.results?.first;

  return {
    credentialId: resolvedId,
    prfSecret: prfFirst ? new Uint8Array(prfFirst) : null,
    prfSupported: Boolean(prfFirst),
  };
}

async function deriveAesKeyFromPrf(prfSecret: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    prfSecret as BufferSource,
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as BufferSource,
      info: HKDF_ENC_INFO,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function deriveLegacyAesKeyFromPassphrase(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const passBytes = te.encode(passphrase);
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      passBytes as BufferSource,
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: salt as BufferSource,
        iterations: PBKDF2_ITERATIONS,
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    passBytes.fill(0);
  }
}

/**
 * Derives per-vault PBKDF2-SHA256 (210k iterations) master key, then expands with HKDF-SHA256
 * using distinct domain separation for AES-256-GCM encryption vs cloud write-auth token.
 */
export async function derivePassphraseVaultKeys(
  passphrase: string,
  salt: Uint8Array
): Promise<{ encKey: CryptoKey; authToken: string; authHash: string }> {
  const passBytes = te.encode(passphrase);
  let masterBits: Uint8Array | null = null;
  let authArr: Uint8Array | null = null;
  try {
    const pbkdf2Key = await crypto.subtle.importKey(
      "raw",
      passBytes as BufferSource,
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    masterBits = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: salt as BufferSource,
          iterations: PBKDF2_ITERATIONS,
        },
        pbkdf2Key,
        256
      )
    );
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      masterBits as BufferSource,
      "HKDF",
      false,
      ["deriveKey", "deriveBits"]
    );
    const [encKey, authBits] = await Promise.all([
      crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: PASSPHRASE_ENC_INFO,
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      ),
      crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: PASSPHRASE_AUTH_INFO,
        },
        hkdfKey,
        256
      ),
    ]);
    authArr = new Uint8Array(authBits);
    const authToken = bytesToHex(authArr);
    const authHash = bytesToHex(sha256(te.encode(authToken)));
    return { encKey, authToken, authHash };
  } finally {
    passBytes.fill(0);
    if (masterBits) masterBits.fill(0);
    if (authArr) authArr.fill(0);
  }
}

export function clampArgon2Params(
  params?: { t?: number; m?: number; p?: number }
): { t: number; m: number; p: number } {
  return {
    t: Math.max(2, Math.min(8, Math.floor(params?.t || DEFAULT_ARGON2_PARAMS.t))),
    m: Math.max(16_384, Math.min(131_072, Math.floor(params?.m || DEFAULT_ARGON2_PARAMS.m))),
    p: Math.max(1, Math.min(4, Math.floor(params?.p || DEFAULT_ARGON2_PARAMS.p))),
  };
}

export function buildVaultEnvelopeAad(meta: {
  version: number;
  scheme: EncryptedVaultEnvelope["scheme"];
  encoding?: EncryptedVaultEnvelope["encoding"];
  kdfParams?: { t: number; m: number; p: number };
  vaultId?: string;
  saltB64: string;
}): Uint8Array {
  const canonical = JSON.stringify({
    version: meta.version,
    scheme: meta.scheme,
    encoding: meta.encoding ?? null,
    kdfParams: meta.kdfParams
      ? {
          t: Math.floor(meta.kdfParams.t),
          m: Math.floor(meta.kdfParams.m),
          p: Math.floor(meta.kdfParams.p),
        }
      : null,
    vaultId: meta.vaultId ?? null,
    saltB64: meta.saltB64,
  });
  return te.encode(canonical);
}

/**
 * Derives per-vault Argon2id (memory-hard) master key, then expands with HKDF-SHA256
 * using distinct domain separation for AES-256-GCM encryption vs cloud write-auth token (`WALLET-018`, `Grok WALLET-005`).
 */
export async function derivePassphraseVaultKeysV3(
  passphrase: string,
  salt: Uint8Array,
  params: { t: number; m: number; p: number } = DEFAULT_ARGON2_PARAMS
): Promise<{ encKey: CryptoKey; authToken: string; authHash: string }> {
  const { t, m, p } = clampArgon2Params(params);
  const passBytes = te.encode(passphrase);
  let masterBits: Uint8Array | null = null;
  let authArr: Uint8Array | null = null;
  try {
    masterBits = argon2id(passBytes, salt, { t, m, p, dkLen: 32 });
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      masterBits as BufferSource,
      "HKDF",
      false,
      ["deriveKey", "deriveBits"]
    );
    const [encKey, authBits] = await Promise.all([
      crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: PASSPHRASE_ARGON2_ENC_INFO,
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      ),
      crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: PASSPHRASE_ARGON2_AUTH_INFO,
        },
        hkdfKey,
        256
      ),
    ]);
    authArr = new Uint8Array(authBits);
    const authToken = bytesToHex(authArr);
    const authHash = bytesToHex(sha256(te.encode(authToken)));
    return { encKey, authToken, authHash };
  } finally {
    passBytes.fill(0);
    if (masterBits) masterBits.fill(0);
    if (authArr) authArr.fill(0);
  }
}

export async function derivePassphraseCloudAuth(
  passphrase: string,
  saltB64: string,
  scheme: EncryptedVaultEnvelope["scheme"] = "passphrase-argon2id-hkdf-aes256gcm",
  kdfParams?: EncryptedVaultEnvelope["kdfParams"]
): Promise<{ authToken: string; authHash: string }> {
  const salt = fromBase64Url(saltB64);
  const { authToken, authHash } =
    scheme === "passphrase-argon2id-hkdf-aes256gcm"
      ? await derivePassphraseVaultKeysV3(passphrase, salt, kdfParams ?? DEFAULT_ARGON2_PARAMS)
      : await derivePassphraseVaultKeys(passphrase, salt);
  return { authToken, authHash };
}

/**
 * Derives a deterministic cloud write-auth token + SHA-256 authHash from the PRF secret (or passphrase).
 * The server verifies SHA-256(authToken) == stored.authHash but NEVER learns the AES encryption key.
 */
export async function deriveCloudAuth(
  secretBytes: Uint8Array
): Promise<{ authToken: string; authHash: string }> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    secretBytes as BufferSource,
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: PRF_SALT_V1,
      info: HKDF_AUTH_INFO,
    },
    baseKey,
    256
  );
  const authArr = new Uint8Array(bits);
  try {
    const authToken = bytesToHex(authArr);
    const authHash = bytesToHex(sha256(te.encode(authToken)));
    return { authToken, authHash };
  } finally {
    authArr.fill(0);
  }
}

async function readTransformStream(
  input: Uint8Array,
  stream: TransformStream<Uint8Array, Uint8Array>
): Promise<Uint8Array> {
  const writer = stream.writable.getWriter();
  const writePromise = writer.write(input).then(() => writer.close());
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await writePromise;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
      c.fill(0);
    }
    return out;
  } finally {
    for (const c of chunks) c.fill(0);
  }
}

/**
 * Pads UTF-8 JSON plaintext with trailing ASCII spaces (0x20) to fixed power-of-two / 2 KiB
 * buckets before AES-GCM encryption, eliminating CRIME-style gzip compression length side channels
 * when untrusted dApp labels/origins share the encrypted vault with seed phrases (`WALLET-018`).
 */
export function padPlaintextToBucket(pt: Uint8Array): Uint8Array {
  let bucket = 2048;
  while (bucket < pt.byteLength) {
    bucket *= 2;
  }
  const padded = new Uint8Array(bucket);
  padded.set(pt, 0);
  padded.fill(0x20, pt.byteLength);
  return padded;
}

async function decodeDecryptedPayload(
  ptBytes: Uint8Array,
  encoding?: "gzip" | "padded-v1"
): Promise<VaultPayload> {
  if (encoding === "gzip") {
    // Legacy backward-compatibility for pre-v0.8.7 gzip envelopes
    if (typeof DecompressionStream !== "function") {
      throw new Error("This browser does not support gzip DecompressionStream needed to unlock this vault.");
    }
    const raw = await readTransformStream(
      ptBytes,
      new DecompressionStream("gzip") as unknown as TransformStream<Uint8Array, Uint8Array>
    );
    try {
      return JSON.parse(td.decode(raw)) as VaultPayload;
    } finally {
      raw.fill(0);
    }
  }
  return JSON.parse(td.decode(ptBytes)) as VaultPayload;
}

export async function encryptVaultWithPrf(
  payload: VaultPayload,
  prfSecret: Uint8Array,
  opts?: { vaultId?: string }
): Promise<EncryptedVaultEnvelope> {
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const saltB64 = toBase64Url(salt);
  const key = await deriveAesKeyFromPrf(prfSecret, salt);
  const pt = te.encode(JSON.stringify(payload));
  const padded = padPlaintextToBucket(pt);
  const aad = buildVaultEnvelopeAad({
    version: 2,
    scheme: "webauthn-prf-aes256gcm",
    encoding: "padded-v1",
    ...(opts?.vaultId ? { vaultId: opts.vaultId } : {}),
    saltB64,
  });
  try {
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
      key,
      padded as BufferSource
    );
    return {
      version: 2,
      scheme: "webauthn-prf-aes256gcm",
      encoding: "padded-v1",
      ...(opts?.vaultId ? { vaultId: opts.vaultId } : {}),
      saltB64,
      ivB64: toBase64Url(iv),
      ciphertextB64: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    pt.fill(0);
    padded.fill(0);
  }
}

export async function decryptVaultWithPrf(
  envelope: EncryptedVaultEnvelope,
  prfSecret: Uint8Array
): Promise<VaultPayload> {
  const salt = fromBase64Url(envelope.saltB64);
  const iv = fromBase64Url(envelope.ivB64);
  const ct = fromBase64Url(envelope.ciphertextB64);
  const key = await deriveAesKeyFromPrf(prfSecret, salt);
  const aad =
    envelope.version >= 2
      ? buildVaultEnvelopeAad({
          version: envelope.version,
          scheme: envelope.scheme,
          encoding: envelope.encoding,
          kdfParams: envelope.kdfParams,
          vaultId: envelope.vaultId,
          saltB64: envelope.saltB64,
        })
      : undefined;
  const ptBuf = await crypto.subtle.decrypt(
    aad
      ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource }
      : { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource
  );
  const ptBytes = new Uint8Array(ptBuf);
  try {
    return await decodeDecryptedPayload(ptBytes, envelope.encoding);
  } finally {
    ptBytes.fill(0);
  }
}

export async function encryptVaultWithPassphrase(
  payload: VaultPayload,
  passphrase: string,
  existingSaltB64?: string,
  opts?: {
    scheme?: "passphrase-argon2id-hkdf-aes256gcm" | "passphrase-pbkdf2-hkdf-aes256gcm";
    kdfParams?: { t: number; m: number; p: number };
    enforceMinLength?: boolean;
    vaultId?: string;
  }
): Promise<EncryptedVaultEnvelope> {
  const enforceMin = opts?.enforceMinLength ?? !existingSaltB64;
  if (enforceMin && passphrase.length < MIN_NEW_PASSPHRASE_LEN) {
    throw new Error(`Passphrase must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
  }
  const scheme = opts?.scheme ?? "passphrase-argon2id-hkdf-aes256gcm";
  const kdfParams =
    scheme === "passphrase-argon2id-hkdf-aes256gcm"
      ? clampArgon2Params(opts?.kdfParams)
      : undefined;
  const salt = existingSaltB64 ? fromBase64Url(existingSaltB64) : new Uint8Array(16);
  if (!existingSaltB64) {
    crypto.getRandomValues(salt);
  }
  const saltB64 = toBase64Url(salt);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const { encKey } =
    scheme === "passphrase-argon2id-hkdf-aes256gcm"
      ? await derivePassphraseVaultKeysV3(passphrase, salt, kdfParams)
      : await derivePassphraseVaultKeys(passphrase, salt);
  const pt = te.encode(JSON.stringify(payload));
  const padded = padPlaintextToBucket(pt);
  const aad = buildVaultEnvelopeAad({
    version: 2,
    scheme,
    encoding: "padded-v1",
    ...(kdfParams ? { kdfParams } : {}),
    ...(opts?.vaultId ? { vaultId: opts.vaultId } : {}),
    saltB64,
  });
  try {
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
      encKey,
      padded as BufferSource
    );
    return {
      version: 2,
      scheme,
      encoding: "padded-v1",
      ...(kdfParams ? { kdfParams } : {}),
      ...(opts?.vaultId ? { vaultId: opts.vaultId } : {}),
      saltB64,
      ivB64: toBase64Url(iv),
      ciphertextB64: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    pt.fill(0);
    padded.fill(0);
  }
}

export async function createRevealPassphraseVerifier(
  passphrase: string
): Promise<NonNullable<VaultPayload["revealPassphrase"]>> {
  if (passphrase.length < MIN_NEW_PASSPHRASE_LEN) {
    throw new Error(`Passphrase must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
  }
  const kdfParams = { ...DEFAULT_ARGON2_PARAMS };
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const passBytes = te.encode(passphrase);
  let derived: Uint8Array | null = null;
  try {
    derived = argon2id(passBytes, salt, { ...kdfParams, dkLen: 32 });
    return {
      scheme: "argon2id-v1",
      saltB64: toBase64Url(salt),
      hashB64: toBase64Url(derived),
      iterations: kdfParams.t,
      kdfParams,
      updatedAt: Date.now(),
    };
  } finally {
    passBytes.fill(0);
    if (derived) derived.fill(0);
  }
}

export async function verifyRevealPassphrase(
  passphrase: string,
  verifier: NonNullable<VaultPayload["revealPassphrase"]>
): Promise<boolean> {
  if (!passphrase) return false;
  const salt = fromBase64Url(verifier.saltB64);
  const expected = fromBase64Url(verifier.hashB64);
  const passBytes = te.encode(passphrase);
  let actual: Uint8Array | null = null;
  try {
    if (verifier.scheme === "argon2id-v1") {
      const p = clampArgon2Params(verifier.kdfParams);
      actual = argon2id(passBytes, salt, { t: p.t, m: p.m, p: p.p, dkLen: 32 });
    } else if (verifier.scheme === "pbkdf2-sha256-v1") {
      const clampedIters = Math.max(
        100_000,
        Math.min(2_000_000, Math.floor(verifier.iterations || PBKDF2_ITERATIONS))
      );
      const baseKey = await crypto.subtle.importKey(
        "raw",
        passBytes as BufferSource,
        "PBKDF2",
        false,
        ["deriveBits"]
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: salt as BufferSource,
          iterations: clampedIters,
        },
        baseKey,
        256
      );
      actual = new Uint8Array(bits);
    } else {
      return false;
    }
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) {
      diff |= actual[i] ^ expected[i];
    }
    return diff === 0;
  } finally {
    passBytes.fill(0);
    if (actual) actual.fill(0);
  }
}

export async function decryptVaultWithPassphrase(
  envelope: EncryptedVaultEnvelope,
  passphrase: string
): Promise<VaultPayload> {
  const salt = fromBase64Url(envelope.saltB64);
  const iv = fromBase64Url(envelope.ivB64);
  const ct = fromBase64Url(envelope.ciphertextB64);
  const key =
    envelope.scheme === "passphrase-argon2id-hkdf-aes256gcm"
      ? (await derivePassphraseVaultKeysV3(passphrase, salt, envelope.kdfParams)).encKey
      : envelope.scheme === "passphrase-pbkdf2-hkdf-aes256gcm"
        ? (await derivePassphraseVaultKeys(passphrase, salt)).encKey
        : await deriveLegacyAesKeyFromPassphrase(passphrase, salt);
  const aad =
    envelope.version >= 2
      ? buildVaultEnvelopeAad({
          version: envelope.version,
          scheme: envelope.scheme,
          encoding: envelope.encoding,
          kdfParams: envelope.kdfParams,
          vaultId: envelope.vaultId,
          saltB64: envelope.saltB64,
        })
      : undefined;
  const ptBuf = await crypto.subtle.decrypt(
    aad
      ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource }
      : { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource
  );
  const ptBytes = new Uint8Array(ptBuf);
  try {
    return await decodeDecryptedPayload(ptBytes, envelope.encoding);
  } finally {
    ptBytes.fill(0);
  }
}

async function deriveSessionWrapKey(
  wrapSecretHex: string,
  sessionTokenHex: string,
  sessionId: string
): Promise<CryptoKey> {
  const w = hexToBytes(wrapSecretHex);
  const t = hexToBytes(sessionTokenHex);
  const ikm = new Uint8Array(w.length + t.length);
  ikm.set(w, 0);
  ikm.set(t, w.length);
  const salt = te.encode(sessionId);
  try {
    const baseKey = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
      "deriveKey",
    ]);
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: salt as BufferSource,
        info: SESSION_WRAP_INFO,
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    w.fill(0);
    t.fill(0);
    ikm.fill(0);
  }
}

function buildSessionWrapAad(sessionId: string, vaultId?: string): Uint8Array {
  return te.encode(
    JSON.stringify({ version: 2, sessionId, vaultId: vaultId ?? null })
  );
}

/**
 * Encrypts the active unlock ephemeral session copy + cloud authToken under a split-knowledge key
 * derived from BOTH the server-held `wrapSecret` AND the tab's `sessionToken` (`WALLET-005`).
 * Never persists permanent `prfSecretB64` or `passphrase` when invoked with an ephemeral payload copy.
 */
export async function wrapSessionSecrets(
  secrets: SessionSecretsPlaintext,
  wrapSecretHex: string,
  sessionTokenHex: string,
  sessionId: string,
  vaultId?: string
): Promise<WrappedSessionSecrets> {
  const key = await deriveSessionWrapKey(wrapSecretHex, sessionTokenHex, sessionId);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = te.encode(JSON.stringify(secrets));
  const aad = buildSessionWrapAad(sessionId, vaultId);
  try {
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
      key,
      pt as BufferSource
    );
    return {
      version: 2,
      ivB64: toBase64Url(iv),
      ciphertextB64: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    pt.fill(0);
  }
}

export async function unwrapSessionSecrets(
  wrapped: WrappedSessionSecrets,
  wrapSecretHex: string,
  sessionTokenHex: string,
  sessionId: string,
  vaultId?: string
): Promise<SessionSecretsPlaintext> {
  if (!wrapped || (wrapped.version !== 1 && wrapped.version !== 2)) {
    throw new Error("Unsupported wrapped session format.");
  }
  const key = await deriveSessionWrapKey(wrapSecretHex, sessionTokenHex, sessionId);
  const iv = fromBase64Url(wrapped.ivB64);
  const ct = fromBase64Url(wrapped.ciphertextB64);
  const aad = wrapped.version >= 2 ? buildSessionWrapAad(sessionId, vaultId) : undefined;
  const ptBuf = await crypto.subtle.decrypt(
    aad
      ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource }
      : { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource
  );
  const ptBytes = new Uint8Array(ptBuf);
  try {
    const parsed = JSON.parse(td.decode(ptBytes)) as SessionSecretsPlaintext;
    if (!parsed || typeof parsed.authToken !== "string" || typeof parsed.authHash !== "string") {
      throw new Error("Corrupt wrapped session payload.");
    }
    return parsed;
  } finally {
    ptBytes.fill(0);
  }
}

export interface EncryptedExportBundleV2 {
  format: "honeypot-encrypted-private-key-v2";
  kdf: "argon2id";
  kdfParams: { t: number; m: number; p: number };
  cipher: "AES-256-GCM";
  salt: string;
  iv: string;
  ciphertext: string;
  createdAt: string;
}

export async function encryptExportBundleWithPassword(
  bundleObj: Record<string, unknown>,
  password: string
): Promise<string> {
  if (password.length < MIN_NEW_PASSPHRASE_LEN) {
    throw new Error(`Export password must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const kdfParams = clampArgon2Params(DEFAULT_ARGON2_PARAMS);
  const passBytes = te.encode(password);
  let keyBytes: Uint8Array | null = null;
  const plaintext = te.encode(JSON.stringify(bundleObj));
  try {
    keyBytes = argon2id(passBytes, salt, { ...kdfParams, dkLen: 32 });
    const aesKey = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    const saltB64 = toBase64Url(salt);
    const metaAad = te.encode(
      JSON.stringify({
        format: "honeypot-encrypted-private-key-v2",
        kdf: "argon2id",
        kdfParams,
        cipher: "AES-256-GCM",
        salt: saltB64,
      })
    );
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: metaAad as BufferSource },
        aesKey,
        plaintext as BufferSource
      )
    );
    const out: EncryptedExportBundleV2 = {
      format: "honeypot-encrypted-private-key-v2",
      kdf: "argon2id",
      kdfParams,
      cipher: "AES-256-GCM",
      salt: saltB64,
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(ct),
      createdAt: new Date().toISOString(),
    };
    return JSON.stringify(out, null, 2);
  } finally {
    passBytes.fill(0);
    if (keyBytes) keyBytes.fill(0);
    plaintext.fill(0);
  }
}

export async function decryptExportBundleWithPassword(
  jsonText: string,
  password: string
): Promise<Record<string, unknown>> {
  const parsed = JSON.parse(jsonText) as Partial<EncryptedExportBundleV2>;
  if (
    !parsed ||
    parsed.format !== "honeypot-encrypted-private-key-v2" ||
    parsed.kdf !== "argon2id" ||
    parsed.cipher !== "AES-256-GCM" ||
    typeof parsed.salt !== "string" ||
    typeof parsed.iv !== "string" ||
    typeof parsed.ciphertext !== "string"
  ) {
    throw new Error("Unsupported or malformed encrypted keystore export bundle.");
  }
  const kdfParams = clampArgon2Params(parsed.kdfParams);
  const salt = fromBase64Url(parsed.salt);
  const iv = fromBase64Url(parsed.iv);
  const ct = fromBase64Url(parsed.ciphertext);
  const passBytes = te.encode(password);
  let keyBytes: Uint8Array | null = null;
  let ptBytes: Uint8Array | null = null;
  try {
    keyBytes = argon2id(passBytes, salt, { ...kdfParams, dkLen: 32 });
    const aesKey = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const metaAad = te.encode(
      JSON.stringify({
        format: parsed.format,
        kdf: parsed.kdf,
        kdfParams: parsed.kdfParams,
        cipher: parsed.cipher,
        salt: parsed.salt,
      })
    );
    const ptBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: metaAad as BufferSource },
      aesKey,
      ct as BufferSource
    );
    ptBytes = new Uint8Array(ptBuf);
    return JSON.parse(td.decode(ptBytes)) as Record<string, unknown>;
  } finally {
    passBytes.fill(0);
    if (keyBytes) keyBytes.fill(0);
    if (ptBytes) ptBytes.fill(0);
  }
}

export interface UpgradedPassphraseUnlockResult {
  payload: VaultPayload;
  upgradedFromLegacyKdf: boolean;
  requiresPassphraseStrengthUpgrade: boolean;
  scheme: "passphrase-argon2id-hkdf-aes256gcm";
  kdfParams: { t: number; m: number; p: number };
  saltB64: string;
  authToken: string;
  authHash: string;
  previousAuthToken?: string;
  upgradedEnvelope: EncryptedVaultEnvelope;
}

/**
 * Unlocks a passphrase-encrypted vault and UNCONDITIONALLY upgrades ANY legacy PBKDF2 vault
 * (regardless of passphrase length — including 8..=11 char legacy passphrases!) to Argon2id
 * (`t=2`, `19 MiB`) before any cloud sync (`Grok WALLET-005`).
 * Sets `requiresPassphraseStrengthUpgrade = true` whenever `passphrase.length < 12` so the UI
 * presents a non-dismissible passphrase upgrade modal while already protecting the ciphertext with Argon2id.
 */
export async function unlockAndUpgradePassphraseVault(
  envelope: EncryptedVaultEnvelope,
  passphrase: string
): Promise<UpgradedPassphraseUnlockResult> {
  const payload = await decryptVaultWithPassphrase(envelope, passphrase);
  const isLegacyKdf = envelope.scheme !== "passphrase-argon2id-hkdf-aes256gcm";
  const targetScheme: "passphrase-argon2id-hkdf-aes256gcm" = "passphrase-argon2id-hkdf-aes256gcm";
  const targetKdfParams = isLegacyKdf
    ? { ...DEFAULT_ARGON2_PARAMS }
    : { ...(envelope.kdfParams ?? DEFAULT_ARGON2_PARAMS) };

  const legacyAuth = await derivePassphraseCloudAuth(
    passphrase,
    envelope.saltB64,
    envelope.scheme,
    envelope.kdfParams
  );

  if (isLegacyKdf) {
    const nextAuth = await derivePassphraseCloudAuth(
      passphrase,
      envelope.saltB64,
      targetScheme,
      targetKdfParams
    );
    const upgradedEnvelope = await encryptVaultWithPassphrase(
      payload,
      passphrase,
      envelope.saltB64,
      {
        scheme: targetScheme,
        kdfParams: targetKdfParams,
        enforceMinLength: false,
      }
    );
    return {
      payload,
      upgradedFromLegacyKdf: true,
      requiresPassphraseStrengthUpgrade: passphrase.length < MIN_NEW_PASSPHRASE_LEN,
      scheme: targetScheme,
      kdfParams: targetKdfParams,
      saltB64: envelope.saltB64,
      authToken: nextAuth.authToken,
      authHash: nextAuth.authHash,
      previousAuthToken: legacyAuth.authToken,
      upgradedEnvelope,
    };
  }

  return {
    payload,
    upgradedFromLegacyKdf: false,
    requiresPassphraseStrengthUpgrade: passphrase.length < MIN_NEW_PASSPHRASE_LEN,
    scheme: targetScheme,
    kdfParams: targetKdfParams,
    saltB64: envelope.saltB64,
    authToken: legacyAuth.authToken,
    authHash: legacyAuth.authHash,
    upgradedEnvelope: envelope,
  };
}

/**
 * Rotates a passphrase-protected vault to a strong new passphrase (`>= 12` chars) with a fresh
 * 16-byte salt and Argon2id (`t=2`, `19 MiB`) KDF (`Grok WALLET-005`).
 */
export async function rotateVaultPassphrase(
  payload: VaultPayload,
  newPassphrase: string
): Promise<{
  scheme: "passphrase-argon2id-hkdf-aes256gcm";
  kdfParams: { t: number; m: number; p: number };
  saltB64: string;
  authToken: string;
  authHash: string;
  envelope: EncryptedVaultEnvelope;
}> {
  if (newPassphrase.length < MIN_NEW_PASSPHRASE_LEN) {
    throw new Error(`New passphrase must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
  }
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const saltB64 = toBase64Url(salt);
  const scheme: "passphrase-argon2id-hkdf-aes256gcm" = "passphrase-argon2id-hkdf-aes256gcm";
  const kdfParams = { ...DEFAULT_ARGON2_PARAMS };
  const { authToken, authHash } = await derivePassphraseCloudAuth(
    newPassphrase,
    saltB64,
    scheme,
    kdfParams
  );
  const envelope = await encryptVaultWithPassphrase(payload, newPassphrase, saltB64, {
    scheme,
    kdfParams,
    enforceMinLength: true,
  });
  return { scheme, kdfParams, saltB64, authToken, authHash, envelope };
}

/**
 * Requires live hardware Passkey verification (matching the bound credentialId and PRF output;
 * fails CLOSED when credentialId is missing/empty OR when expectedPrfSecret is set and authenticator
 * omits PRF — `WALLET-011`, `Grok WALLET-006`) before any destructive, signing, payment, or reveal action.
 */
export async function confirmPasskeyAction(
  credentialId?: string,
  expectedPrfSecret?: Uint8Array
): Promise<void> {
  if (!credentialId || !credentialId.trim()) {
    throw new Error(
      "Security block: passkey confirmation requires a bound credentialId; passphrase vaults must re-verify passphrase."
    );
  }
  const boundId = credentialId.trim();
  const auth = await authenticateWithPasskey(boundId);
  try {
    if (auth.credentialId !== boundId) {
      throw new Error("Passkey credential did not match the unlocked Honeypot vault.");
    }
    if (expectedPrfSecret) {
      if (!auth.prfSecret) {
        throw new Error(
          "Passkey verification failed: authenticator did not return required WebAuthn PRF output."
        );
      }
      if (auth.prfSecret.length !== expectedPrfSecret.length) {
        throw new Error("Passkey PRF verification mismatch.");
      }
      let diff = 0;
      for (let i = 0; i < expectedPrfSecret.length; i++) {
        diff |= auth.prfSecret[i] ^ expectedPrfSecret[i];
      }
      if (diff !== 0) {
        throw new Error("Passkey verification failed: authenticator output mismatch.");
      }
    }
  } finally {
    auth.prfSecret?.fill(0);
  }
}

/**
 * Unified fail-closed destructive-action authorizer (`Grok WALLET-006`, `WALLET-011`).
 * - Locked session -> throws.
 * - Passkey vault (`credentialId` present) -> enforces `confirmPasskeyAction`.
 * - Non-passkey vault (`credentialId` absent) -> NEVER returns early; enforces passphrase re-verification
 *   via `requestPassphraseReauth` for active OR resumed passphrase sessions (`WALLET-006`), and fails
 *   closed if neither a bound passkey nor any passphrase vault verifier/binding is present.
 */
export async function authorizeDestructiveActionWithSession(params: {
  actionLabel: string;
  session: {
    vaultId?: string;
    credentialId?: string;
    prfSecret?: Uint8Array;
    passphrase?: string;
    passphraseScheme?: EncryptedVaultEnvelope["scheme"];
    authHash?: string;
    payload?: { revealPassphrase?: VaultPayload["revealPassphrase"] };
  } | null;
  confirmPasskey?: (credentialId: string, expectedPrfSecret?: Uint8Array) => Promise<void>;
  requestPassphraseReauth: (actionLabel: string) => Promise<void>;
}): Promise<void> {
  const cur = params.session;
  if (!cur) {
    throw new Error("Honeypot is locked. Unlock with your Passkey first.");
  }
  if (cur.credentialId && cur.credentialId.trim()) {
    await (params.confirmPasskey ?? confirmPasskeyAction)(
      cur.credentialId.trim(),
      cur.prfSecret
    );
    return;
  }
  const hasPassphraseBinding = Boolean(
    cur.passphrase ||
      cur.payload?.revealPassphrase ||
      (cur.passphraseScheme && cur.passphraseScheme.startsWith("passphrase-")) ||
      (cur.vaultId && cur.authHash)
  );
  if (!hasPassphraseBinding) {
    throw new Error(
      "Security block: cannot authorize destructive action without a bound passkey or vault passphrase."
    );
  }
  await params.requestPassphraseReauth(params.actionLabel);
}
