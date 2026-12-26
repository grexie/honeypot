/**
 * Honeypot — WebAuthn PRF Passkey Initialisation & Zero-Knowledge Vault Encryption
 *
 * Security model:
 * - Passkey creation/assertion evaluates W3C WebAuthn `prf` extension with frozen domain salt
 *   `honeypot:webauthn:prf:v1`.
 * - The 32-byte hardware-bound PRF output is expanded via WebCrypto HKDF-SHA256 into:
 *     1) AES-256-GCM encryption key (`honeypot:vault:enc:v1`) for encrypting the 24-word seed
 *        phrase, legacy 12-word phrases, accounts, custom tokens, and activity log.
 *     2) Cloud write-auth token (`honeypot:cloud:auth:v1`) whose SHA-256 hash authorizes
 *        updates/deletes in `solid:db` without ever revealing the encryption key to the server.
 * - Zero plaintext seed words or private keys EVER leave the browser.
 * - If a user loses their passkey, they restore from their 24-word (or 12-word) seed phrase
 *   and immediately bind a fresh Passkey to re-encrypt their cloud vault.
 */

import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "./bip";

const te = new TextEncoder();
const td = new TextDecoder();

const PRF_SALT_V1 = te.encode("honeypot:webauthn:prf:v1");
const HKDF_ENC_INFO = te.encode("honeypot:vault:enc:v1");
const HKDF_AUTH_INFO = te.encode("honeypot:cloud:auth:v1");
const PASSPHRASE_ENC_INFO = te.encode("honeypot:vault:passphrase:enc:v2");
const PASSPHRASE_AUTH_INFO = te.encode("honeypot:vault:passphrase:auth:v2");
const PBKDF2_ITERATIONS = 210_000;

export interface EncryptedVaultEnvelope {
  version: 1;
  scheme:
    | "webauthn-prf-aes256gcm"
    | "passphrase-pbkdf2-aes256gcm"
    | "passphrase-pbkdf2-hkdf-aes256gcm";
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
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
  /** Optional inactivity auto-lock duration in minutes (default 15, min 1, max 120). */
  autoLockMinutes?: number;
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
  /** Optional PBKDF2-SHA256 verifier required before revealing or copying the seed phrase. */
  revealPassphrase?: {
    scheme: "pbkdf2-sha256-v1";
    saltB64: string;
    hashB64: string;
    iterations: number;
    updatedAt: number;
  };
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

  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: "Honeypot" },
      user: {
        id: userId,
        name: humanLabel,
        displayName: humanLabel,
      },
      challenge,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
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

  const assertion = (await navigator.credentials.get({
    publicKey: {
      rpId,
      challenge,
      allowCredentials,
      userVerification: "required",
      timeout: 60_000,
      extensions: {
        prf: {
          eval: { first: PRF_SALT_V1 },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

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

export async function derivePassphraseCloudAuth(
  passphrase: string,
  saltB64: string
): Promise<{ authToken: string; authHash: string }> {
  const { authToken, authHash } = await derivePassphraseVaultKeys(
    passphrase,
    fromBase64Url(saltB64)
  );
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

export async function encryptVaultWithPrf(
  payload: VaultPayload,
  prfSecret: Uint8Array
): Promise<EncryptedVaultEnvelope> {
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await deriveAesKeyFromPrf(prfSecret, salt);
  const pt = te.encode(JSON.stringify(payload));
  try {
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, pt as BufferSource);
    return {
      version: 1,
      scheme: "webauthn-prf-aes256gcm",
      saltB64: toBase64Url(salt),
      ivB64: toBase64Url(iv),
      ciphertextB64: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    pt.fill(0);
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
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource
  );
  const ptBytes = new Uint8Array(ptBuf);
  try {
    return JSON.parse(td.decode(ptBytes)) as VaultPayload;
  } finally {
    ptBytes.fill(0);
  }
}

export async function encryptVaultWithPassphrase(
  payload: VaultPayload,
  passphrase: string,
  existingSaltB64?: string
): Promise<EncryptedVaultEnvelope> {
  const salt = existingSaltB64 ? fromBase64Url(existingSaltB64) : new Uint8Array(16);
  if (!existingSaltB64) {
    crypto.getRandomValues(salt);
  }
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const { encKey } = await derivePassphraseVaultKeys(passphrase, salt);
  const pt = te.encode(JSON.stringify(payload));
  try {
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, encKey, pt as BufferSource);
    return {
      version: 1,
      scheme: "passphrase-pbkdf2-hkdf-aes256gcm",
      saltB64: toBase64Url(salt),
      ivB64: toBase64Url(iv),
      ciphertextB64: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    pt.fill(0);
  }
}

export async function createRevealPassphraseVerifier(
  passphrase: string
): Promise<NonNullable<VaultPayload["revealPassphrase"]>> {
  if (passphrase.length < 8) {
    throw new Error("Passphrase must be at least 8 characters long.");
  }
  const iterations = 210_000;
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const passBytes = te.encode(passphrase);
  try {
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
        iterations,
      },
      baseKey,
      256
    );
    return {
      scheme: "pbkdf2-sha256-v1",
      saltB64: toBase64Url(salt),
      hashB64: toBase64Url(new Uint8Array(bits)),
      iterations,
      updatedAt: Date.now(),
    };
  } finally {
    passBytes.fill(0);
  }
}

export async function verifyRevealPassphrase(
  passphrase: string,
  verifier: NonNullable<VaultPayload["revealPassphrase"]>
): Promise<boolean> {
  if (!passphrase || verifier.scheme !== "pbkdf2-sha256-v1") return false;
  const salt = fromBase64Url(verifier.saltB64);
  const expected = fromBase64Url(verifier.hashB64);
  const passBytes = te.encode(passphrase);
  let actual: Uint8Array | null = null;
  try {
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
        iterations: verifier.iterations,
      },
      baseKey,
      256
    );
    actual = new Uint8Array(bits);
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
    envelope.scheme === "passphrase-pbkdf2-hkdf-aes256gcm"
      ? (await derivePassphraseVaultKeys(passphrase, salt)).encKey
      : await deriveLegacyAesKeyFromPassphrase(passphrase, salt);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource
  );
  const ptBytes = new Uint8Array(ptBuf);
  try {
    return JSON.parse(td.decode(ptBytes)) as VaultPayload;
  } finally {
    ptBytes.fill(0);
  }
}
