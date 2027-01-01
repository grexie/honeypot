/**
 * Honeypot — End-to-End Encryption for `/connect/XXXXX-XXXXX-XXXXX` Recipient Responses
 *
 * Uses WebCrypto ECDH (P-256) + HKDF-SHA256 + AES-256-GCM:
 * - Requester holds a persistent P-256 keypair (`contactInboxKey`) inside their Passkey-encrypted `VaultPayload`.
 * - Only `publicJwk` (`{ kty: "EC", crv: "P-256", x, y }`) is published on `/connect/<token>`.
 * - When a recipient approves selected items, their browser generates an ephemeral P-256 keypair,
 *   computes `ECDH(ephemeralPriv, requesterPub)`, derives a 256-bit AES-GCM key via
 *   `HKDF-SHA256(sharedSecret, salt = UTF-8("honeypot:connect:salt:v1"), info = UTF-8("honeypot:connect:v1:" + token))`,
 *   and encrypts the approved items JSON with a fresh 96-bit CSPRNG IV and AAD = `UTF-8(token)`.
 * - Honeypot server stores ONLY opaque ciphertext — never plaintext recipient addresses!
 */

import { fromBase64Url, toBase64Url, type VaultContactInboxKey } from "./passkey";

const te = new TextEncoder();
const td = new TextDecoder();

const HKDF_SALT = te.encode("honeypot:connect:salt:v1");
const HKDF_INFO_PREFIX = "honeypot:connect:v1:";

export interface ConnectEncryptedEnvelope {
  v: 1;
  alg: "ECDH-P256-HKDF-SHA256-AES256GCM";
  epk: {
    kty: "EC";
    crv: "P-256";
    x: string;
    y: string;
  };
  iv: string;
  ct: string;
}

export interface ConnectApprovedAddressItem {
  id: string;
  kind: "evm" | "fortitude_native" | "fortitude_tag40";
  chainId?: number;
  chainName?: string;
  contract?: string;
  tokenSymbol?: string;
  label?: string;
  amount?: string;
  /** EVM `0x...` address (when `kind === "evm"`). */
  address?: string;
  /** Fortitude `forts3:...` address (when `kind === "fortitude_native"`). */
  forts3?: string;
  /** Fortitude `ft1...` Base36 `tag40` (when `kind === "fortitude_tag40"`). */
  tag40?: string;
  tag40Hex?: string;
}

export interface ConnectDecryptedPayload {
  v: 1;
  token: string;
  responderLabel?: string;
  approvedAt: number;
  items: ConnectApprovedAddressItem[];
}

function getSubtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is required for end-to-end contact encryption.");
  }
  return c.subtle;
}

export function sanitizePublicP256Jwk(jwk: JsonWebKey): {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
} {
  if (
    !jwk ||
    jwk.kty !== "EC" ||
    jwk.crv !== "P-256" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string" ||
    !jwk.x ||
    !jwk.y
  ) {
    throw new Error("Invalid EC P-256 public JWK.");
  }
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
  };
}

export async function generateContactInboxKeypair(): Promise<VaultContactInboxKey> {
  const subtle = getSubtle();
  const kp = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const rawPub = await subtle.exportKey("jwk", kp.publicKey);
  const rawPriv = await subtle.exportKey("jwk", kp.privateKey);
  return {
    kty: "EC",
    crv: "P-256",
    publicJwk: sanitizePublicP256Jwk(rawPub),
    privateJwk: {
      kty: "EC",
      crv: "P-256",
      x: rawPriv.x,
      y: rawPriv.y,
      d: rawPriv.d,
    },
    createdAt: Date.now(),
  };
}

async function deriveAesKeyFromEcdh(
  privateKey: CryptoKey,
  peerPublicJwk: JsonWebKey,
  token: string,
  usage: "encrypt" | "decrypt"
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const cleanPeer = sanitizePublicP256Jwk(peerPublicJwk);
  const peerKey = await subtle.importKey(
    "jwk",
    cleanPeer,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: peerKey },
    privateKey,
    256
  );
  const hkdfBase = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: te.encode(`${HKDF_INFO_PREFIX}${token}`),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}

/**
 * Encrypts a recipient's approved address selection directly to the requester's P-256 public JWK.
 */
export async function encryptConnectResponse(
  requesterPublicJwk: JsonWebKey,
  payload: ConnectDecryptedPayload,
  token: string
): Promise<ConnectEncryptedEnvelope> {
  const subtle = getSubtle();
  const cleanToken = token.trim();
  if (!cleanToken) throw new Error("Connect token is required for E2E encryption.");

  const eph = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const epk = sanitizePublicP256Jwk(await subtle.exportKey("jwk", eph.publicKey));
  const aesKey = await deriveAesKeyFromEcdh(eph.privateKey, requesterPublicJwk, cleanToken, "encrypt");

  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const plaintext = te.encode(JSON.stringify(payload));
  const ctBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: te.encode(cleanToken),
    },
    aesKey,
    plaintext
  );

  return {
    v: 1,
    alg: "ECDH-P256-HKDF-SHA256-AES256GCM",
    epk,
    iv: toBase64Url(iv),
    ct: toBase64Url(new Uint8Array(ctBuf)),
  };
}

/**
 * Decrypts a recipient's E2E-encrypted connect response using the requester's Passkey-vault private JWK.
 */
export async function decryptConnectResponse(
  requesterPrivateJwk: JsonWebKey,
  envelope: ConnectEncryptedEnvelope,
  token: string
): Promise<ConnectDecryptedPayload> {
  const subtle = getSubtle();
  const cleanToken = token.trim();
  if (
    !envelope ||
    envelope.v !== 1 ||
    envelope.alg !== "ECDH-P256-HKDF-SHA256-AES256GCM" ||
    !envelope.epk ||
    typeof envelope.iv !== "string" ||
    typeof envelope.ct !== "string"
  ) {
    throw new Error("Invalid E2E encrypted connect response envelope.");
  }
  const privKey = await subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: requesterPrivateJwk.x,
      y: requesterPrivateJwk.y,
      d: requesterPrivateJwk.d,
    },
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
  const aesKey = await deriveAesKeyFromEcdh(privKey, envelope.epk, cleanToken, "decrypt");
  const iv = fromBase64Url(envelope.iv);
  const ct = fromBase64Url(envelope.ct);
  if (iv.length !== 12) {
    throw new Error("Invalid AES-GCM IV length.");
  }
  const ptBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(iv),
      additionalData: te.encode(cleanToken),
    },
    aesKey,
    new Uint8Array(ct)
  );
  const parsed = JSON.parse(td.decode(ptBuf)) as ConnectDecryptedPayload;
  if (!parsed || parsed.v !== 1 || !Array.isArray(parsed.items)) {
    throw new Error("Decrypted connect response payload is malformed.");
  }
  if (parsed.token && parsed.token !== cleanToken) {
    throw new Error("Decrypted connect payload token mismatch.");
  }
  return parsed;
}
