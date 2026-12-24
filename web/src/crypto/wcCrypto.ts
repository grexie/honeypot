/**
 * Honeypot — End-to-End Encrypted WalletConnect v2 Cryptography
 *
 * Implements X25519 ECDH key agreement + HKDF-SHA256 + AES-256-GCM authenticated encryption:
 * - Pairing URI: `wc:<topic>@2?relay-protocol=irn&symKey=<64-hex>&relay-data=honeypot`
 * - Topic is SHA-256(symKey) (32-byte hex), so the relay only sees opaque topics + ciphertexts.
 * - During session handshake, dApp and Wallet exchange ephemeral X25519 public keys inside the
 *   symKey-encrypted proposal/settlement, deriving an independent per-session symmetric key
 *   (`sessionKey = HKDF-SHA256(X25519(myPriv, peerPub))`) and a human-verifiable 6-char E2E
 *   safety fingerprint badge!
 */

import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "./bip";
import { fromBase64Url, toBase64Url } from "./passkey";

const te = new TextEncoder();
const td = new TextDecoder();

export interface X25519Keypair {
  privateKeyHex: string;
  publicKeyHex: string;
}

export function generateSymKeyHex(): string {
  const key = new Uint8Array(32);
  crypto.getRandomValues(key);
  return bytesToHex(key);
}

export function generateCsprngId(prefix: string, byteLen = 12): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return `${prefix}_${bytesToHex(buf)}`;
}

export function deriveTopicFromKeyHex(symKeyHex: string): string {
  return bytesToHex(sha256(hexToBytes(symKeyHex)));
}

export async function deriveRelayAuthHex(keyHex: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  let outBytes: Uint8Array | null = null;
  try {
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      "HKDF",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: te.encode("honeypot:wc:relay-auth:v1"),
      },
      hkdfKey,
      256
    );
    outBytes = new Uint8Array(bits);
    return bytesToHex(outBytes);
  } finally {
    keyBytes.fill(0);
    if (outBytes) outBytes.fill(0);
  }
}

export function generateX25519Keypair(): X25519Keypair {
  const priv = x25519.utils.randomPrivateKey();
  const pub = x25519.getPublicKey(priv);
  try {
    return {
      privateKeyHex: bytesToHex(priv),
      publicKeyHex: bytesToHex(pub),
    };
  } finally {
    priv.fill(0);
  }
}

export async function deriveSessionKeyHex(
  myPrivateKeyHex: string,
  peerPublicKeyHex: string
): Promise<{ sessionKeyHex: string; sessionTopic: string; safetyCode: string }> {
  if (!/^[0-9a-fA-F]{64}$/.test(peerPublicKeyHex)) {
    throw new Error("Invalid peer X25519 public key (expected 64 hex characters)");
  }
  const privBytes = hexToBytes(myPrivateKeyHex);
  const peerPubBytes = hexToBytes(peerPublicKeyHex);
  let shared: Uint8Array | null = null;
  let sessionKey: Uint8Array | null = null;
  try {
    shared = x25519.getSharedSecret(privBytes, peerPubBytes);
    let nonzero = 0;
    for (let i = 0; i < shared.length; i++) nonzero |= shared[i];
    if (nonzero === 0) {
      throw new Error("Rejected low-order X25519 peer public key");
    }
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      shared as BufferSource,
      "HKDF",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: te.encode("honeypot:wc:e2e:v2"),
      },
      hkdfKey,
      256
    );
    sessionKey = new Uint8Array(bits);
    const sessionKeyHex = bytesToHex(sessionKey);
    const sessionTopic = bytesToHex(sha256(sessionKey));
    const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
    const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
    return { sessionKeyHex, sessionTopic, safetyCode };
  } finally {
    privBytes.fill(0);
    if (shared) shared.fill(0);
    if (sessionKey) sessionKey.fill(0);
  }
}

function toAadBytes(aad?: string | Uint8Array): Uint8Array | undefined {
  if (aad === undefined) return undefined;
  return typeof aad === "string" ? te.encode(aad) : aad;
}

export async function e2eEncrypt(
  keyHex: string,
  payload: unknown,
  aad?: string | Uint8Array
): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plaintext = te.encode(JSON.stringify(payload));
  try {
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    const additionalData = toAadBytes(aad);
    const algo: AesGcmParams = additionalData
      ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: additionalData as BufferSource }
      : { name: "AES-GCM", iv: iv as BufferSource };
    const ct = await crypto.subtle.encrypt(algo, cryptoKey, plaintext as BufferSource);
    const combined = new Uint8Array(1 + 12 + ct.byteLength);
    combined[0] = 0x01; // Envelope version 1 (AES-256-GCM E2E)
    combined.set(iv, 1);
    combined.set(new Uint8Array(ct), 13);
    return toBase64Url(combined);
  } finally {
    keyBytes.fill(0);
    plaintext.fill(0);
  }
}

export async function e2eDecrypt<T = any>(
  keyHex: string,
  ciphertextB64: string,
  aad?: string | Uint8Array
): Promise<T> {
  const raw = fromBase64Url(ciphertextB64);
  if (raw.length < 14 || raw[0] !== 0x01) {
    throw new Error("Invalid E2E envelope");
  }
  const iv = raw.subarray(1, 13);
  const ct = raw.subarray(13);
  const keyBytes = hexToBytes(keyHex);
  let ptBytes: Uint8Array | null = null;
  try {
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const additionalData = toAadBytes(aad);
    const algo: AesGcmParams = additionalData
      ? {
          name: "AES-GCM",
          iv: iv as BufferSource,
          additionalData: additionalData as BufferSource,
        }
      : { name: "AES-GCM", iv: iv as BufferSource };
    const pt = await crypto.subtle.decrypt(algo, cryptoKey, ct as BufferSource);
    ptBytes = new Uint8Array(pt);
    return JSON.parse(td.decode(ptBytes)) as T;
  } finally {
    keyBytes.fill(0);
    if (ptBytes) ptBytes.fill(0);
  }
}

export interface ParsedWcUri {
  topic: string;
  version: number;
  symKey: string;
  relayProtocol: string;
  relayData?: string;
}

export function buildWcUri(symKeyHex: string): string {
  const topic = deriveTopicFromKeyHex(symKeyHex);
  return `wc:${topic}@2?relay-protocol=irn&symKey=${symKeyHex}&relay-data=honeypot`;
}

export function parseWcUri(rawUri: string): ParsedWcUri {
  let uri = rawUri.trim();
  // Support full Honeypot deep link: fragment `#wc=...` (preferred, keeps pairing secret out of HTTP URLs)
  // or legacy query `?wc=...` / `?uri=...`.
  if (uri.startsWith("http://") || uri.startsWith("https://")) {
    const parsed = new URL(uri);
    const rawHash = parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash;
    const hashParams = new URLSearchParams(rawHash);
    let param: string | null = null;
    if (rawHash.startsWith("wc=") || rawHash.startsWith("uri=")) {
      const idx = rawHash.indexOf("=");
      param = rawHash.slice(idx + 1);
    } else {
      param = hashParams.get("wc") || hashParams.get("uri");
    }
    if (!param) {
      param = parsed.searchParams.get("wc") || parsed.searchParams.get("uri");
    }
    if (!param) throw new Error("URL does not contain a WalletConnect #wc= or ?wc= URI");
    if (param.startsWith("wc:")) {
      uri = param;
    } else {
      try {
        uri = decodeURIComponent(param);
      } catch {
        uri = param;
      }
    }
  }
  if (!uri.startsWith("wc:")) {
    throw new Error("WalletConnect URI must start with wc:");
  }
  const withoutScheme = uri.slice(3);
  const [topicAndVer, queryStr = ""] = withoutScheme.split("?");
  const atParts = topicAndVer.split("@");
  if (atParts.length !== 2 || atParts[1] !== "2") {
    throw new Error("Invalid WalletConnect v2 URI (expected @2 protocol version)");
  }
  const [topic, verStr] = atParts;
  const params = new URLSearchParams(queryStr);
  const symKeyRaw = params.get("symKey") ?? "";
  if (!/^[0-9a-fA-F]{64}$/.test(symKeyRaw)) {
    throw new Error("Invalid WalletConnect v2 URI (expected strict 64-hex symKey)");
  }
  const symKey = symKeyRaw.toLowerCase();
  const topicNorm = topic.toLowerCase();
  if (!/^[0-9a-fA-F]{64}$/.test(topicNorm)) {
    throw new Error("Invalid WalletConnect v2 URI (expected strict 64-hex topic)");
  }
  const expectedTopic = deriveTopicFromKeyHex(symKey);
  if (topicNorm !== expectedTopic) {
    throw new Error("Invalid WalletConnect v2 URI (topic does not match SHA-256(symKey))");
  }
  return {
    topic: topicNorm,
    version: Number(verStr) || 2,
    symKey,
    relayProtocol: params.get("relay-protocol") ?? "irn",
    relayData: params.get("relay-data") ?? undefined,
  };
}
