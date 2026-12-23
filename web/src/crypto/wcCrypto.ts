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
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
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
  return bytesToHex(new Uint8Array(bits));
}

export function generateX25519Keypair(): X25519Keypair {
  const priv = x25519.utils.randomPrivateKey();
  const pub = x25519.getPublicKey(priv);
  return {
    privateKeyHex: bytesToHex(priv),
    publicKeyHex: bytesToHex(pub),
  };
}

export async function deriveSessionKeyHex(
  myPrivateKeyHex: string,
  peerPublicKeyHex: string
): Promise<{ sessionKeyHex: string; sessionTopic: string; safetyCode: string }> {
  const shared = x25519.getSharedSecret(
    hexToBytes(myPrivateKeyHex),
    hexToBytes(peerPublicKeyHex)
  );
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    shared.buffer as ArrayBuffer,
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
  const sessionKey = new Uint8Array(bits);
  const sessionKeyHex = bytesToHex(sessionKey);
  const sessionTopic = bytesToHex(sha256(sessionKey));
  const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
  const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
  return { sessionKeyHex, sessionTopic, safetyCode };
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
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const plaintext = te.encode(JSON.stringify(payload));
  const additionalData = toAadBytes(aad);
  const algo: AesGcmParams = additionalData
    ? { name: "AES-GCM", iv, additionalData: additionalData.buffer as ArrayBuffer }
    : { name: "AES-GCM", iv };
  const ct = await crypto.subtle.encrypt(algo, cryptoKey, plaintext);
  const combined = new Uint8Array(1 + 12 + ct.byteLength);
  combined[0] = 0x01; // Envelope version 1 (AES-256-GCM E2E)
  combined.set(iv, 1);
  combined.set(new Uint8Array(ct), 13);
  return toBase64Url(combined);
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
  const iv = raw.slice(1, 13);
  const ct = raw.slice(13);
  const keyBytes = hexToBytes(keyHex);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const additionalData = toAadBytes(aad);
  const algo: AesGcmParams = additionalData
    ? {
        name: "AES-GCM",
        iv: iv.buffer as ArrayBuffer,
        additionalData: additionalData.buffer as ArrayBuffer,
      }
    : { name: "AES-GCM", iv: iv.buffer as ArrayBuffer };
  const pt = await crypto.subtle.decrypt(algo, cryptoKey, ct.buffer as ArrayBuffer);
  return JSON.parse(td.decode(pt)) as T;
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
  const [topic, verStr = "2"] = topicAndVer.split("@");
  const params = new URLSearchParams(queryStr);
  const symKey = params.get("symKey") ?? "";
  if (!topic || symKey.length !== 64) {
    throw new Error("Invalid WalletConnect v2 URI (expected 64-hex symKey)");
  }
  return {
    topic,
    version: Number(verStr) || 2,
    symKey,
    relayProtocol: params.get("relay-protocol") ?? "irn",
    relayData: params.get("relay-data") ?? undefined,
  };
}
