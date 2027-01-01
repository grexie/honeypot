/**
 * Honeypot — End-to-End Encrypted WalletConnect v2 Cryptography
 *
 * Implements Hybrid X25519 + ML-KEM-1024 (FIPS 203) key agreement + HKDF-SHA256 + AES-256-GCM:
 * - Pairing URI: `wc:<topic>@2?relay-protocol=irn&symKey=<64-hex>&relay-data=honeypot`
 * - Topic is SHA-256(symKey) (32-byte hex), so the relay only sees opaque topics + ciphertexts.
 * - During session handshake, dApp and Wallet exchange ephemeral X25519 + ML-KEM-1024 keys inside
 *   the symKey-encrypted proposal/settlement, deriving transcript-bound, domain-separated post-quantum
 *   hybrid session keys (`honeypot:wc:e2e:pq-v4:{enc,topic,auth}`) and a human-verifiable E2E safety badge.
 */

import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { bytesToHex, hexToBytes } from "./bip";
import { fromBase64Url, toBase64Url } from "./passkey";

const te = new TextEncoder();
const td = new TextDecoder();

export type WcE2eSuite = "x25519-mlkem1024";
export type WcE2eKeySep = "hkdf-v4" | "legacy-pq-v3";

export interface WcHandshakeTranscript {
  pairingTopic?: string;
  proposalId?: string;
  proposerX25519PubHex: string;
  proposerMlKemEkHex: string;
  responderX25519PubHex: string;
  mlKemCiphertextHex: string;
}

export interface X25519Keypair {
  privateKeyHex: string;
  publicKeyHex: string;
}

export interface MlKem1024Keypair {
  publicKeyHex: string;
  secretKeyHex: string;
}

export function generateMlKem1024Keypair(): MlKem1024Keypair {
  const kp = ml_kem1024.keygen();
  try {
    return {
      publicKeyHex: bytesToHex(kp.publicKey),
      secretKeyHex: bytesToHex(kp.secretKey),
    };
  } finally {
    kp.secretKey.fill(0);
  }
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

function buildTranscriptSalt(t: WcHandshakeTranscript, keySep: WcE2eKeySep = "hkdf-v4"): Uint8Array {
  const canonical = [
    keySep === "hkdf-v4" ? "honeypot:wc:e2e:pq-v4-salt:v1" : "honeypot:wc:e2e:pq-v3-salt:v1",
    (t.pairingTopic ?? "").trim().toLowerCase(),
    (t.proposalId ?? "").trim(),
    t.proposerX25519PubHex.trim().replace(/^0x/i, "").toLowerCase(),
    t.proposerMlKemEkHex.trim().replace(/^0x/i, "").toLowerCase(),
    t.responderX25519PubHex.trim().replace(/^0x/i, "").toLowerCase(),
    t.mlKemCiphertextHex.trim().replace(/^0x/i, "").toLowerCase(),
  ].join("\n");
  return sha256(te.encode(canonical));
}

async function deriveSeparatedSessionMaterial(
  combinedIkm: Uint8Array,
  salt: Uint8Array,
  keySep: WcE2eKeySep
): Promise<{ sessionKeyHex: string; sessionTopic: string; sessionAuthHex: string }> {
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    combinedIkm as BufferSource,
    "HKDF",
    false,
    ["deriveBits"]
  );
  if (keySep === "hkdf-v4") {
    let encBytes: Uint8Array | null = null;
    let topicBytes: Uint8Array | null = null;
    let authBytes: Uint8Array | null = null;
    try {
      const [encBits, topicBits, authBits] = await Promise.all([
        crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: salt as BufferSource,
            info: te.encode("honeypot:wc:e2e:pq-v4:enc"),
          },
          hkdfKey,
          256
        ),
        crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: salt as BufferSource,
            info: te.encode("honeypot:wc:e2e:pq-v4:topic"),
          },
          hkdfKey,
          256
        ),
        crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: salt as BufferSource,
            info: te.encode("honeypot:wc:e2e:pq-v4:auth"),
          },
          hkdfKey,
          256
        ),
      ]);
      encBytes = new Uint8Array(encBits);
      topicBytes = new Uint8Array(topicBits);
      authBytes = new Uint8Array(authBits);
      return {
        sessionKeyHex: bytesToHex(encBytes),
        sessionTopic: bytesToHex(topicBytes),
        sessionAuthHex: bytesToHex(authBytes),
      };
    } finally {
      if (encBytes) encBytes.fill(0);
      if (topicBytes) topicBytes.fill(0);
      if (authBytes) authBytes.fill(0);
    }
  }
  let sessionKey: Uint8Array | null = null;
  try {
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: salt as BufferSource,
        info: te.encode("honeypot:wc:e2e:pq-v3"),
      },
      hkdfKey,
      256
    );
    sessionKey = new Uint8Array(bits);
    const sessionKeyHex = bytesToHex(sessionKey);
    const sessionTopic = bytesToHex(sha256(sessionKey));
    const sessionAuthHex = await deriveRelayAuthHex(sessionKeyHex);
    return { sessionKeyHex, sessionTopic, sessionAuthHex };
  } finally {
    if (sessionKey) sessionKey.fill(0);
  }
}

/**
 * Post-quantum Hybrid X25519 + ML-KEM-1024 WalletConnect session key derivation (Wallet responder side — `PQ-008`, `WALLET-005`, `WALLET-016`).
 * Combines X25519 ECDH shared secret with ML-KEM-1024 encapsulation against the dApp's `proposerMlKemEk`,
 * binding full handshake transcript keys into the HKDF salt and deriving strictly separated keys for
 * AES-GCM encryption, public relay topic, and relay authentication (`hkdf-v4`).
 */
export async function deriveHybridSessionKeyAsWallet(
  myX25519PrivateKeyHex: string,
  peerX25519PublicKeyHex: string,
  peerMlKemEkHex: string,
  transcriptMeta?: { pairingTopic?: string; proposalId?: string; keySep?: WcE2eKeySep }
): Promise<{
  sessionKeyHex: string;
  sessionTopic: string;
  sessionAuthHex: string;
  safetyCode: string;
  mlKemCiphertextHex: string;
  e2eSuite: WcE2eSuite;
  e2eKeySep: WcE2eKeySep;
}> {
  if (!/^[0-9a-fA-F]{64}$/.test(peerX25519PublicKeyHex)) {
    throw new Error("Invalid peer X25519 public key (expected 64 hex characters)");
  }
  const cleanEk = peerMlKemEkHex.trim().replace(/^0x/i, "");
  if (cleanEk.length !== 1568 * 2 || !/^[0-9a-fA-F]+$/.test(cleanEk)) {
    throw new Error("Invalid peer ML-KEM-1024 encapsulation key (expected 1568 bytes hex)");
  }
  const keySep: WcE2eKeySep = transcriptMeta?.keySep ?? "hkdf-v4";
  const privBytes = hexToBytes(myX25519PrivateKeyHex);
  const peerPubBytes = hexToBytes(peerX25519PublicKeyHex);
  const ekBytes = hexToBytes(cleanEk);
  let xShared: Uint8Array | null = null;
  let kemShared: Uint8Array | null = null;
  let combinedIkm: Uint8Array | null = null;
  try {
    const myPubHex = bytesToHex(x25519.getPublicKey(privBytes));
    xShared = x25519.getSharedSecret(privBytes, peerPubBytes);
    let nonzero = 0;
    for (let i = 0; i < xShared.length; i++) nonzero |= xShared[i];
    if (nonzero === 0) {
      throw new Error("Rejected low-order X25519 peer public key");
    }
    const encap = ml_kem1024.encapsulate(ekBytes);
    kemShared = encap.sharedSecret;
    const mlKemCiphertextHex = bytesToHex(encap.cipherText);
    combinedIkm = new Uint8Array(xShared.length + kemShared.length);
    combinedIkm.set(xShared, 0);
    combinedIkm.set(kemShared, xShared.length);

    const salt = buildTranscriptSalt(
      {
        pairingTopic: transcriptMeta?.pairingTopic,
        proposalId: transcriptMeta?.proposalId,
        proposerX25519PubHex: peerX25519PublicKeyHex,
        proposerMlKemEkHex: cleanEk,
        responderX25519PubHex: myPubHex,
        mlKemCiphertextHex,
      },
      keySep
    );

    const { sessionKeyHex, sessionTopic, sessionAuthHex } = await deriveSeparatedSessionMaterial(
      combinedIkm,
      salt,
      keySep
    );
    const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
    const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
    return {
      sessionKeyHex,
      sessionTopic,
      sessionAuthHex,
      safetyCode,
      mlKemCiphertextHex,
      e2eSuite: "x25519-mlkem1024",
      e2eKeySep: keySep,
    };
  } finally {
    privBytes.fill(0);
    if (xShared) xShared.fill(0);
    if (kemShared) kemShared.fill(0);
    if (combinedIkm) combinedIkm.fill(0);
  }
}

/**
 * Post-quantum Hybrid X25519 + ML-KEM-1024 WalletConnect session key derivation (dApp proposer side — `PQ-008`, `WALLET-005`, `WALLET-016`).
 */
export async function deriveHybridSessionKeyAsDapp(
  myX25519PrivateKeyHex: string,
  peerX25519PublicKeyHex: string,
  myMlKemSecretKeyHex: string,
  mlKemCiphertextHex: string,
  myMlKemEkHex = "",
  transcriptMeta?: { pairingTopic?: string; proposalId?: string; keySep?: WcE2eKeySep }
): Promise<{
  sessionKeyHex: string;
  sessionTopic: string;
  sessionAuthHex: string;
  safetyCode: string;
  e2eSuite: WcE2eSuite;
  e2eKeySep: WcE2eKeySep;
}> {
  if (!/^[0-9a-fA-F]{64}$/.test(peerX25519PublicKeyHex)) {
    throw new Error("Invalid peer X25519 public key (expected 64 hex characters)");
  }
  const cleanCt = mlKemCiphertextHex.trim().replace(/^0x/i, "");
  if (cleanCt.length !== 1568 * 2 || !/^[0-9a-fA-F]+$/.test(cleanCt)) {
    throw new Error("Invalid ML-KEM-1024 ciphertext (expected 1568 bytes hex)");
  }
  const keySep: WcE2eKeySep = transcriptMeta?.keySep ?? "hkdf-v4";
  const privBytes = hexToBytes(myX25519PrivateKeyHex);
  const peerPubBytes = hexToBytes(peerX25519PublicKeyHex);
  const dkBytes = hexToBytes(myMlKemSecretKeyHex);
  const ctBytes = hexToBytes(cleanCt);
  let xShared: Uint8Array | null = null;
  let kemShared: Uint8Array | null = null;
  let combinedIkm: Uint8Array | null = null;
  try {
    const myPubHex = bytesToHex(x25519.getPublicKey(privBytes));
    xShared = x25519.getSharedSecret(privBytes, peerPubBytes);
    let nonzero = 0;
    for (let i = 0; i < xShared.length; i++) nonzero |= xShared[i];
    if (nonzero === 0) {
      throw new Error("Rejected low-order X25519 peer public key");
    }
    kemShared = ml_kem1024.decapsulate(ctBytes, dkBytes);
    combinedIkm = new Uint8Array(xShared.length + kemShared.length);
    combinedIkm.set(xShared, 0);
    combinedIkm.set(kemShared, xShared.length);

    const salt = buildTranscriptSalt(
      {
        pairingTopic: transcriptMeta?.pairingTopic,
        proposalId: transcriptMeta?.proposalId,
        proposerX25519PubHex: myPubHex,
        proposerMlKemEkHex: myMlKemEkHex,
        responderX25519PubHex: peerX25519PublicKeyHex,
        mlKemCiphertextHex: cleanCt,
      },
      keySep
    );

    const { sessionKeyHex, sessionTopic, sessionAuthHex } = await deriveSeparatedSessionMaterial(
      combinedIkm,
      salt,
      keySep
    );
    const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
    const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
    return {
      sessionKeyHex,
      sessionTopic,
      sessionAuthHex,
      safetyCode,
      e2eSuite: "x25519-mlkem1024",
      e2eKeySep: keySep,
    };
  } finally {
    privBytes.fill(0);
    dkBytes.fill(0);
    if (xShared) xShared.fill(0);
    if (kemShared) kemShared.fill(0);
    if (combinedIkm) combinedIkm.fill(0);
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
