/**
 * Honeypot — Origin-Isolated Wallet View Oracle & Contract Write Bridge Service
 *
 * Implements the `fortitude-wallet-bridge-v1` protocol for Fortscan (`https://fortscan.grexie.com`):
 * 1. Read-Only View Oracle (`viewing_dk` ONLY — zero `spend_sk` access, strict 64-note cap,
 *    bounded TTL, blinding & shared_secret stripped & zeroized in RAM).
 * 2. Per-Tx Confirmed Contract Write Bridge (dry-run simulation + explicit user confirmation
 *    click inside Honeypot before `spend_sk` proves `FTKOAL01` locally).
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import { decodeU256Le, type FortitudeAccount } from "../crypto/fortitude";
import type { NetworkConfig } from "./networks";
import { syncFrc34AccountState, tryOpenFrc34NoteEnvelopes } from "./frc34";

export const FORTSCAN_BRIDGE_PROTOCOL = "fortitude-wallet-bridge-v1" as const;
export const DEFAULT_VIEW_TTL_SECONDS = 1800; // 30 minutes
export const MAX_VIEW_TTL_SECONDS = 14400; // 4 hours hard ceiling
export const MAX_NOTES_PER_DECRYPT_REQUEST = 64;

const PROD_ALLOWED_ORACLE_ORIGINS = [
  "https://fortscan.grexie.com",
  "https://fortscan.solid.grexie.com",
] as const;

const te = new TextEncoder();
const td = new TextDecoder();

// Bit-for-bit domain separators from `fort-crypto/src/privacy.rs` & `libfortitude`
const ETAG_DOMAIN = te.encode("fort:etag:v1:");
const ENC_KEY_DOMAIN = te.encode("fort:enc:v1:");
const MAC_DOMAIN = te.encode("fort:mac:v1:");
const FIXED_NOTE_PLAINTEXT_LEN = 16 + 32 + 32 + 64; // 144 bytes

export interface EncryptedNoteWire {
  outputIndex: number;
  kemCiphertextHex: string;
  ephemeralTagHex: string;
  ciphertextHex: string;
  macHex: string;
  commitmentHex?: string;
}

export interface DecryptedNoteView {
  outputIndex: number;
  matched: boolean;
  valueBaseUnits?: string;
  assetIdHex?: string;
  memoUtf8?: string;
  direction?: "in" | "change" | "self";
  leafIndex?: number;
}

export interface DecryptedContractActivityView {
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  totalBalanceBaseUnits?: string;
  tokenIdsHex?: string[];
  matchedNotesCount: number;
  items: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    direction: "in" | "out" | "self";
    valueBaseUnits?: string;
    tokenIdHex?: string;
    spent?: boolean;
  }>;
}

export interface AuditReceiptBundle {
  version: "fort-audit-receipt-v1";
  chainId: number;
  txHash: string;
  blockHeight: number;
  commitmentHex: string;
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string;
  merklePath: {
    leafIndex: number;
    rootHex: string;
    siblingsHex: string[];
  };
}

export interface ViewSessionGrant {
  sessionId: string;
  chainId: number;
  walletLabel: string;
  expiresAtMs: number;
  maxNotesPerRequest: number;
  capabilities: ["decrypt_notes", "decrypt_contract_activity", "export_audit_receipt"];
}

export interface WriteSessionGrant {
  writeSessionId: string;
  chainId: number;
  walletLabel: string;
  callerTagByContract?: Record<string, string>;
}

export interface WriteCallRequest {
  writeSessionId: string;
  contractAddress: string;
  methodSignature: string;
  selectorHex: string;
  calldataHex: string;
  attachedFortBaseUnits?: string;
  l2CircuitId?: string;
  privateWitnessHint?: Record<string, string>;
}

export interface WriteCallReceipt {
  txHash: string;
  submittedHeight: number;
  status: "submitted" | "finalized";
}

export interface WalletBridgeRequest {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  method: string;
  params: any;
}

export interface WalletBridgeResponse<T = unknown> {
  protocol: typeof FORTSCAN_BRIDGE_PROTOCOL;
  id: string;
  ok: boolean;
  result?: T;
  error?: { code: string; message: string };
}

export function getAllowedOracleOrigins(): string[] {
  const allowed: string[] = [...PROD_ALLOWED_ORACLE_ORIGINS];
  if (
    typeof window !== "undefined" &&
    (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1")
  ) {
    allowed.push("http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080");
  }
  return allowed;
}

export function resolveAllowedParentOrigin(search: string): string | null {
  try {
    const params = new URLSearchParams(search);
    const raw = (params.get("origin") || "").trim();
    if (!raw) return null;
    const u = new URL(raw);
    const normalized = u.origin;
    return getAllowedOracleOrigins().includes(normalized) ? normalized : null;
  } catch {
    return null;
  }
}

export function randomSessionId(prefix: string): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return `${prefix}_${bytesToHex(bytes)}`;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function decodeU128Le(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function decodeMemoUtf8(memoBytes: Uint8Array): string {
  let end = memoBytes.length;
  while (end > 0 && memoBytes[end - 1] === 0) end--;
  if (end === 0) return "";
  try {
    return td.decode(memoBytes.subarray(0, end)).replace(/\0/g, "").slice(0, 256);
  } catch {
    return "";
  }
}

function cleanHex(s: string): string {
  return s.trim().replace(/^0x/i, "").toLowerCase();
}

/**
 * Pure read-only note trial-decryption using ONLY `viewingDk` (ML-KEM-768 decapsulation).
 * NEVER accesses `spendKey`. Strips and zeroizes `sharedSecret` and `blinding` before returning.
 */
export function decryptShieldedNoteViewingOnly(
  viewingDk: Uint8Array,
  note: EncryptedNoteWire
): DecryptedNoteView {
  let sharedSecret: Uint8Array | null = null;
  let etagInput: Uint8Array | null = null;
  let macInput: Uint8Array | null = null;
  let ksInput: Uint8Array | null = null;
  let ks: Uint8Array | null = null;
  let pt: Uint8Array | null = null;

  try {
    const kemCt = hexToBytes(cleanHex(note.kemCiphertextHex));
    const epTag = hexToBytes(cleanHex(note.ephemeralTagHex));
    const ct = hexToBytes(cleanHex(note.ciphertextHex));
    const mac = hexToBytes(cleanHex(note.macHex));

    if (
      kemCt.length !== 1088 ||
      epTag.length !== 4 ||
      ct.length !== FIXED_NOTE_PLAINTEXT_LEN ||
      mac.length !== 32
    ) {
      return { outputIndex: note.outputIndex, matched: false };
    }

    sharedSecret = ml_kem768.decapsulate(kemCt, viewingDk);

    etagInput = concatBytes(ETAG_DOMAIN, sharedSecret);
    const expectedEtag = sha3_256(etagInput).subarray(0, 4);
    if (!constantTimeEqual(expectedEtag, epTag)) {
      return { outputIndex: note.outputIndex, matched: false };
    }

    macInput = concatBytes(MAC_DOMAIN, sharedSecret, kemCt, ct);
    const expectedMac = sha3_256(macInput);
    if (!constantTimeEqual(expectedMac, mac)) {
      return { outputIndex: note.outputIndex, matched: false };
    }

    ksInput = concatBytes(ENC_KEY_DOMAIN, sharedSecret);
    ks = shake256(ksInput, { dkLen: FIXED_NOTE_PLAINTEXT_LEN });
    pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) {
      pt[i] = ct[i] ^ ks[i];
    }

    const value = decodeU128Le(pt.subarray(0, 16));
    const assetIdHex = bytesToHex(pt.subarray(16, 48));
    // Bytes 48..80 are `blinding` — intentionally NEVER copied or returned in display oracle!
    const memoUtf8 = decodeMemoUtf8(pt.subarray(80, 144));

    const out: DecryptedNoteView = {
      outputIndex: note.outputIndex,
      matched: true,
      valueBaseUnits: value.toString(),
      assetIdHex,
      direction: "in",
    };
    if (memoUtf8) out.memoUtf8 = memoUtf8;
    return out;
  } catch {
    return { outputIndex: note.outputIndex, matched: false };
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (etagInput) etagInput.fill(0);
    if (macInput) macInput.fill(0);
    if (ksInput) ksInput.fill(0);
    if (ks) ks.fill(0);
    if (pt) pt.fill(0);
  }
}

/**
 * Single-note audit opening (called ONLY after explicit user click in Honeypot's
 * Audit Receipt confirmation modal). Reveals only that one note's `blindingHex`;
 * `viewingDk` and `spendKey` remain isolated inside Honeypot.
 */
export function decryptSingleNoteForAudit(
  viewingDk: Uint8Array,
  note: EncryptedNoteWire
): {
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string;
} | null {
  let sharedSecret: Uint8Array | null = null;
  let ks: Uint8Array | null = null;
  let pt: Uint8Array | null = null;
  try {
    const kemCt = hexToBytes(cleanHex(note.kemCiphertextHex));
    const epTag = hexToBytes(cleanHex(note.ephemeralTagHex));
    const ct = hexToBytes(cleanHex(note.ciphertextHex));
    const mac = hexToBytes(cleanHex(note.macHex));
    if (
      kemCt.length !== 1088 ||
      epTag.length !== 4 ||
      ct.length !== FIXED_NOTE_PLAINTEXT_LEN ||
      mac.length !== 32
    ) {
      return null;
    }
    sharedSecret = ml_kem768.decapsulate(kemCt, viewingDk);
    const expectedEtag = sha3_256(concatBytes(ETAG_DOMAIN, sharedSecret)).subarray(0, 4);
    if (!constantTimeEqual(expectedEtag, epTag)) return null;
    const expectedMac = sha3_256(concatBytes(MAC_DOMAIN, sharedSecret, kemCt, ct));
    if (!constantTimeEqual(expectedMac, mac)) return null;

    ks = shake256(concatBytes(ENC_KEY_DOMAIN, sharedSecret), { dkLen: FIXED_NOTE_PLAINTEXT_LEN });
    pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) pt[i] = ct[i] ^ ks[i];

    return {
      valueBaseUnits: decodeU128Le(pt.subarray(0, 16)).toString(),
      assetIdHex: bytesToHex(pt.subarray(16, 48)),
      blindingHex: bytesToHex(pt.subarray(48, 80)),
      memoUtf8: decodeMemoUtf8(pt.subarray(80, 144)),
    };
  } catch {
    return null;
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (ks) ks.fill(0);
    if (pt) pt.fill(0);
  }
}

/**
 * Decrypts shielded FRC-34 / FIP-114 Level 2 contract activity locally using `viewingDk`.
 */
export async function decryptShieldedContractActivity(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  logs: Array<{
    txHash: string;
    blockHeight: number;
    logIndex: number;
    eventName?: string;
    dataHex: string;
  }>;
}): Promise<DecryptedContractActivityView> {
  const items: DecryptedContractActivityView["items"] = [];
  let totalBalanceBaseUnits: string | undefined;
  let matchedNotesCount = 0;

  if (args.standard === "FRC-34") {
    try {
      const state = await syncFrc34AccountState(args.network, args.contractAddress, args.account);
      totalBalanceBaseUnits = state.totalBalance.toString();
      matchedNotesCount = state.ownedNotes.length;
    } catch {
      // Fallback to direct log envelope trial decryption below
    }
  }

  for (const log of args.logs.slice(0, MAX_NOTES_PER_DECRYPT_REQUEST)) {
    try {
      const raw = hexToBytes(cleanHex(log.dataHex));
      // Search for `F34\x01` envelope magic inside log data
      for (let off = 0; off + 1268 <= raw.length; off++) {
        if (
          raw[off] === 0x46 &&
          raw[off + 1] === 0x33 &&
          raw[off + 2] === 0x34 &&
          raw[off + 3] === 0x01
        ) {
          const opened = tryOpenFrc34NoteEnvelopes(args.account.viewingDk, raw.subarray(off));
          for (const n of opened) {
            items.push({
              txHash: cleanHex(log.txHash),
              blockHeight: log.blockHeight,
              logIndex: log.logIndex,
              direction: "in",
              valueBaseUnits: n.value.toString(),
            });
          }
          break;
        }
      }
    } catch {
      // ignore malformed log data
    }
  }

  if (matchedNotesCount === 0 && items.length > 0) {
    matchedNotesCount = items.length;
    let sum = 0n;
    for (const it of items) {
      if (it.valueBaseUnits) sum += BigInt(it.valueBaseUnits);
    }
    totalBalanceBaseUnits = sum.toString();
  }

  const res: DecryptedContractActivityView = {
    contractAddress: args.contractAddress,
    standard: args.standard,
    matchedNotesCount,
    items,
  };
  if (totalBalanceBaseUnits !== undefined) {
    res.totalBalanceBaseUnits = totalBalanceBaseUnits;
  }
  return res;
}

/** Dry-run contract call simulation via Honeypot's `/api/fortitude` proxy before user signs. */
export async function simulateFortitudeWriteCall(args: {
  network: NetworkConfig;
  contractAddress: string;
  calldataHex: string;
  callerTagHex: string;
}): Promise<{ ok: boolean; outputHex?: string; error?: string }> {
  try {
    const res = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        rpcUrl: args.network.rpcUrl,
        path: "/call",
        method: "POST",
        body: {
          to: args.contractAddress,
          caller_tag_hex: cleanHex(args.callerTagHex),
          data_hex: cleanHex(args.calldataHex),
        },
      }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      return {
        ok: false,
        error: data?.error || `Simulation HTTP ${res.status}`,
      };
    }
    if (data?.status && data.status !== "Success" && data.status !== "ok") {
      return {
        ok: false,
        error: data?.error || `Contract reverted (${data.status})`,
      };
    }
    const raw = data?.output_hex ?? data?.return_data;
    const outputHex =
      typeof raw === "string"
        ? cleanHex(raw)
        : Array.isArray(raw)
          ? bytesToHex(Uint8Array.from(raw))
          : "";
    return { ok: true, outputHex };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Simulation unreachable" };
  }
}

export function formatFortUnits(baseUnits: bigint, maxFrac = 6): string {
  const neg = baseUnits < 0n;
  const abs = neg ? -baseUnits : baseUnits;
  const whole = abs / 1_000_000_000_000_000_000n;
  const frac = (abs % 1_000_000_000_000_000_000n)
    .toString()
    .padStart(18, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole.toLocaleString()}${frac ? `.${frac}` : ""}`;
}

export { decodeU256Le };
