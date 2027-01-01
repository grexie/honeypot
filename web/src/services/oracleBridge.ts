/**
 * Honeypot — Origin-Isolated Wallet View Oracle & Contract Write Bridge Service
 *
 * Implements the `fortitude-wallet-bridge-v1` protocol for Fortscan (`https://fortscan.grexie.com`):
 * 1. Read-Only View Oracle (`viewing_dk` ONLY — zero `spend_sk` access, strict 64-note cap,
 *    bounded TTL, blinding & shared_secret stripped & zeroized in RAM).
 * 2. Per-Tx Confirmed Contract Write Bridge (dry-run simulation + explicit user confirmation
 *    click inside Honeypot before `spend_sk` proves `FTKOAL01` locally).
 */

import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { sha3_256, shake256 } from "@noble/hashes/sha3";
import {
  computeLocalNoteMerklePath,
  fip4Selector,
  verifyNoteMerklePath,
  zkDeriveSpendPk,
  zkDeriveStealthPkHash,
  zkNoteCommitment,
} from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  decodeU256Le,
  ensureFortZkReady,
  isValidFortAddress,
  type FortitudeAccount,
} from "../crypto/fortitude";
import type { NetworkConfig } from "./networks";
import { decodeFrc20Calldata, type DecodedFrc20Call } from "./calldataDecoders";
import { syncFrc34AccountState, tryOpenFrc34NoteEnvelopes } from "./frc34";
import { normalizeGenesisHash } from "./wcGuard";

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

// Bit-for-bit FIP-118 domain separators from `fort-crypto/src/privacy.rs` & `libfortitude`
const KEM_ALG_ML_KEM_1024 = 2;
const ML_KEM_1024_CT_LEN = 1568;
const ETAG_DOMAIN_V3 = te.encode("fort:etag:v3:");
const ENC_KEY_DOMAIN_V3 = te.encode("fort:enc:v3:");
const MAC_DOMAIN_V3 = te.encode("fort:mac:v3:");
const ETAG_DOMAIN_V4 = te.encode("fort:etag:v4:");
const ENC_KEY_DOMAIN_V4 = te.encode("fort:enc:v4:");
const MAC_DOMAIN_V4 = te.encode("fort:mac:v4:");
const FIXED_NOTE_PLAINTEXT_LEN = 16 + 32 + 32 + 64; // 144 bytes

function u64le(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

export interface EncryptedNoteWire {
  outputIndex: number;
  kemAlg?: number;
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
}

export interface WriteCallRequest {
  writeSessionId: string;
  contractAddress: string;
  chainId?: number;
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
 * Pure read-only note trial-decryption using ONLY `viewingDk` (FIP-118 ML-KEM-1024 decapsulation).
 * Supports both v3 (`fort:etag/enc/mac:v3:`) and v4 (chain-id + commitment bound) notes.
 * NEVER accesses `spendKey`. Strips and zeroizes `sharedSecret` and `blinding` before returning.
 */
export function decryptShieldedNoteViewingOnly(
  viewingDk: Uint8Array,
  note: EncryptedNoteWire,
  chainId?: number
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
    const algByte = new Uint8Array([note.kemAlg ?? KEM_ALG_ML_KEM_1024]);

    if (
      algByte[0] !== KEM_ALG_ML_KEM_1024 ||
      kemCt.length !== ML_KEM_1024_CT_LEN ||
      epTag.length !== 4 ||
      ct.length !== FIXED_NOTE_PLAINTEXT_LEN ||
      mac.length !== 32
    ) {
      return { outputIndex: note.outputIndex, matched: false };
    }

    sharedSecret = ml_kem1024.decapsulate(kemCt, viewingDk);

    let matchedV4 = false;
    if (chainId !== undefined && note.commitmentHex) {
      const cmBytes = hexToBytes(cleanHex(note.commitmentHex));
      if (cmBytes.length !== 32) {
        return { outputIndex: note.outputIndex, matched: false };
      }
      const cid = u64le(chainId);
      etagInput = concatBytes(ETAG_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt);
      const expectedEtag4 = sha3_256(etagInput).subarray(0, 4);
      if (!constantTimeEqual(expectedEtag4, epTag)) {
        // Fail closed on v4 AEAD when chainId + commitmentHex are provided (`INTERCHAIN-003`): never fall back to v3!
        return { outputIndex: note.outputIndex, matched: false };
      }
      macInput = concatBytes(MAC_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt, ct);
      const expectedMac4 = sha3_256(macInput);
      if (!constantTimeEqual(expectedMac4, mac)) {
        return { outputIndex: note.outputIndex, matched: false };
      }
      ksInput = concatBytes(ENC_KEY_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt);
      ks = shake256(ksInput, { dkLen: FIXED_NOTE_PLAINTEXT_LEN });
      matchedV4 = true;
    }

    if (!matchedV4) {
      if (etagInput) etagInput.fill(0);
      if (macInput) macInput.fill(0);
      etagInput = concatBytes(ETAG_DOMAIN_V3, algByte, sharedSecret, kemCt);
      const expectedEtag = sha3_256(etagInput).subarray(0, 4);
      if (!constantTimeEqual(expectedEtag, epTag)) {
        return { outputIndex: note.outputIndex, matched: false };
      }
      macInput = concatBytes(MAC_DOMAIN_V3, algByte, sharedSecret, kemCt, ct);
      const expectedMac = sha3_256(macInput);
      if (!constantTimeEqual(expectedMac, mac)) {
        return { outputIndex: note.outputIndex, matched: false };
      }
      ksInput = concatBytes(ENC_KEY_DOMAIN_V3, algByte, sharedSecret, kemCt);
      ks = shake256(ksInput, { dkLen: FIXED_NOTE_PLAINTEXT_LEN });
    }

    pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) {
      pt[i] = ct[i] ^ ks![i];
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
  note: EncryptedNoteWire,
  chainId?: number
): {
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string;
} | null {
  const opened = decryptSingleNoteForAuditInternal(viewingDk, note, chainId);
  if (!opened) return null;
  opened.sharedSecret.fill(0);
  return {
    valueBaseUnits: opened.valueBaseUnits,
    assetIdHex: opened.assetIdHex,
    memoUtf8: opened.memoUtf8,
    blindingHex: opened.blindingHex,
  };
}

function decryptSingleNoteForAuditInternal(
  viewingDk: Uint8Array,
  note: EncryptedNoteWire,
  chainId?: number
): {
  valueBaseUnits: string;
  assetIdHex: string;
  memoUtf8: string;
  blindingHex: string;
  sharedSecret: Uint8Array;
} | null {
  let sharedSecret: Uint8Array | null = null;
  let ks: Uint8Array | null = null;
  let pt: Uint8Array | null = null;
  let returnedShared = false;
  try {
    const kemCt = hexToBytes(cleanHex(note.kemCiphertextHex));
    const epTag = hexToBytes(cleanHex(note.ephemeralTagHex));
    const ct = hexToBytes(cleanHex(note.ciphertextHex));
    const mac = hexToBytes(cleanHex(note.macHex));
    const algByte = new Uint8Array([note.kemAlg ?? KEM_ALG_ML_KEM_1024]);
    if (
      algByte[0] !== KEM_ALG_ML_KEM_1024 ||
      kemCt.length !== ML_KEM_1024_CT_LEN ||
      epTag.length !== 4 ||
      ct.length !== FIXED_NOTE_PLAINTEXT_LEN ||
      mac.length !== 32
    ) {
      return null;
    }
    sharedSecret = ml_kem1024.decapsulate(kemCt, viewingDk);
    let matchedV4 = false;
    if (chainId !== undefined && note.commitmentHex) {
      const cmBytes = hexToBytes(cleanHex(note.commitmentHex));
      if (cmBytes.length !== 32) return null;
      const cid = u64le(chainId);
      const expectedEtag4 = sha3_256(
        concatBytes(ETAG_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt)
      ).subarray(0, 4);
      if (
        !constantTimeEqual(expectedEtag4, epTag) ||
        !constantTimeEqual(
          sha3_256(concatBytes(MAC_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt, ct)),
          mac
        )
      ) {
        // Fail closed on v4 AEAD (`INTERCHAIN-003`): never downgrade to v3 when chainId + commitment are bound!
        return null;
      }
      ks = shake256(concatBytes(ENC_KEY_DOMAIN_V4, algByte, sharedSecret, cid, cmBytes, kemCt), {
        dkLen: FIXED_NOTE_PLAINTEXT_LEN,
      });
      matchedV4 = true;
    }
    if (!matchedV4) {
      const expectedEtag = sha3_256(concatBytes(ETAG_DOMAIN_V3, algByte, sharedSecret, kemCt)).subarray(0, 4);
      if (!constantTimeEqual(expectedEtag, epTag)) return null;
      const expectedMac = sha3_256(concatBytes(MAC_DOMAIN_V3, algByte, sharedSecret, kemCt, ct));
      if (!constantTimeEqual(expectedMac, mac)) return null;
      ks = shake256(concatBytes(ENC_KEY_DOMAIN_V3, algByte, sharedSecret, kemCt), {
        dkLen: FIXED_NOTE_PLAINTEXT_LEN,
      });
    }
    pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) pt[i] = ct[i] ^ ks![i];

    returnedShared = true;
    return {
      valueBaseUnits: decodeU128Le(pt.subarray(0, 16)).toString(),
      assetIdHex: bytesToHex(pt.subarray(16, 48)),
      blindingHex: bytesToHex(pt.subarray(48, 80)),
      memoUtf8: decodeMemoUtf8(pt.subarray(80, 144)),
      sharedSecret,
    };
  } catch {
    return null;
  } finally {
    if (!returnedShared && sharedSecret) sharedSecret.fill(0);
    if (ks) ks.fill(0);
    if (pt) pt.fill(0);
  }
}

/**
 * Cryptographically verifies an audit receipt note opening BEFORE exporting it (`INTERCHAIN-002`):
 * - Decrypts the ML-KEM-768 note envelope with `account.viewingDk`.
 * - Recomputes `stealthPkHash = zkDeriveStealthPkHash(zkDeriveSpendPk(spendKey), sharedSecret, blinding)`
 *   and `computedCommitment = zkNoteCommitment(value, stealthPkHash, assetId, blinding)`.
 * - Verifies `computedCommitment` matches `note.commitmentHex` (if provided) AND `commitments[leafIndex]`
 *   AND authenticates the locally computed Merkle path against `verifiedNoteRoot`!
 */
export async function verifyAndBuildAuditReceipt(args: {
  account: Pick<FortitudeAccount, "viewingDk"> & { spendKey?: Uint8Array; spendPk?: Uint8Array };
  spendPk?: Uint8Array;
  chainId: number;
  txHash: string;
  blockHeight: number;
  leafIndex: number;
  note: EncryptedNoteWire;
  commitments: Uint8Array[];
  verifiedNoteRoot: Uint8Array;
}): Promise<AuditReceiptBundle> {
  await ensureFortZkReady();
  const opened = decryptSingleNoteForAuditInternal(args.account.viewingDk, args.note, args.chainId);
  if (!opened) {
    throw new Error("Note does not belong to the active Fortitude account.");
  }
  const blindingBytes = hexToBytes(opened.blindingHex);
  const assetIdBytes = hexToBytes(opened.assetIdHex);
  let spendPk: Uint8Array | null = null;
  let derivedSpendPk = false;
  let stealthPkHash: Uint8Array | null = null;
  try {
    if (args.spendPk && args.spendPk.length === 32) {
      spendPk = args.spendPk;
    } else if (args.account.spendPk && args.account.spendPk.length === 32) {
      spendPk = args.account.spendPk;
    } else if (args.account.spendKey && args.account.spendKey.length === 32) {
      spendPk = zkDeriveSpendPk(args.account.spendKey);
      derivedSpendPk = true;
    } else {
      throw new Error("Audit receipt verification requires pre-derived spendPk or spendKey.");
    }
    stealthPkHash = zkDeriveStealthPkHash(spendPk, opened.sharedSecret, blindingBytes);
    const computedCommitment = zkNoteCommitment(
      BigInt(opened.valueBaseUnits),
      stealthPkHash,
      assetIdBytes,
      blindingBytes
    );
    const computedHex = bytesToHex(computedCommitment);

    if (args.note.commitmentHex && cleanHex(args.note.commitmentHex) !== computedHex) {
      throw new Error(
        `Audit receipt verification failed: recomputed commitment (${computedHex.slice(0, 12)}…) does not match wire commitment (${cleanHex(args.note.commitmentHex).slice(0, 12)}…).`
      );
    }

    if (
      !Number.isSafeInteger(args.leafIndex) ||
      args.leafIndex < 0 ||
      args.leafIndex >= args.commitments.length
    ) {
      throw new Error(
        `Audit receipt leafIndex ${args.leafIndex} out of bounds for synced commitment tree (${args.commitments.length} leaves).`
      );
    }
    if (!constantTimeEqual(args.commitments[args.leafIndex], computedCommitment)) {
      throw new Error(
        `Audit receipt verification failed: commitment at leaf #${args.leafIndex} does not match decrypted note commitment.`
      );
    }
    const { path, noteRoot } = computeLocalNoteMerklePath(args.commitments, args.leafIndex);
    if (
      !constantTimeEqual(noteRoot, args.verifiedNoteRoot) ||
      !verifyNoteMerklePath(computedCommitment, path, args.verifiedNoteRoot)
    ) {
      throw new Error(
        "Audit receipt Merkle path failed verification against quorum-finalized note_root."
      );
    }

    return {
      version: "fort-audit-receipt-v1",
      chainId: args.chainId,
      txHash: cleanHex(args.txHash),
      blockHeight: args.blockHeight,
      commitmentHex: computedHex,
      valueBaseUnits: opened.valueBaseUnits,
      assetIdHex: opened.assetIdHex,
      memoUtf8: opened.memoUtf8,
      blindingHex: opened.blindingHex,
      merklePath: {
        leafIndex: path.leaf_index,
        rootHex: bytesToHex(args.verifiedNoteRoot),
        siblingsHex: path.siblings.map((s) => bytesToHex(Uint8Array.from(s))),
      },
    };
  } finally {
    opened.sharedSecret.fill(0);
    blindingBytes.fill(0);
    if (spendPk && derivedSpendPk) spendPk.fill(0);
    if (stealthPkHash) stealthPkHash.fill(0);
  }
}

export interface ValidatedWriteCall {
  contractAddress: string;
  methodSignature: string;
  selectorHex: string;
  argsHex: string;
  fullCalldataHex: string;
  fullCalldataBytes: Uint8Array;
  attachedValue: bigint;
  decodedFrc20: DecodedFrc20Call | null;
  riskWarnings: string[];
  isHighRisk: boolean;
}

const RISKY_WRITE_METHOD_NAMES = new Set([
  "approve",
  "increaseallowance",
  "setapprovalforall",
  "transferownership",
  "acceptownership",
  "transferadmin",
  "acceptadmin",
  "transfergrantauthority",
  "scheduletransfergrantauthority",
  "acceptgrantauthority",
  "renouncegrantauthority",
  "enablepermissionlessdaomode",
  "proposegovaction",
  "govupdatereputation",
  "setgovernanceparams",
  "executegovernanceparams",
  "setpoolquarterlycap",
  "setreputation",
  "slashvalidatorstanding",
  "setmoderator",
  "schedulesetmoderator",
  "scheduleunblacklist",
  "setproposalblacklist",
  "setdisplayaddrproposalblacklist",
  "vetoproposal",
  "authorityvetoproposal",
  "authorityvetobootstrapaction",
  "schedulebootstrapaction",
  "cancelbootstrapaction",
  "executebootstrapaction",
  "authorityawardgrant",
  "revokegrant",
  "voterevokegrant",
  "reclaimexpiredgrant",
  "bridgepool4tol1",
  "schedulebridgepool4tol1",
  "recordsponsoredusage",
  "schedulesetaliasregistry",
  "issueandwithdraw",
  "issuetorecipient",
  "cancelunclaimedissuance",
  "redeemlpposition",
  "initgenesis",
  "initrecoverytags",
  "proposeauthoritychange",
  "proposeemergencyrotation",
  "executeauthoritychange",
  "cancelauthoritychange",
  "verifyandrecordrecoverycancel",
  "proposeauthoritychangebytag",
  "proposeemergencyrotationbytag",
  "approveauthoritychangebytag",
  "cancelauthoritychangebytag",
  "authorizeexternalcancelbytag",
  "consumeexternalcancelbytag",
  "initproxycore",
  "importpremainnetanchors",
  "finalizepremainnetimport",
  "schedulepayout",
  "withdrawpending",
  "authorizebatch",
  "cancelpayout",
  "publishpayout",
  "scheduletip",
  "withdrawpendingtip",
  "authorizetipbatch",
  "canceltip",
  "schedulerewardtable",
  "revokerewardtable",
  "executerewardtable",
  "scheduleupgrade",
  "revokeupgrade",
  "executeupgrade",
  "schedulebackendkeyrotation",
  "cancelbackendkeyrotation",
  "executebackendkeyrotation",
  "closepremainnetreport",
  "proposebountytopup",
  "proposeownership",
  "rotate",
  "revoke",
  "rotatesigned",
  "revokesigned",
  "rotateownerpk",
  "claimcallertagownership",
  "addbeneficiariesbatch",
  "removebeneficiary",
  "setadmin",
  "setowner",
  "setoperator",
  "setminter",
  "setverifier",
  "setimplementation",
  "freeze",
  "freezeimplementation",
  "upgrade",
  "upgradeto",
  "upgradetoandcall",
  "delegatecall",
  "emergencywithdraw",
  "sweep",
  "drain",
  "withdrawall",
  "selfdestruct",
  "destroy",
]);

/**
 * INTERCHAIN-001: Verifies non-empty 32-byte `genesisHash` AND cross-checks live RPC
 * `status.chain_id === finality.chain_id === requestedChainId` before signing any `write_call`.
 */
export function verifyOracleBridgeChainIdentity(args: {
  requestedChainId: number;
  pinnedGenesisHash?: string | null;
  liveStatus: any;
  liveFinality: any;
}): { ok: true; chainId: number; genesisHash: string } | { ok: false; error: string } {
  const { requestedChainId, pinnedGenesisHash, liveStatus, liveFinality } = args;
  if (!Number.isSafeInteger(requestedChainId) || requestedChainId <= 0) {
    return { ok: false, error: "Invalid requested Fortitude chainId." };
  }
  if (!liveStatus || typeof liveStatus !== "object") {
    return { ok: false, error: "Fortitude RPC /status did not return a valid response." };
  }
  if (!liveFinality || typeof liveFinality !== "object") {
    return { ok: false, error: "Fortitude RPC /finality/latest did not return a valid response." };
  }
  const statusChainId = liveStatus.chain_id;
  const finalityChainId = liveFinality.chain_id;
  if (typeof statusChainId !== "number" || !Number.isSafeInteger(statusChainId) || statusChainId <= 0) {
    return { ok: false, error: "Fortitude RPC /status returned an invalid chain_id." };
  }
  if (
    typeof finalityChainId !== "number" ||
    !Number.isSafeInteger(finalityChainId) ||
    finalityChainId <= 0
  ) {
    return { ok: false, error: "Fortitude RPC /finality/latest returned an invalid chain_id." };
  }
  if (statusChainId !== requestedChainId || finalityChainId !== requestedChainId) {
    return {
      ok: false,
      error: `Fortitude RPC chain_id mismatch: status=${statusChainId}, finality=${finalityChainId}, expected=${requestedChainId}.`,
    };
  }
  const statusGen = normalizeGenesisHash(liveStatus.genesis_hash);
  const finalityGen = normalizeGenesisHash(liveFinality.genesis_hash);
  const pinnedGen = normalizeGenesisHash(pinnedGenesisHash);
  if (statusGen && finalityGen && statusGen !== finalityGen) {
    return {
      ok: false,
      error: "Fortitude RPC genesis_hash disagrees between /status and /finality/latest.",
    };
  }
  const liveGen = statusGen ?? finalityGen;
  if (!liveGen) {
    return {
      ok: false,
      error: "Fortitude RPC did not return a non-empty 32-byte genesis_hash (fail-closed).",
    };
  }
  if (pinnedGen && pinnedGen !== liveGen) {
    return {
      ok: false,
      error: "RPC genesis_hash disagrees with Honeypot's pinned network genesisHash.",
    };
  }
  const effectiveGenesis = pinnedGen ?? liveGen;
  if (!effectiveGenesis) {
    return {
      ok: false,
      error: "Cannot sign Fortitude write_call without a verified non-empty genesisHash.",
    };
  }
  return { ok: true, chainId: requestedChainId, genesisHash: effectiveGenesis };
}

/**
 * INTERCHAIN-001: Strictly enforces that an Oracle Bridge view/write session belongs to
 * the currently active Honeypot account (preventing cross-account session bleed on account switch).
 */
export function isBridgeSessionValidForAccount(
  session: { accountId: string; sessionId: string; expiresAtMs?: number } | null | undefined,
  requestedSessionId: unknown,
  activeAccountId: string | null | undefined,
  nowMs = Date.now()
): boolean {
  if (!session || !activeAccountId) return false;
  if (typeof requestedSessionId !== "string" || !requestedSessionId) return false;
  if (session.sessionId !== requestedSessionId) return false;
  if (session.accountId !== activeAccountId) return false;
  if (session.expiresAtMs !== undefined && nowMs >= session.expiresAtMs) return false;
  return true;
}

/**
 * Validates and assembles a Fortscan `fort_requestWriteCall` payload (`WALLET-003`, `INTERCHAIN-001`):
 * - Verifies `contractAddress` is valid Bech32m `fort1...`.
 * - Rejects non-empty `l2CircuitId` (fail closed until L2 bridge proving is explicitly implemented).
 * - Verifies `selectorHex` (4 bytes) matches `fip4Selector(methodSignature)` so Fortscan cannot
 *   display a benign signature while executing a different selector!
 * - Concatenates `selectorHex + calldataHex` (Fortscan sends selector and args separately!) so
 *   both dry-run simulation and on-chain signing receive complete FIP-4 calldata.
 * - Routes complete calldata through `decodeFrc20Calldata` to detect unlimited `MAX_UINT256`
 *   approvals, unexpected trailing bytes, and risky/privileged selectors for clear-signing warnings.
 * - Strictly parses `attachedFortBaseUnits` as a decimal u128 integer string.
 */
export function assembleAndValidateWriteCall(
  req: WriteCallRequest,
  opts?: { chainId?: number }
): ValidatedWriteCall {
  const contractAddress = String(req.contractAddress || "").trim();
  if (!isValidFortAddress(contractAddress)) {
    throw new Error("Invalid contractAddress (expected Bech32m fort1...).");
  }
  if (req.l2CircuitId && String(req.l2CircuitId).trim().length > 0) {
    throw new Error(
      `Unsupported l2CircuitId "${req.l2CircuitId}" in write bridge: use Honeypot's verified L2 prover flow instead.`
    );
  }
  const methodSignature = String(req.methodSignature || "").trim();
  if (!methodSignature || methodSignature.length > 256) {
    throw new Error("Missing or invalid methodSignature.");
  }
  const selHex = cleanHex(String(req.selectorHex || ""));
  if (!/^[0-9a-f]{8}$/.test(selHex)) {
    throw new Error("selectorHex must be exactly 4 bytes (8 hex characters).");
  }
  const expectedSelHex = bytesToHex(fip4Selector(methodSignature));
  if (selHex !== expectedSelHex) {
    throw new Error(
      `Security block: selectorHex 0x${selHex} does not match fip4Selector("${methodSignature}") = 0x${expectedSelHex}.`
    );
  }
  const argsHex = cleanHex(String(req.calldataHex || ""));
  if (argsHex.length > 32_768 || argsHex.length % 2 !== 0 || (argsHex.length > 0 && !/^[0-9a-f]+$/.test(argsHex))) {
    throw new Error("Invalid calldataHex arguments payload (expected even-length hex <= 16 KiB).");
  }

  let attachedValue = 0n;
  if (req.attachedFortBaseUnits !== undefined && req.attachedFortBaseUnits !== null && String(req.attachedFortBaseUnits).trim() !== "") {
    const rawAmt = String(req.attachedFortBaseUnits).trim();
    if (!/^\d+$/.test(rawAmt)) {
      throw new Error("attachedFortBaseUnits must be a non-negative decimal integer string.");
    }
    attachedValue = BigInt(rawAmt);
    if (attachedValue < 0n || attachedValue > (1n << 128n) - 1n) {
      throw new Error("attachedFortBaseUnits out of u128 range.");
    }
  }

  const fullCalldataHex = selHex + argsHex;
  const fullCalldataBytes = hexToBytes(fullCalldataHex);
  const decodeChainId = opts?.chainId ?? req.chainId;
  const decodedFrc20 = decodeFrc20Calldata(fullCalldataBytes, {
    chainId: decodeChainId,
    contractAddress,
  });
  const riskWarnings: string[] = [];
  let isHighRisk = false;

  if (decodedFrc20?.isUnlimited) {
    isHighRisk = true;
    const targetDisp = decodedFrc20.tag40 ?? `0x${(decodedFrc20.tagHex ?? "").slice(0, 16)}…`;
    riskWarnings.push(
      `HIGH RISK: Unlimited FRC-20 approval (MAX_UINT256 / >= 2^255) grants spender tag ${targetDisp} permission to spend your entire token balance.`
    );
  } else if (decodedFrc20?.action === "FRC-20 approve()") {
    const targetDisp = decodedFrc20.tag40 ?? `0x${(decodedFrc20.tagHex ?? "").slice(0, 16)}…`;
    riskWarnings.push(
      `Token spending approval: grants spender tag ${targetDisp} allowance of ${decodedFrc20.rawAmount?.toString() ?? "0"} raw units.`
    );
  } else if (decodedFrc20?.isHighRisk && decodedFrc20.riskMessage) {
    isHighRisk = true;
    riskWarnings.push(decodedFrc20.riskMessage);
  }

  // F10: Always surface invalid tag40 CRC checksum warnings independently of approve()/isUnlimited!
  if (decodedFrc20?.tag40ChecksumValid === false) {
    isHighRisk = true;
    const checksumMsg =
      decodedFrc20.riskMessage ||
      "HIGH RISK: Decoded tag40 failed CRC checksum verification (malformed or spoofed recipient/spender).";
    if (!riskWarnings.includes(checksumMsg)) {
      riskWarnings.push(checksumMsg);
    }
  }

  if (decodedFrc20 && decodedFrc20.trailingBytes > 0) {
    isHighRisk = true;
    riskWarnings.push(
      `HIGH RISK: Calldata includes ${decodedFrc20.trailingBytes} unexpected trailing byte${decodedFrc20.trailingBytes === 1 ? "" : "s"} beyond standard FRC-20 arguments.`
    );
  }

  const methodBaseName = methodSignature.split("(")[0].trim().toLowerCase();
  if (RISKY_WRITE_METHOD_NAMES.has(methodBaseName)) {
    isHighRisk = true;
    if (!decodedFrc20 || decodedFrc20.action !== "FRC-20 approve()") {
      riskWarnings.push(
        `HIGH RISK: Privileged or risky selector "${methodSignature}" (0x${selHex}) — carefully verify the target contract and encoded arguments before signing.`
      );
    }
  }

  return {
    contractAddress,
    methodSignature,
    selectorHex: selHex,
    argsHex,
    fullCalldataHex,
    fullCalldataBytes,
    attachedValue,
    decodedFrc20,
    riskWarnings,
    isHighRisk,
  };
}

export interface ViewSessionScope {
  contractAddresses?: string[];
  minBlockHeight?: number;
  maxBlockHeight?: number;
}

/**
 * Enforces `ViewSession` scope constraints (`contractAddresses`, `minBlockHeight`, `maxBlockHeight`,
 * and `MAX_NOTES_PER_DECRYPT_REQUEST`) on `fort_decryptContractActivity` (`WALLET-003`).
 */
export function validateContractActivityScope(
  params: {
    contractAddress?: string;
    logs?: Array<{ blockHeight?: number }>;
  },
  scope?: ViewSessionScope
): void {
  const addr = String(params.contractAddress || "").trim().toLowerCase();
  if (!isValidFortAddress(addr)) {
    throw new Error("Invalid contractAddress for fort_decryptContractActivity.");
  }
  const logs = Array.isArray(params.logs) ? params.logs : [];
  if (logs.length > MAX_NOTES_PER_DECRYPT_REQUEST) {
    throw new Error(
      `fort_decryptContractActivity exceeds max ${MAX_NOTES_PER_DECRYPT_REQUEST} logs per request.`
    );
  }
  if (scope?.contractAddresses && scope.contractAddresses.length > 0) {
    const allowed = scope.contractAddresses.map((a) => a.trim().toLowerCase());
    if (!allowed.includes(addr)) {
      throw new Error(
        `Contract ${addr} is outside the approved view session contractAddresses scope.`
      );
    }
  }
  for (const log of logs) {
    const h = Number(log?.blockHeight ?? 0);
    if (scope?.minBlockHeight !== undefined && h < scope.minBlockHeight) {
      throw new Error(`Log blockHeight ${h} is below approved session minBlockHeight (${scope.minBlockHeight}).`);
    }
    if (scope?.maxBlockHeight !== undefined && h > scope.maxBlockHeight) {
      throw new Error(`Log blockHeight ${h} exceeds approved session maxBlockHeight (${scope.maxBlockHeight}).`);
    }
  }
}

/**
 * Decrypts shielded FRC-34 / FIP-114 Level 2 contract activity locally using `viewingDk`.
 * Strictly filters notes/events to `[scope.minBlockHeight, scope.maxBlockHeight]` when a view
 * session block-height window is configured so full-history balances never leak (`INTERCHAIN-002` M6).
 */
export async function decryptShieldedContractActivity(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  contractAddress: string;
  standard: "FRC-34" | "FRC-734" | "FRC-3455" | "FRC-2634" | "FRC-4634";
  scope?: ViewSessionScope;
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
  const hasBlockScope =
    args.scope?.minBlockHeight !== undefined || args.scope?.maxBlockHeight !== undefined;

  // Only consult full-history `syncFrc34AccountState` when the view session has NO block-height restriction (`INTERCHAIN-002` M6).
  if (args.standard === "FRC-34" && !hasBlockScope) {
    try {
      const state = await syncFrc34AccountState(args.network, args.contractAddress, args.account);
      totalBalanceBaseUnits = state.totalBalance.toString();
      matchedNotesCount = state.ownedNotes.length;
    } catch {
      // Fallback to direct log envelope trial decryption below
    }
  }

  for (const log of args.logs.slice(0, MAX_NOTES_PER_DECRYPT_REQUEST)) {
    const h = Number(log.blockHeight ?? 0);
    if (args.scope?.minBlockHeight !== undefined && h < args.scope.minBlockHeight) continue;
    if (args.scope?.maxBlockHeight !== undefined && h > args.scope.maxBlockHeight) continue;
    try {
      const raw = hexToBytes(cleanHex(log.dataHex));
      // Search for `F34\x01` envelope magic inside log data (1,748 B ML-KEM-1024 FRC-34 envelopes — `PQ-003`)
      for (let off = 0; off + 1748 <= raw.length; off++) {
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
              blockHeight: h,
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

  if (hasBlockScope || (matchedNotesCount === 0 && items.length > 0)) {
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
