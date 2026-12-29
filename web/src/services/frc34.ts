/**
 * Honeypot — FRC-34 Private Shielded-Map Fungible Token Service (`FIP-114` Level 2)
 *
 * Implements zero-address-exposure private token discovery, incremental event-log
 * scanning & local `ShieldedMapTree` reconstruction, ML-KEM-768 private note
 * decryption/encryption, and client-side `Fip114L2Air` (`fort_zk.wasm`) proving
 * for `FRC-34` `shieldedTransfer(...)` — keeping all wallet secrets in RAM only.
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import {
  decodeFortAddress,
  decodeShieldedAddress,
  deriveFrc34EntryCommitment,
  deriveFrc34MapTag,
  deriveFrc34Nullifier,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  deriveFrcStealthOwner,
  encodeFrc34ShieldedTransfer,
  encodeL2Proof,
  fip4Selector,
  FRC34_CIRCUITS,
  FRC34_INTERFACE_ID,
  FRC20_INTERFACE_ID,
  proveForlicaCircuit,
  ShieldedMapTree,
  u128le as libU128le,
  zkPoseidon2HashBytes,
  zkPoseidon2Sponge,
} from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  buildFortShieldedContractCall,
  decodeFip4String,
  ensureFortZkReady,
  fortShieldedCallFee,
  type FortitudeAccount,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedTxEnvelope,
} from "../crypto/fortitude";
import type { NetworkConfig } from "./networks";
import { resolveVerifiedCircuit } from "./verifiedCircuits";

const te = new TextEncoder();
const FRC34_NOTE_MAGIC = new Uint8Array([0x46, 0x33, 0x34, 0x01]); // "F34\x01"
const FRC34_ENC_KEYSTREAM_DOMAIN = te.encode("fort:frc34:note-enc:v1:");
const FRC34_ENC_MAC_DOMAIN = te.encode("fort:frc34:note-mac:v1:");
const MLKEM_CT_LEN = 1088;
// Plaintext layout per FRC-34 note: tweak(32) || mapId(32) || slotKey(32) || blinding(32) || value_u128_le(16) = 144 bytes
const FRC34_PT_LEN = 144;
const FRC34_MAC_LEN = 32;
const FRC34_SINGLE_ENV_LEN = 4 + MLKEM_CT_LEN + FRC34_PT_LEN + FRC34_MAC_LEN; // 1268 bytes

const ZERO_32 = new Uint8Array(32);

export interface OwnedFrc34Note {
  leafIndex: number;
  commitment: Uint8Array;
  nullifier: Uint8Array;
  nullifierHex: string;
  tweak: Uint8Array;
  mapId: Uint8Array;
  slotKey: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}

export interface Frc34SyncState {
  domainSeparator: Uint8Array;
  tree: ShieldedMapTree;
  ownedNotes: OwnedFrc34Note[];
  totalBalance: bigint;
  lastSyncedHeight: number;
}

interface VolatileFrc34Cache {
  domainSeparator: Uint8Array | null;
  lastSyncedHeight: number;
  seenLogKeys: Set<string>;
  tree: ShieldedMapTree;
  ownedByLeaf: Map<number, OwnedFrc34Note>;
  spentNullifiers: Set<string>;
}

const volatileFrc34Caches = new Map<string, VolatileFrc34Cache>();

export function clearVolatileFrc34Cache(): void {
  for (const c of volatileFrc34Caches.values()) {
    c.ownedByLeaf.clear();
    c.spentNullifiers.clear();
    c.seenLogKeys.clear();
  }
  volatileFrc34Caches.clear();
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u128le(v: bigint): Uint8Array {
  const b = new Uint8Array(16);
  let x = v;
  for (let i = 0; i < 16; i++) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
}

function readU128le(b: Uint8Array, offset: number): bigint {
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(b[offset + i]);
  }
  return v;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function randomBytes32(): Uint8Array {
  const out = new Uint8Array(32);
  crypto.getRandomValues(out);
  return out;
}

/** Seals a single FRC-34 note entry to a recipient's ML-KEM-768 viewing encapsulation key. */
export function sealFrc34NoteEnvelope(params: {
  viewingEk: Uint8Array;
  tweak: Uint8Array;
  mapId: Uint8Array;
  slotKey: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}): Uint8Array {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(params.viewingEk);
  const pt = new Uint8Array(FRC34_PT_LEN);
  pt.set(params.tweak, 0);
  pt.set(params.mapId, 32);
  pt.set(params.slotKey, 64);
  pt.set(params.blinding, 96);
  pt.set(u128le(params.value), 128);
  const ks = shake256(concatBytes(FRC34_ENC_KEYSTREAM_DOMAIN, sharedSecret, cipherText), {
    dkLen: FRC34_PT_LEN,
  });
  const ct = new Uint8Array(FRC34_PT_LEN);
  for (let i = 0; i < FRC34_PT_LEN; i++) ct[i] = pt[i] ^ ks[i];
  const mac = sha3_256(concatBytes(FRC34_ENC_MAC_DOMAIN, sharedSecret, cipherText, ct));
  return concatBytes(FRC34_NOTE_MAGIC, cipherText, ct, mac);
}

/** Attempts to open one or two concatenated `F34\x01` note envelopes using `viewingDk`. */
export function tryOpenFrc34NoteEnvelopes(
  viewingDk: Uint8Array,
  blob: Uint8Array
): Array<{
  slotIndex: number;
  tweak: Uint8Array;
  mapId: Uint8Array;
  slotKey: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}> {
  const results: Array<{
    slotIndex: number;
    tweak: Uint8Array;
    mapId: Uint8Array;
    slotKey: Uint8Array;
    blinding: Uint8Array;
    value: bigint;
  }> = [];
  if (blob.length < FRC34_SINGLE_ENV_LEN) return results;
  const maxSlots = Math.min(2, Math.floor(blob.length / FRC34_SINGLE_ENV_LEN));
  for (let slotIndex = 0; slotIndex < maxSlots; slotIndex++) {
    const off = slotIndex * FRC34_SINGLE_ENV_LEN;
    if (!constantTimeEqual(blob.subarray(off, off + 4), FRC34_NOTE_MAGIC)) continue;
    const kemCt = blob.subarray(off + 4, off + 4 + MLKEM_CT_LEN);
    const ct = blob.subarray(off + 4 + MLKEM_CT_LEN, off + 4 + MLKEM_CT_LEN + FRC34_PT_LEN);
    const mac = blob.subarray(
      off + 4 + MLKEM_CT_LEN + FRC34_PT_LEN,
      off + FRC34_SINGLE_ENV_LEN
    );
    try {
      const sharedSecret = ml_kem768.decapsulate(kemCt, viewingDk);
      const expectedMac = sha3_256(concatBytes(FRC34_ENC_MAC_DOMAIN, sharedSecret, kemCt, ct));
      if (!constantTimeEqual(mac, expectedMac)) continue;
      const ks = shake256(concatBytes(FRC34_ENC_KEYSTREAM_DOMAIN, sharedSecret, kemCt), {
        dkLen: FRC34_PT_LEN,
      });
      const pt = new Uint8Array(FRC34_PT_LEN);
      for (let i = 0; i < FRC34_PT_LEN; i++) pt[i] = ct[i] ^ ks[i];
      results.push({
        slotIndex,
        tweak: pt.slice(0, 32),
        mapId: pt.slice(32, 64),
        slotKey: pt.slice(64, 96),
        blinding: pt.slice(96, 128),
        value: readU128le(pt, 128),
      });
    } catch {
      // Not addressed to this viewing key
    }
  }
  return results;
}

async function callContractRaw(
  network: NetworkConfig,
  contractAddr: string,
  payload: Uint8Array
): Promise<Uint8Array> {
  const res = await fetch("/api/fortitude", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      rpcUrl: network.rpcUrl,
      path: "/call",
      method: "POST",
      body: {
        to: contractAddr,
        caller_tag_hex: bytesToHex(ZERO_32),
        data_hex: bytesToHex(payload),
      },
    }),
  });
  if (!res.ok) throw new Error(`Fortitude /call HTTP ${res.status}`);
  const data = await res.json();
  if (data?.status && data.status !== "Success" && data.status !== "ok") {
    throw new Error(data.error || `Contract call reverted (${data.status})`);
  }
  const raw = data?.output_hex ?? data?.return_data;
  if (typeof raw === "string") return hexToBytes(raw);
  if (Array.isArray(raw)) return Uint8Array.from(raw);
  return new Uint8Array(0);
}

/** Auto-detects whether a `fort1...` contract implements `FRC-34` (Private) or `FRC-20` (Public). */
export async function detectFortTokenMetadata(
  network: NetworkConfig,
  contractAddr: string
): Promise<{
  kind: "frc34" | "frc20";
  name?: string;
  symbol?: string;
  decimals?: number;
  iconUrl?: string;
}> {
  const supports = async (ifaceBytes: Uint8Array): Promise<boolean> => {
    try {
      const ret = await callContractRaw(
        network,
        contractAddr,
        concatBytes(fip4Selector("supportsInterface(bytes4)"), ifaceBytes)
      );
      return ret.length >= 1 && ret[ret.length - 1] === 1;
    } catch {
      return false;
    }
  };

  const [is34, is20] = await Promise.all([
    supports(FRC34_INTERFACE_ID),
    supports(FRC20_INTERFACE_ID),
  ]);
  const kind: "frc34" | "frc20" = is34 ? "frc34" : is20 ? "frc20" : "frc20";

  const tryStr = async (sig: string): Promise<string | undefined> => {
    try {
      const r = await callContractRaw(network, contractAddr, fip4Selector(sig));
      const s = decodeFip4String(r).trim();
      return s || undefined;
    } catch {
      return undefined;
    }
  };
  let decimals: number | undefined;
  try {
    const r = await callContractRaw(network, contractAddr, fip4Selector("decimals()"));
    if (r.length >= 1) decimals = r[0];
  } catch {
    // ignore
  }
  const [name, symbol, iconUrl] = await Promise.all([
    tryStr("name()"),
    tryStr("symbol()"),
    tryStr("iconUrl()"),
  ]);
  return { kind, name, symbol, decimals, iconUrl };
}

function decodeFip4BytesAt(data: Uint8Array, offset: number): { bytes: Uint8Array; next: number } {
  if (offset + 2 > data.length) return { bytes: new Uint8Array(0), next: data.length };
  const len = new DataView(data.buffer, data.byteOffset + offset, 2).getUint16(0, true);
  if (offset + 2 + len <= data.length) {
    return { bytes: new Uint8Array(data.subarray(offset + 2, offset + 2 + len)), next: offset + 2 + len };
  }
  if (offset + 4 <= data.length) {
    const len32 = new DataView(data.buffer, data.byteOffset + offset, 4).getUint32(0, true);
    if (offset + 4 + len32 <= data.length) {
      return { bytes: new Uint8Array(data.subarray(offset + 4, offset + 4 + len32)), next: offset + 4 + len32 };
    }
  }
  return { bytes: new Uint8Array(0), next: data.length };
}

function toBytes(v: unknown): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") return hexToBytes(v);
  if (Array.isArray(v)) return Uint8Array.from(v);
  return new Uint8Array(0);
}

function decodeLogArgsBytes(log: any): Uint8Array {
  if (typeof log?.args_hex === "string" && log.args_hex.length > 0) {
    return hexToBytes(log.args_hex);
  }
  const raw = toBytes(log?.data_hex ?? log?.data);
  if (raw.length >= 3) {
    const nameLen = new DataView(raw.buffer, raw.byteOffset, 2).getUint16(0, true);
    if (nameLen >= 1 && nameLen <= 128 && 3 + nameLen <= raw.length) {
      return raw.subarray(3 + nameLen);
    }
  }
  return raw;
}

/**
 * Incrementally scans `FRC-34` contract events (`ShieldedMint`, `ShieldedTransfer`, `ShieldedBurn`),
 * reconstructs the local `ShieldedMapTree`, decrypts notes owned by `account`, and checks nullifiers.
 */
export async function syncFrc34AccountState(
  network: NetworkConfig,
  contractAddr: string,
  account: FortitudeAccount
): Promise<Frc34SyncState> {
  await ensureFortZkReady();
  const cacheKey = `${network.chainId}:${contractAddr.toLowerCase()}:${account.address.toLowerCase()}`;
  let cache = volatileFrc34Caches.get(cacheKey);
  if (!cache) {
    cache = {
      domainSeparator: null,
      lastSyncedHeight: 0,
      seenLogKeys: new Set(),
      tree: new ShieldedMapTree(),
      ownedByLeaf: new Map(),
      spentNullifiers: new Set(),
    };
    volatileFrc34Caches.set(cacheKey, cache);
  }

  if (!cache.domainSeparator) {
    const ds = await callContractRaw(network, contractAddr, fip4Selector("domainSeparator()"));
    if (ds.length !== 32) {
      throw new Error("Invalid FRC-34 domainSeparator() response.");
    }
    cache.domainSeparator = ds;
  }
  const domainSep = cache.domainSeparator;
  const spendSk = deriveFrcKoalaSpendSk(account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);

  // Determine finalized tip height so we paginate `/logs` strictly within fort-node's
  // MAX_LOGS_BLOCK_SPAN = 1,000 block window.
  let tipHeight = cache.lastSyncedHeight;
  try {
    const stRes = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        rpcUrl: network.rpcUrl,
        path: "/status",
        method: "GET",
      }),
    });
    if (stRes.ok) {
      const st = await stRes.json();
      tipHeight = Number(st?.finalized_height ?? st?.height ?? tipHeight);
    }
  } catch {
    // Fallback to single bounded window if status temporarily unreachable
  }

  let fromBlock = cache.lastSyncedHeight + 1;
  const maxEnd = Math.max(tipHeight, fromBlock);
  let pages = 0;
  while (fromBlock <= maxEnd && pages < 500) {
    pages++;
    const toBlock = Math.min(fromBlock + 999, maxEnd);
    const res = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        rpcUrl: network.rpcUrl,
        path: `/logs?address=${encodeURIComponent(contractAddr)}&from_block=${fromBlock}&to_block=${toBlock}&limit=500`,
        method: "GET",
      }),
    });
    if (!res.ok) {
      throw new Error(`Fortitude /logs HTTP ${res.status} while syncing FRC-34 state`);
    }
    const payload = await res.json();
    const logs: any[] = Array.isArray(payload) ? payload : Array.isArray(payload?.logs) ? payload.logs : [];

    let maxH = cache.lastSyncedHeight;
    let sawNewLog = false;
    for (const log of logs) {
      const h = Number(log.block_height ?? log.height ?? 0);
      const txIdx = Number(log.tx_index ?? 0);
      const logIdx = Number(log.log_index ?? 0);
      const logKey = `${h}:${txIdx}:${logIdx}`;
      if (cache.seenLogKeys.has(logKey)) continue;
      cache.seenLogKeys.add(logKey);
      sawNewLog = true;
      if (h > maxH) maxH = h;

      const evName = String(log.event_name ?? log.event ?? "");
      // Forlica encodes ALL event args in declaration order (including indexed params):
      //   ShieldedMint(mintNf[32], outCm0[32], outCm1[32], amount[16], auxHash[32], encryptedNotes[u16+bytes])
      //   ShieldedTransfer(nf0[32], nf1[32], outCm0[32], outCm1[32], auxHash[32], encryptedNotes[u16+bytes])
      //   ShieldedBurn(nf0[32], nf1[32], changeCm[32], burnAmount[16], auxHash[32], encryptedNotes[u16+bytes])
      //   ShieldedEscrowDeposited(target[32], depCm[32], nf0[32], nf1[32], changeCm[32], amount[16], auxHash[32], encryptedNotes[u16+bytes])
      //   ShieldedEscrowClaimed(claimCm[32], claimNf[32], outCm0[32], outCm1[32], amount[16], auxHash[32], encryptedNotes[u16+bytes])
      const args = decodeLogArgsBytes(log);
      let outCms: Uint8Array[] = [];
      let encNotes: Uint8Array = new Uint8Array(0);

      if (evName === "ShieldedMint" && args.length >= 146) {
        outCms = [args.slice(32, 64), args.slice(64, 96)];
        encNotes = decodeFip4BytesAt(args, 144).bytes;
      } else if (evName === "ShieldedTransfer" && args.length >= 162) {
        outCms = [args.slice(64, 96), args.slice(96, 128)];
        encNotes = decodeFip4BytesAt(args, 160).bytes;
      } else if (evName === "ShieldedBurn" && args.length >= 146) {
        outCms = [args.slice(64, 96)];
        encNotes = decodeFip4BytesAt(args, 144).bytes;
      } else if (evName === "ShieldedEscrowDeposited" && args.length >= 210) {
        outCms = [args.slice(128, 160)];
        encNotes = decodeFip4BytesAt(args, 208).bytes;
      } else if (evName === "ShieldedEscrowClaimed" && args.length >= 178) {
        outCms = [args.slice(64, 96), args.slice(96, 128)];
        encNotes = decodeFip4BytesAt(args, 176).bytes;
      } else {
        continue;
      }

      const leafIndices: number[] = [];
      for (const cm of outCms) {
        leafIndices.push(cache.tree.insert(cm));
      }

      const opened = tryOpenFrc34NoteEnvelopes(account.viewingDk, encNotes);
      for (const note of opened) {
        if (note.slotIndex >= outCms.length) continue;
        const expectedCm = outCms[note.slotIndex];
        const stealth = deriveFrcStealthOwner(ownerPk, note.tweak);
        const mtag = deriveFrc34MapTag(domainSep, note.mapId, note.slotKey);
        const computedCm = deriveFrc34EntryCommitment(mtag, stealth, note.value, note.blinding);
        if (!constantTimeEqual(computedCm, expectedCm)) continue;
        const nf = deriveFrc34Nullifier(domainSep, spendSk, expectedCm);
        const leafIndex = leafIndices[note.slotIndex];
        cache.ownedByLeaf.set(leafIndex, {
          leafIndex,
          commitment: expectedCm,
          nullifier: nf,
          nullifierHex: bytesToHex(nf),
          tweak: note.tweak,
          mapId: note.mapId,
          slotKey: note.slotKey,
          blinding: note.blinding,
          value: note.value,
        });
      }
    }
    if (logs.length >= 500 && sawNewLog) {
      cache.lastSyncedHeight = maxH;
      fromBlock = maxH > fromBlock ? maxH : maxH + 1;
    } else {
      cache.lastSyncedHeight = Math.max(maxH, toBlock);
      fromBlock = toBlock + 1;
    }
  }

  // Filter unspent notes via contract `isNullified(bytes32)` (skipping already-known spent nullifiers)
  const unspent: OwnedFrc34Note[] = [];
  let totalBalance = 0n;
  const selIsNull = fip4Selector("isNullified(bytes32)");
  for (const note of cache.ownedByLeaf.values()) {
    if (note.value <= 0n || cache.spentNullifiers.has(note.nullifierHex)) continue;
    const ret = await callContractRaw(network, contractAddr, concatBytes(selIsNull, note.nullifier));
    const spent = ret.length >= 1 && ret[ret.length - 1] !== 0;
    if (spent) {
      cache.spentNullifiers.add(note.nullifierHex);
    } else {
      unspent.push(note);
      totalBalance += note.value;
    }
  }
  unspent.sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));

  return {
    domainSeparator: domainSep,
    tree: cache.tree,
    ownedNotes: unspent,
    totalBalance,
    lastSyncedHeight: cache.lastSyncedHeight,
  };
}

/**
 * Builds a complete `FIP-114` Level 2 `FRC-34` `shieldedTransfer` wrapped inside a Fortitude
 * shielded L1 contract call (zero wallet address or caller_tag exposure).
 */
export async function buildFrc34ShieldedTransferEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  contractAddress: string;
  recipientShieldedAddress: string;
  amount: bigint;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
}): Promise<ShieldedTxEnvelope> {
  await ensureFortZkReady();
  const state = await syncFrc34AccountState(args.network, args.contractAddress, args.account);
  const recipient = decodeShieldedAddress(args.recipientShieldedAddress);

  // Select 1 or 2 FRC-34 notes covering `amount`
  let in0: OwnedFrc34Note | undefined = state.ownedNotes.find((n) => n.value >= args.amount);
  let in1: OwnedFrc34Note | undefined;
  if (!in0) {
    if (
      state.ownedNotes.length >= 2 &&
      state.ownedNotes[0].value + state.ownedNotes[1].value >= args.amount
    ) {
      in0 = state.ownedNotes[0];
      in1 = state.ownedNotes[1];
    } else {
      throw new Error("Insufficient private FRC-34 note balance (max 2 notes per shieldedTransfer).");
    }
  }

  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const senderOwnerPk = deriveFrcOwnerPk(spendSk);
  const domainSep = state.domainSeparator;
  const anchorRoot = state.tree.root();
  // Fail fast before STARK proving if the locally reconstructed FRC-34 Merkle root is not recognized on-chain.
  const validRootRet = await callContractRaw(
    args.network,
    args.contractAddress,
    concatBytes(fip4Selector("isValidRoot(bytes32)"), anchorRoot)
  );
  if (validRootRet.length === 0 || validRootRet[validRootRet.length - 1] === 0) {
    throw new Error(
      "Local FRC-34 Merkle root does not match on-chain contract state (history may be incomplete)."
    );
  }
  const path0 = state.tree.merklePath(in0.leafIndex);

  const active1 = Boolean(in1);
  const dummyTweak1 = randomBytes32();
  const dummyBlind1 = randomBytes32();
  const dummyPath1 = path0;
  const in1Tweak = in1 ? in1.tweak : dummyTweak1;
  const in1Map = in1 ? in1.mapId : ZERO_32;
  const in1Slot = in1 ? in1.slotKey : ZERO_32;
  const in1Blind = in1 ? in1.blinding : dummyBlind1;
  const in1Val = in1 ? in1.value : 0n;
  const in1Stealth = deriveFrcStealthOwner(senderOwnerPk, in1Tweak);
  const in1Mtag = deriveFrc34MapTag(domainSep, in1Map, in1Slot);
  const in1Cm = in1
    ? in1.commitment
    : deriveFrc34EntryCommitment(in1Mtag, in1Stealth, 0n, in1Blind);
  const nf1 = in1 ? in1.nullifier : deriveFrc34Nullifier(domainSep, spendSk, in1Cm);
  const path1 = in1 ? state.tree.merklePath(in1.leafIndex) : dummyPath1;

  const totalIn = in0.value + in1Val;
  const change = totalIn - args.amount;

  // Output 0: Recipient private note
  const recipientSpendPk = Uint8Array.from(recipient.spend_pk);
  const recipientViewingEk = Uint8Array.from(recipient.viewing_ek);
  const outTweak0 = randomBytes32();
  const outBlind0 = randomBytes32();
  const outStealth0 = deriveFrcStealthOwner(recipientSpendPk, outTweak0);
  const outMtag0 = deriveFrc34MapTag(domainSep, ZERO_32, ZERO_32);
  const outCm0 = deriveFrc34EntryCommitment(outMtag0, outStealth0, args.amount, outBlind0);

  // Output 1: Sender change note (padded to 2 outputs even when change == 0)
  const outTweak1 = randomBytes32();
  const outBlind1 = randomBytes32();
  const outStealth1 = deriveFrcStealthOwner(senderOwnerPk, outTweak1);
  const outMtag1 = deriveFrc34MapTag(domainSep, ZERO_32, ZERO_32);
  const outCm1 = deriveFrc34EntryCommitment(outMtag1, outStealth1, change, outBlind1);

  if (constantTimeEqual(in0.nullifier, nf1) || constantTimeEqual(outCm0, outCm1)) {
    throw new Error("FRC-34 transfer generated colliding nullifiers or commitments; retry transfer.");
  }

  const env0 = sealFrc34NoteEnvelope({
    viewingEk: recipientViewingEk,
    tweak: outTweak0,
    mapId: ZERO_32,
    slotKey: ZERO_32,
    blinding: outBlind0,
    value: args.amount,
  });
  const env1 = sealFrc34NoteEnvelope({
    viewingEk: args.account.viewingEk,
    tweak: outTweak1,
    mapId: ZERO_32,
    slotKey: ZERO_32,
    blinding: outBlind1,
    value: change,
  });
  const encryptedNotes = concatBytes(env0, env1);
  const auxHash = zkPoseidon2HashBytes(encryptedNotes);

  const resolvedTransfer = await resolveVerifiedCircuit(
    args.network,
    args.contractAddress,
    "shieldedTransfer",
    FRC34_CIRCUITS,
    false
  );
  const transferCirc = resolvedTransfer.circuit;

  const proved = proveForlicaCircuit(transferCirc, args.contractAddress, {
    privateDigests: {
      spendSk,
      tweak0: in0.tweak,
      map0: in0.mapId,
      slot0: in0.slotKey,
      blind0: in0.blinding,
      tweak1: in1Tweak,
      map1: in1Map,
      slot1: in1Slot,
      blind1: in1Blind,
      outMap0: ZERO_32,
      outSlot0: ZERO_32,
      outStealth0,
      outBlind0,
      outMap1: ZERO_32,
      outSlot1: ZERO_32,
      outStealth1,
      outBlind1,
    },
    privateU128s: {
      valIn0: in0.value,
      valIn1: in1Val,
      valOut0: args.amount,
      valOut1: change,
    },
    privateBools: { active1 },
    privateMerklePaths: { path0, path1 },
    publicBytes32: {
      domainSep,
      anchorRoot,
      nf0: in0.nullifier,
      nf1,
      outCm0,
      outCm1,
      auxHash,
    },
    zkBlindingSeedHex: bytesToHex(randomBytes32()),
  });

  const payload = encodeFrc34ShieldedTransfer({
    domainSep,
    anchorRoot,
    nf0: in0.nullifier,
    nf1,
    outCm0,
    outCm1,
    auxHash,
    encryptedNotes,
    zkProof: proved.proof,
  });

  return buildFortShieldedContractCall({
    account: args.account,
    spends: args.l1Spends,
    contractAddress: args.contractAddress,
    payload,
    gasLimit: 5_000_000,
    scoped: false, // Ephemeral one-time caller_tag (FRC-34 does not even import caller_tag)
    anchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
  });
}

function encodeFip4BytesBuf(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(2 + data.length);
  new DataView(out.buffer).setUint16(0, data.length, true);
  out.set(data, 2);
  return out;
}

/**
 * First-class external dApp `IFRC34Escrow.shieldedDepositToEscrow(...)` prover.
 * Spends 1-2 wallet-owned FRC-34 notes locally inside Honeypot RAM, locks `amount` into
 * `targetContract`'s escrow bound to `depositCommitment`, returns shielded change encrypted
 * to the user's own `viewingEk`, and verifies the circuit against Fortscan + live on-chain `code_hash`.
 */
export async function buildFrc34DepositToEscrowEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  tokenAddress: string;
  targetContract: string;
  depositCommitmentHex: string;
  amount: bigint;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
  gasLimit?: number;
}): Promise<{ envelope: ShieldedTxEnvelope; verifierIdHex: string; codeHash: string }> {
  await ensureFortZkReady();
  const state = await syncFrc34AccountState(args.network, args.tokenAddress, args.account);
  const resolved = await resolveVerifiedCircuit(
    args.network,
    args.tokenAddress,
    "shieldedDepositToEscrow",
    undefined,
    true
  );

  let in0: OwnedFrc34Note | undefined = state.ownedNotes.find((n) => n.value >= args.amount);
  let in1: OwnedFrc34Note | undefined;
  if (!in0) {
    if (
      state.ownedNotes.length >= 2 &&
      state.ownedNotes[0].value + state.ownedNotes[1].value >= args.amount
    ) {
      in0 = state.ownedNotes[0];
      in1 = state.ownedNotes[1];
    } else {
      throw new Error("Insufficient private FRC-34 note balance (max 2 notes per escrow deposit).");
    }
  }

  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);
  const domainSep = state.domainSeparator;
  const anchorRoot = state.tree.root();
  const validRootRet = await callContractRaw(
    args.network,
    args.tokenAddress,
    concatBytes(fip4Selector("isValidRoot(bytes32)"), anchorRoot)
  );
  if (validRootRet.length === 0 || validRootRet[validRootRet.length - 1] === 0) {
    throw new Error("Local FRC-34 Merkle root does not match on-chain contract state.");
  }

  const path0 = state.tree.merklePath(in0.leafIndex);
  const active1 = Boolean(in1);
  const in1Tweak = in1 ? in1.tweak : randomBytes32();
  const in1Map = in1 ? in1.mapId : ZERO_32;
  const in1Slot = in1 ? in1.slotKey : ZERO_32;
  const in1Blind = in1 ? in1.blinding : randomBytes32();
  const in1Val = in1 ? in1.value : 0n;
  const in1Stealth = deriveFrcStealthOwner(ownerPk, in1Tweak);
  const in1Mtag = deriveFrc34MapTag(domainSep, in1Map, in1Slot);
  const in1Cm = in1
    ? in1.commitment
    : deriveFrc34EntryCommitment(in1Mtag, in1Stealth, 0n, in1Blind);
  const nf1 = in1 ? in1.nullifier : deriveFrc34Nullifier(domainSep, spendSk, in1Cm);
  const path1 = in1 ? state.tree.merklePath(in1.leafIndex) : path0;

  const valChange = in0.value + in1Val - args.amount;
  const chTweak = randomBytes32();
  const chBlind = randomBytes32();
  const chStealth = deriveFrcStealthOwner(ownerPk, chTweak);
  const chMtag = deriveFrc34MapTag(domainSep, ZERO_32, ZERO_32);
  const changeCm = deriveFrc34EntryCommitment(chMtag, chStealth, valChange, chBlind);

  const targetRaw = decodeFortAddress(args.targetContract);
  const targetHash = zkPoseidon2HashBytes(targetRaw);
  const depositCommitment = hexToBytes(args.depositCommitmentHex);
  if (depositCommitment.length !== 32) {
    throw new Error("depositCommitmentHex must be a 32-byte canonical KoalaBear digest.");
  }

  const encryptedNotes = sealFrc34NoteEnvelope({
    viewingEk: args.account.viewingEk,
    tweak: chTweak,
    mapId: ZERO_32,
    slotKey: ZERO_32,
    blinding: chBlind,
    value: valChange,
  });
  const auxHash = zkPoseidon2HashBytes(encryptedNotes);

  const proved = proveForlicaCircuit(resolved.circuit, args.tokenAddress, {
    privateDigests: {
      spendSk,
      tweak0: in0.tweak,
      map0: in0.mapId,
      slot0: in0.slotKey,
      blind0: in0.blinding,
      tweak1: in1Tweak,
      map1: in1Map,
      slot1: in1Slot,
      blind1: in1Blind,
      changeMap: ZERO_32,
      changeSlot: ZERO_32,
      changeStealth: chStealth,
      changeBlind: chBlind,
    },
    privateU128s: {
      valIn0: in0.value,
      valIn1: in1Val,
      valChange,
    },
    privateBools: { active1 },
    privateMerklePaths: { path0, path1 },
    publicBytes32: {
      targetHash,
      depositCommitment,
      domainSep,
      anchorRoot,
      nf0: in0.nullifier,
      nf1,
      changeCm,
      auxHash,
    },
    publicU128s: {
      escrowAmount: args.amount,
    },
    zkBlindingSeedHex: bytesToHex(randomBytes32()),
  });

  const sel = fip4Selector(
    "shieldedDepositToEscrow(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
  );
  const payload = concatBytes(
    sel,
    targetRaw,
    targetHash,
    depositCommitment,
    domainSep,
    anchorRoot,
    in0.nullifier,
    nf1,
    changeCm,
    libU128le(args.amount),
    auxHash,
    encodeFip4BytesBuf(encryptedNotes),
    encodeL2Proof(proved.proof)
  );
  const gasLimit = Math.min(10_000_000, Math.max(100_000, args.gasLimit ?? 6_000_000));
  const envelope = buildFortShieldedContractCall({
    account: args.account,
    spends: args.l1Spends,
    contractAddress: args.tokenAddress,
    payload,
    fee: fortShieldedCallFee(gasLimit),
    gasLimit,
    scoped: false,
    anchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
  });

  return {
    envelope,
    verifierIdHex: bytesToHex(proved.verifierId),
    codeHash: resolved.codeHash ?? "",
  };
}

/**
 * First-class external dApp `IFRC34Escrow.shieldedClaimFromEscrow(...)` prover.
 * Redeems an AMM/Vault escrow claim back into fresh unlinkable FRC-34 Merkle leaves
 * encrypted to the user's own `viewingEk`.
 */
export async function buildFrc34ClaimFromEscrowEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  tokenAddress: string;
  /** Optional raw 32-byte claim secret hex; prefer `claimLabel` so dApps never hold secrets. */
  claimSecretHex?: string;
  /** Wallet-local deterministic label used to derive `claimSecret` inside Honeypot RAM. */
  claimLabel?: string;
  claimNonceHex: string;
  amount: bigint;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
  gasLimit?: number;
}): Promise<{ envelope: ShieldedTxEnvelope; verifierIdHex: string; codeHash: string }> {
  await ensureFortZkReady();
  const state = await syncFrc34AccountState(args.network, args.tokenAddress, args.account);
  const resolved = await resolveVerifiedCircuit(
    args.network,
    args.tokenAddress,
    "shieldedClaimFromEscrow",
    undefined,
    true
  );

  const DOM_FS_CLAIM = 0x46545306;
  const DOM_FS_CLAIM_NF = 0x46545307;
  const DOM_WALLET_CLAIM_SECRET = 0x46545343;
  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);
  const domainSep = state.domainSeparator;
  let claimSecret: Uint8Array;
  if (args.claimLabel && args.claimLabel.trim()) {
    const labelHash = zkPoseidon2HashBytes(new TextEncoder().encode(args.claimLabel.trim()));
    claimSecret = zkPoseidon2Sponge(DOM_WALLET_CLAIM_SECRET, [spendSk, labelHash]);
  } else if (args.claimSecretHex && args.claimSecretHex.trim()) {
    claimSecret = hexToBytes(args.claimSecretHex);
  } else {
    throw new Error("frc34_claim_from_escrow requires `claim_label` (recommended) or `claim_secret_hex`.");
  }
  const claimNonce = hexToBytes(args.claimNonceHex);
  const claimCommitment = zkPoseidon2Sponge(DOM_FS_CLAIM, [domainSep, claimSecret, claimNonce]);
  const claimNf = zkPoseidon2Sponge(DOM_FS_CLAIM_NF, [domainSep, claimSecret, claimCommitment]);

  const outTweak0 = randomBytes32();
  const outBlind0 = randomBytes32();
  const outStealth0 = deriveFrcStealthOwner(ownerPk, outTweak0);
  const outMtag0 = deriveFrc34MapTag(domainSep, ZERO_32, ZERO_32);
  const outCm0 = deriveFrc34EntryCommitment(outMtag0, outStealth0, args.amount, outBlind0);

  const outTweak1 = randomBytes32();
  const outBlind1 = randomBytes32();
  const outStealth1 = deriveFrcStealthOwner(ownerPk, outTweak1);
  const outMtag1 = deriveFrc34MapTag(domainSep, ZERO_32, ZERO_32);
  const outCm1 = deriveFrc34EntryCommitment(outMtag1, outStealth1, 0n, outBlind1);

  const env0 = sealFrc34NoteEnvelope({
    viewingEk: args.account.viewingEk,
    tweak: outTweak0,
    mapId: ZERO_32,
    slotKey: ZERO_32,
    blinding: outBlind0,
    value: args.amount,
  });
  const env1 = sealFrc34NoteEnvelope({
    viewingEk: args.account.viewingEk,
    tweak: outTweak1,
    mapId: ZERO_32,
    slotKey: ZERO_32,
    blinding: outBlind1,
    value: 0n,
  });
  const encryptedNotes = concatBytes(env0, env1);
  const auxHash = zkPoseidon2HashBytes(encryptedNotes);

  const proved = proveForlicaCircuit(resolved.circuit, args.tokenAddress, {
    privateDigests: {
      claimSecret,
      claimNonce,
      outMap0: ZERO_32,
      outSlot0: ZERO_32,
      outStealth0,
      outBlind0,
      outMap1: ZERO_32,
      outSlot1: ZERO_32,
      outStealth1,
      outBlind1,
    },
    privateU128s: {
      valOut0: args.amount,
      valOut1: 0n,
    },
    publicBytes32: {
      domainSep,
      claimCommitment,
      claimNf,
      outCm0,
      outCm1,
      auxHash,
    },
    publicU128s: {
      amount: args.amount,
    },
    zkBlindingSeedHex: bytesToHex(randomBytes32()),
  });

  const sel = fip4Selector(
    "shieldedClaimFromEscrow(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
  );
  const payload = concatBytes(
    sel,
    domainSep,
    claimCommitment,
    claimNf,
    outCm0,
    outCm1,
    libU128le(args.amount),
    auxHash,
    encodeFip4BytesBuf(encryptedNotes),
    encodeL2Proof(proved.proof)
  );
  const gasLimit = Math.min(10_000_000, Math.max(100_000, args.gasLimit ?? 5_000_000));
  const envelope = buildFortShieldedContractCall({
    account: args.account,
    spends: args.l1Spends,
    contractAddress: args.tokenAddress,
    payload,
    fee: fortShieldedCallFee(gasLimit),
    gasLimit,
    scoped: false,
    anchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
  });

  return {
    envelope,
    verifierIdHex: bytesToHex(proved.verifierId),
    codeHash: resolved.codeHash ?? "",
  };
}
