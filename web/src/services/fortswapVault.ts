/**
 * Honeypot — FortSwap `ShieldedAssetVault` Multi-Asset Shielded Note Service (`FSV\x01`, B3)
 *
 * Implements `fortswap-ri/specs/VAULT-NOTES.md` strictly inside Honeypot's local browser WASM RAM:
 * - Fixed 1,236-byte `FSV\x01` ML-KEM-768 + SHAKE256-CTR + SHA3-256 note encryption/decryption
 * - Full depth-20 KoalaBear Poseidon2 Merkle tree reconstruction from `/logs` across all 5 events:
 *   `ShieldedDeposited`, `ShieldedNoteTransferred`, `ShieldedPoolFunded`, `ShieldedClaimMinted`, `ShieldedWithdrawn`
 * - Local proving for `shieldedClaimToNote` and `shieldedWithdraw` (ephemeral caller_tag!)
 * - Single-approval, resumable end-to-end exit (`fortswap_redeem_claim`):
 *   `shieldedClaimToNote` -> `shieldedWithdraw` -> (if FRC-34) `shieldedClaimFromEscrow`
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import {
  decodeFortAddress,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  deriveFrcStealthOwner,
  encodeFortAddress,
  encodeL2Proof,
  fip4Selector,
  proveForlicaCircuit,
  ShieldedMapTree,
  u128le as libU128le,
  zkPoseidon2HashBytes,
  zkPoseidon2Sponge,
  zkU128ToLimbs5Pad8,
} from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  buildFortShieldedContractCall,
  ensureFortZkReady,
  fortShieldedCallFee,
  getFortShieldedContractTag,
  type FortitudeAccount,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedTxEnvelope,
} from "../crypto/fortitude";
import type { NetworkConfig } from "./networks";
import { resolveVerifiedCircuit } from "./verifiedCircuits";
import {
  computeWalletClaimCommitment,
  deriveDeterministicClaimNonce,
  deriveWalletClaimSecret,
  namespaceClaimLabel,
  queryContractDomainSeparator,
} from "./l2Prover";
import { buildFrc34ClaimFromEscrowEnvelope } from "./frc34";

const te = new TextEncoder();
const VAULT_NOTE_MAGIC = new Uint8Array([0x46, 0x53, 0x56, 0x01]); // "FSV\x01"
const VAULT_ENC_KEYSTREAM_DOMAIN = te.encode("fort:fsv:note-enc:v1:");
const VAULT_ENC_MAC_DOMAIN = te.encode("fort:fsv:note-mac:v1:");
const MLKEM_CT_LEN = 1088;
// Plaintext: asset(32) || tweak(32) || blinding(32) || value_u128_le(16) = 112 bytes
const VAULT_PT_LEN = 112;
const VAULT_MAC_LEN = 32;
export const VAULT_SINGLE_ENV_LEN = 4 + MLKEM_CT_LEN + VAULT_PT_LEN + VAULT_MAC_LEN; // 1236 bytes

const DOM_FS_NOTE = 0x46545301;
const DOM_FS_NF = 0x46545302;
const DOM_FS_CLAIM = 0x46545306;
const DOM_FS_CLAIM_NF = 0x46545307;
const ZERO_32 = new Uint8Array(32);

export const VAULT_KIND_NATIVE_FORT = 0;
export const VAULT_KIND_FRC20 = 1;
export const VAULT_KIND_FRC34_ESCROW = 2;
export const VAULT_KIND_FRC34_LEGACY = 3;

export interface OwnedVaultNote {
  leafIndex: number;
  assetBytes: Uint8Array;
  assetAddress: string;
  assetHash: Uint8Array;
  commitment: Uint8Array;
  nullifier: Uint8Array;
  nullifierHex: string;
  tweak: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}

export interface VaultSyncState {
  domainSeparator: Uint8Array;
  tree: ShieldedMapTree;
  ownedNotes: OwnedVaultNote[];
  balancesByAsset: Map<string, bigint>;
  lastSyncedHeight: number;
}

interface VolatileVaultCache {
  domainSeparator: Uint8Array | null;
  lastSyncedHeight: number;
  seenLogKeys: Set<string>;
  tree: ShieldedMapTree;
  ownedByLeaf: Map<number, OwnedVaultNote>;
  spentNullifiers: Set<string>;
}

const volatileVaultCaches = new Map<string, VolatileVaultCache>();

export function clearVolatileVaultCache(): void {
  for (const c of volatileVaultCaches.values()) {
    c.ownedByLeaf.clear();
    c.spentNullifiers.clear();
    c.seenLogKeys.clear();
  }
  volatileVaultCaches.clear();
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

function encodeFip4BytesBuf(data: Uint8Array): Uint8Array {
  if (data.length > 65535) throw new Error("FIP-4 bytes exceeds u16 cap");
  const out = new Uint8Array(2 + data.length);
  new DataView(out.buffer).setUint16(0, data.length, true);
  out.set(data, 2);
  return out;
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

function randomCanonicalDigest(): Uint8Array {
  const out = new Uint8Array(32);
  crypto.getRandomValues(out);
  return zkPoseidon2HashBytes(out);
}

export function deriveVaultNoteCommitment(
  domainSep: Uint8Array,
  assetHash: Uint8Array,
  stealth: Uint8Array,
  value: bigint,
  blinding: Uint8Array
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FS_NOTE, [
    domainSep,
    assetHash,
    stealth,
    zkU128ToLimbs5Pad8(value),
    blinding,
  ]);
}

export function deriveVaultNullifier(
  domainSep: Uint8Array,
  spendSk: Uint8Array,
  cm: Uint8Array
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FS_NF, [domainSep, spendSk, cm]);
}

/** Seals a single `FSV\x01` ShieldedAssetVault note slot (1,236 bytes) to `viewingEk`. */
export function sealVaultNoteEnvelope(params: {
  viewingEk: Uint8Array;
  assetBytes: Uint8Array;
  tweak: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}): Uint8Array {
  if (params.assetBytes.length !== 32) throw new Error("assetBytes must be 32 bytes");
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(params.viewingEk);
  const pt = new Uint8Array(VAULT_PT_LEN);
  pt.set(params.assetBytes, 0);
  pt.set(params.tweak, 32);
  pt.set(params.blinding, 64);
  pt.set(libU128le(params.value), 96);
  const ks = shake256(concatBytes(VAULT_ENC_KEYSTREAM_DOMAIN, sharedSecret, cipherText), {
    dkLen: VAULT_PT_LEN,
  });
  const ct = new Uint8Array(VAULT_PT_LEN);
  for (let i = 0; i < VAULT_PT_LEN; i++) ct[i] = pt[i] ^ ks[i];
  const mac = sha3_256(concatBytes(VAULT_ENC_MAC_DOMAIN, sharedSecret, cipherText, ct));
  return concatBytes(VAULT_NOTE_MAGIC, cipherText, ct, mac);
}

/** Trial-decrypts 1 or 2 concatenated `FSV\x01` note slots using `viewingDk`. */
export function tryOpenVaultNoteEnvelopes(
  viewingDk: Uint8Array,
  blob: Uint8Array
): Array<{
  slotIndex: number;
  assetBytes: Uint8Array;
  tweak: Uint8Array;
  blinding: Uint8Array;
  value: bigint;
}> {
  const out: Array<{
    slotIndex: number;
    assetBytes: Uint8Array;
    tweak: Uint8Array;
    blinding: Uint8Array;
    value: bigint;
  }> = [];
  if (blob.length < VAULT_SINGLE_ENV_LEN) return out;
  const maxSlots = Math.min(2, Math.floor(blob.length / VAULT_SINGLE_ENV_LEN));
  for (let slotIndex = 0; slotIndex < maxSlots; slotIndex++) {
    const off = slotIndex * VAULT_SINGLE_ENV_LEN;
    if (!constantTimeEqual(blob.subarray(off, off + 4), VAULT_NOTE_MAGIC)) continue;
    const kemCt = blob.subarray(off + 4, off + 4 + MLKEM_CT_LEN);
    const ct = blob.subarray(off + 4 + MLKEM_CT_LEN, off + 4 + MLKEM_CT_LEN + VAULT_PT_LEN);
    const mac = blob.subarray(
      off + 4 + MLKEM_CT_LEN + VAULT_PT_LEN,
      off + VAULT_SINGLE_ENV_LEN
    );
    try {
      const sharedSecret = ml_kem768.decapsulate(kemCt, viewingDk);
      const expectedMac = sha3_256(concatBytes(VAULT_ENC_MAC_DOMAIN, sharedSecret, kemCt, ct));
      if (!constantTimeEqual(mac, expectedMac)) continue;
      const ks = shake256(concatBytes(VAULT_ENC_KEYSTREAM_DOMAIN, sharedSecret, kemCt), {
        dkLen: VAULT_PT_LEN,
      });
      const pt = new Uint8Array(VAULT_PT_LEN);
      for (let i = 0; i < VAULT_PT_LEN; i++) pt[i] = ct[i] ^ ks[i];
      out.push({
        slotIndex,
        assetBytes: pt.slice(0, 32),
        tweak: pt.slice(32, 64),
        blinding: pt.slice(64, 96),
        value: readU128le(pt, 96),
      });
    } catch {
      // Not addressed to this viewing key
    }
  }
  return out;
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

function decodeFip4BytesAt(data: Uint8Array, offset: number): { bytes: Uint8Array; next: number } {
  if (offset + 2 > data.length) return { bytes: new Uint8Array(0), next: data.length };
  const len = new DataView(data.buffer, data.byteOffset + offset, 2).getUint16(0, true);
  if (offset + 2 + len <= data.length) {
    return { bytes: new Uint8Array(data.subarray(offset + 2, offset + 2 + len)), next: offset + 2 + len };
  }
  return { bytes: new Uint8Array(0), next: data.length };
}

function decodeLogArgsBytes(log: any): Uint8Array {
  if (typeof log?.args_hex === "string" && log.args_hex.length > 0) {
    return hexToBytes(log.args_hex);
  }
  const raw =
    typeof log?.data_hex === "string"
      ? hexToBytes(log.data_hex)
      : Array.isArray(log?.data)
        ? Uint8Array.from(log.data)
        : new Uint8Array(0);
  if (raw.length >= 3) {
    const nameLen = new DataView(raw.buffer, raw.byteOffset, 2).getUint16(0, true);
    if (nameLen >= 1 && nameLen <= 128 && 3 + nameLen <= raw.length) {
      return raw.subarray(3 + nameLen);
    }
  }
  return raw;
}

/** Reads `claimAmount(cc)` and `claimAsset(cc)` directly on-chain from `ShieldedAssetVault`. */
export async function queryVaultClaimOnchain(
  network: NetworkConfig,
  vaultAddress: string,
  claimCommitment: Uint8Array
): Promise<{ amount: bigint; assetBytes: Uint8Array; assetAddress: string }> {
  const [amtRaw, assetRaw] = await Promise.all([
    callContractRaw(
      network,
      vaultAddress,
      concatBytes(fip4Selector("claimAmount(bytes32)"), claimCommitment)
    ),
    callContractRaw(
      network,
      vaultAddress,
      concatBytes(fip4Selector("claimAsset(bytes32)"), claimCommitment)
    ),
  ]);
  const amount = amtRaw.length >= 16 ? readU128le(amtRaw, 0) : 0n;
  const assetBytes = assetRaw.length >= 32 ? assetRaw.slice(0, 32) : new Uint8Array(32);
  const assetAddress = assetBytes.some((b) => b !== 0) ? encodeFortAddress(assetBytes) : "";
  return { amount, assetBytes, assetAddress };
}

/** Reads `escrowClaimAmount(cc)` directly on-chain from an `IFRC34Escrow` token. */
export async function queryFrc34EscrowClaimAmount(
  network: NetworkConfig,
  tokenAddress: string,
  claimCommitment: Uint8Array
): Promise<bigint> {
  const amtRaw = await callContractRaw(
    network,
    tokenAddress,
    concatBytes(fip4Selector("escrowClaimAmount(bytes32)"), claimCommitment)
  );
  return amtRaw.length >= 16 ? readU128le(amtRaw, 0) : 0n;
}

/** Reads `assetKind(tag32)` from `ShieldedAssetVault` (1 = FRC20, 2 = FRC34Escrow, 3 = FRC34Legacy). */
export async function queryVaultAssetKind(
  network: NetworkConfig,
  vaultAddress: string,
  assetAddress: string
): Promise<number> {
  const assetBytes = decodeFortAddress(assetAddress);
  const raw = await callContractRaw(
    network,
    vaultAddress,
    concatBytes(fip4Selector("assetKind(tag32)"), assetBytes)
  );
  return raw.length >= 1 ? raw[raw.length - 1] : VAULT_KIND_FRC20;
}

/**
 * Incrementally replays all 5 `ShieldedAssetVault` events from `/logs` (matching `specs/VAULT-NOTES.md`),
 * rebuilds the depth-20 KoalaBear Poseidon2 Merkle tree, trial-decrypts `FSV\x01` notes owned by
 * `account`, verifies every commitment and nullifier on-chain, and returns unspent vault notes.
 */
export async function syncVaultAccountState(
  network: NetworkConfig,
  vaultAddress: string,
  account: FortitudeAccount
): Promise<VaultSyncState> {
  await ensureFortZkReady();
  const cacheKey = `${network.chainId}:${vaultAddress.toLowerCase()}:${account.address.toLowerCase()}`;
  let cache = volatileVaultCaches.get(cacheKey);
  if (!cache) {
    cache = {
      domainSeparator: null,
      lastSyncedHeight: 0,
      seenLogKeys: new Set(),
      tree: new ShieldedMapTree(),
      ownedByLeaf: new Map(),
      spentNullifiers: new Set(),
    };
    volatileVaultCaches.set(cacheKey, cache);
  }

  if (!cache.domainSeparator) {
    cache.domainSeparator = await queryContractDomainSeparator(network, vaultAddress);
  }
  const domainSep = cache.domainSeparator;
  const spendSk = deriveFrcKoalaSpendSk(account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);

  let tipHeight = cache.lastSyncedHeight;
  try {
    const stRes = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rpcUrl: network.rpcUrl, path: "/status", method: "GET" }),
    });
    if (stRes.ok) {
      const st = await stRes.json();
      tipHeight = Number(st?.finalized_height ?? st?.height ?? tipHeight);
    }
  } catch {
    // fallback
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
        path: `/logs?address=${encodeURIComponent(vaultAddress)}&from_block=${fromBlock}&to_block=${toBlock}&limit=500`,
        method: "GET",
      }),
    });
    if (!res.ok) {
      throw new Error(`Fortitude /logs HTTP ${res.status} while syncing ShieldedAssetVault`);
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
      const args = decodeLogArgsBytes(log);
      let outCms: Uint8Array[] = [];
      let encNotes: Uint8Array = new Uint8Array(0);
      let eventAsset: Uint8Array | null = null;
      let eventAssetHash: Uint8Array | null = null;

      // Exact offsets from `fortswap-ri/specs/VAULT-NOTES.md` §3
      if (evName === "ShieldedDeposited" && args.length >= 146) {
        eventAsset = args.slice(0, 32);
        outCms = [args.slice(32, 64), args.slice(64, 96)];
        encNotes = decodeFip4BytesAt(args, 144).bytes;
      } else if (evName === "ShieldedNoteTransferred" && args.length >= 194) {
        eventAssetHash = args.slice(0, 32);
        outCms = [args.slice(96, 128), args.slice(128, 160)];
        encNotes = decodeFip4BytesAt(args, 192).bytes;
      } else if (evName === "ShieldedPoolFunded" && args.length >= 210) {
        eventAsset = args.slice(32, 64);
        outCms = [args.slice(128, 160)];
        encNotes = decodeFip4BytesAt(args, 208).bytes;
      } else if (evName === "ShieldedClaimMinted" && args.length >= 210) {
        eventAsset = args.slice(64, 96);
        outCms = [args.slice(96, 128), args.slice(128, 160)];
        encNotes = decodeFip4BytesAt(args, 208).bytes;
      } else if (evName === "ShieldedWithdrawn" && args.length >= 178) {
        eventAsset = args.slice(0, 32);
        outCms = [args.slice(96, 128)];
        encNotes = decodeFip4BytesAt(args, 176).bytes;
      } else {
        continue;
      }

      const leafIndices: number[] = [];
      for (const cm of outCms) {
        leafIndices.push(cache.tree.insert(cm));
      }

      const opened = tryOpenVaultNoteEnvelopes(account.viewingDk, encNotes);
      for (const note of opened) {
        if (note.slotIndex >= outCms.length) continue;
        if (eventAsset && !constantTimeEqual(note.assetBytes, eventAsset)) continue;
        const assetHash = zkPoseidon2HashBytes(note.assetBytes);
        if (eventAssetHash && !constantTimeEqual(assetHash, eventAssetHash)) continue;
        const expectedCm = outCms[note.slotIndex];
        const stealth = deriveFrcStealthOwner(ownerPk, note.tweak);
        const computedCm = deriveVaultNoteCommitment(
          domainSep,
          assetHash,
          stealth,
          note.value,
          note.blinding
        );
        if (!constantTimeEqual(computedCm, expectedCm)) continue;
        const nf = deriveVaultNullifier(domainSep, spendSk, expectedCm);
        const leafIndex = leafIndices[note.slotIndex];
        cache.ownedByLeaf.set(leafIndex, {
          leafIndex,
          assetBytes: note.assetBytes,
          assetAddress: encodeFortAddress(note.assetBytes),
          assetHash,
          commitment: expectedCm,
          nullifier: nf,
          nullifierHex: bytesToHex(nf),
          tweak: note.tweak,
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

  const unspent: OwnedVaultNote[] = [];
  const balancesByAsset = new Map<string, bigint>();
  const selIsNull = fip4Selector("isNullified(bytes32)");
  for (const note of cache.ownedByLeaf.values()) {
    if (note.value <= 0n || cache.spentNullifiers.has(note.nullifierHex)) continue;
    const ret = await callContractRaw(network, vaultAddress, concatBytes(selIsNull, note.nullifier));
    const spent = ret.length >= 1 && ret[ret.length - 1] !== 0;
    if (spent) {
      cache.spentNullifiers.add(note.nullifierHex);
    } else {
      unspent.push(note);
      const k = note.assetAddress.toLowerCase();
      balancesByAsset.set(k, (balancesByAsset.get(k) ?? 0n) + note.value);
    }
  }
  unspent.sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));

  return {
    domainSeparator: domainSep,
    tree: cache.tree,
    ownedNotes: unspent,
    balancesByAsset,
    lastSyncedHeight: cache.lastSyncedHeight,
  };
}

/**
 * Builds `ShieldedAssetVault.shieldedClaimToNote` locally in WASM RAM (ephemeral caller).
 * Reads `claimAmount` and `claimAsset` directly on-chain so callers don't need to supply amounts.
 */
export async function buildVaultClaimToNoteEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  vaultAddress: string;
  claimLabel?: string;
  origin?: string;
  claimSecretHex?: string;
  claimNonceHex?: string;
  expectedAmount?: bigint;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash: string;
  gasLimit?: number;
}): Promise<{
  envelope: ShieldedTxEnvelope;
  verifierIdHex: string;
  codeHash: string;
  assetAddress: string;
  amount: bigint;
  claimCommitmentHex: string;
  claimNonceHex: string;
}> {
  await ensureFortZkReady();
  const domainSep = await queryContractDomainSeparator(args.network, args.vaultAddress);
  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);

  let claimSecret: Uint8Array;
  let claimNonce: Uint8Array;
  if (args.claimLabel && args.claimLabel.trim()) {
    const scoped = namespaceClaimLabel(args.claimLabel, args.origin);
    claimSecret = deriveWalletClaimSecret(spendSk, scoped);
    claimNonce =
      args.claimNonceHex && args.claimNonceHex.trim()
        ? hexToBytes(args.claimNonceHex)
        : deriveDeterministicClaimNonce(spendSk, domainSep, scoped);
  } else if (args.claimSecretHex && args.claimSecretHex.trim() && args.claimNonceHex) {
    claimSecret = hexToBytes(args.claimSecretHex);
    claimNonce = hexToBytes(args.claimNonceHex);
  } else {
    throw new Error("fortswap_claim_to_vault_note requires `claim_label` (or legacy `claim_secret_hex` + `claim_nonce_hex`).");
  }

  const claimCommitment = zkPoseidon2Sponge(DOM_FS_CLAIM, [domainSep, claimSecret, claimNonce]);
  const claimNf = zkPoseidon2Sponge(DOM_FS_CLAIM_NF, [domainSep, claimSecret, claimCommitment]);

  const onchain = await queryVaultClaimOnchain(args.network, args.vaultAddress, claimCommitment);
  if (onchain.amount <= 0n || !onchain.assetAddress) {
    throw new Error(
      `Vault claim 0x${bytesToHex(claimCommitment).slice(0, 12)}… has 0 owed on-chain (already redeemed or not yet opened).`
    );
  }
  if (args.expectedAmount !== undefined && args.expectedAmount !== onchain.amount) {
    throw new Error(
      `Claim amount mismatch: requested ${args.expectedAmount.toString()}, on-chain claimAmount is ${onchain.amount.toString()}.`
    );
  }

  const resolved = await resolveVerifiedCircuit(
    args.network,
    args.vaultAddress,
    "shieldedClaimToNote",
    undefined,
    true
  );

  const assetHash = zkPoseidon2HashBytes(onchain.assetBytes);
  const outTweak0 = randomCanonicalDigest();
  const outBlind0 = randomCanonicalDigest();
  const outStealth0 = deriveFrcStealthOwner(ownerPk, outTweak0);
  const outCm0 = deriveVaultNoteCommitment(domainSep, assetHash, outStealth0, onchain.amount, outBlind0);

  const outTweak1 = randomCanonicalDigest();
  const outBlind1 = randomCanonicalDigest();
  const outStealth1 = deriveFrcStealthOwner(ownerPk, outTweak1);
  const outCm1 = deriveVaultNoteCommitment(domainSep, assetHash, outStealth1, 0n, outBlind1);

  const env0 = sealVaultNoteEnvelope({
    viewingEk: args.account.viewingEk,
    assetBytes: onchain.assetBytes,
    tweak: outTweak0,
    blinding: outBlind0,
    value: onchain.amount,
  });
  const env1 = sealVaultNoteEnvelope({
    viewingEk: args.account.viewingEk,
    assetBytes: onchain.assetBytes,
    tweak: outTweak1,
    blinding: outBlind1,
    value: 0n,
  });
  const encryptedNotes = concatBytes(env0, env1);
  const auxHash = zkPoseidon2HashBytes(encryptedNotes);

  const proved = proveForlicaCircuit(resolved.circuit, args.vaultAddress, {
    privateDigests: {
      claimSecret,
      claimNonce,
      outStealth0,
      outBlind0,
      outStealth1,
      outBlind1,
    },
    privateU128s: {
      valOut0: onchain.amount,
      valOut1: 0n,
    },
    publicBytes32: {
      domainSep,
      assetHash,
      claimCommitment,
      claimNf,
      outCm0,
      outCm1,
      auxHash,
    },
    publicU128s: {
      amount: onchain.amount,
    },
    zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
  });

  const sel = fip4Selector(
    "shieldedClaimToNote(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
  );
  const payload = concatBytes(
    sel,
    domainSep,
    assetHash,
    claimCommitment,
    claimNf,
    outCm0,
    outCm1,
    libU128le(onchain.amount),
    auxHash,
    encodeFip4BytesBuf(encryptedNotes),
    encodeL2Proof(proved.proof)
  );
  const gasLimit = Math.min(10_000_000, Math.max(100_000, args.gasLimit ?? 6_000_000));
  const envelope = buildFortShieldedContractCall({
    account: args.account,
    spends: args.l1Spends,
    contractAddress: args.vaultAddress,
    payload,
    fee: fortShieldedCallFee(gasLimit),
    gasLimit,
    scoped: false, // B3: ephemeral caller so claim redemption is never linked to router tag
    anchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
  });

  return {
    envelope,
    verifierIdHex: bytesToHex(proved.verifierId),
    codeHash: resolved.codeHash ?? "",
    assetAddress: onchain.assetAddress,
    amount: onchain.amount,
    claimCommitmentHex: bytesToHex(claimCommitment),
    claimNonceHex: bytesToHex(claimNonce),
  };
}

/**
 * Builds `ShieldedAssetVault.shieldedWithdraw` locally in WASM RAM (ephemeral caller).
 * - Checks `isValidRoot(tree.root())` before proving.
 * - Selects up to 2 unspent Vault notes for `assetAddress`.
 * - Defaults recipient to the user's token-scoped tag (FRC-20/WFORT) or a fresh deterministic
 *   wallet-held token escrow claim (FRC-34Escrow).
 */
export async function buildVaultWithdrawEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  vaultAddress: string;
  assetAddress: string;
  amount: bigint;
  /** Optional explicit 32-byte recipient tag or token claim commitment. */
  recipientOrClaimHex?: string;
  /** Optional explicit label for FRC-34 escrow exit claim (for deterministic recovery). */
  tokenClaimLabel?: string;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash: string;
  gasLimit?: number;
}): Promise<{
  envelope: ShieldedTxEnvelope;
  verifierIdHex: string;
  codeHash: string;
  assetKind: number;
  amount: bigint;
  recipientOrClaimHex: string;
  tokenClaim?: {
    claimLabel: string;
    claimNonceHex: string;
    claimCommitmentHex: string;
    domainSepHex: string;
  };
}> {
  await ensureFortZkReady();
  const state = await syncVaultAccountState(args.network, args.vaultAddress, args.account);
  const resolved = await resolveVerifiedCircuit(
    args.network,
    args.vaultAddress,
    "shieldedWithdraw",
    undefined,
    true
  );

  const assetLower = args.assetAddress.trim().toLowerCase();
  const matchingNotes = state.ownedNotes.filter((n) => n.assetAddress.toLowerCase() === assetLower);
  let in0: OwnedVaultNote | undefined = matchingNotes.find((n) => n.value >= args.amount);
  let in1: OwnedVaultNote | undefined;
  if (!in0) {
    if (matchingNotes.length >= 2 && matchingNotes[0].value + matchingNotes[1].value >= args.amount) {
      in0 = matchingNotes[0];
      in1 = matchingNotes[1];
    } else {
      throw new Error(
        `Insufficient ShieldedAssetVault note balance for ${args.assetAddress} (max 2 notes per shieldedWithdraw).`
      );
    }
  }

  const anchorRoot = state.tree.root();
  const validRootRet = await callContractRaw(
    args.network,
    args.vaultAddress,
    concatBytes(fip4Selector("isValidRoot(bytes32)"), anchorRoot)
  );
  if (validRootRet.length === 0 || validRootRet[validRootRet.length - 1] === 0) {
    throw new Error("Local ShieldedAssetVault Merkle root does not match on-chain isValidRoot().");
  }

  const assetKind = await queryVaultAssetKind(args.network, args.vaultAddress, args.assetAddress);
  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);
  const domainSep = state.domainSeparator;
  const assetBytes = decodeFortAddress(args.assetAddress);
  const assetHash = zkPoseidon2HashBytes(assetBytes);

  let recipientOrClaim: Uint8Array;
  let tokenClaim:
    | { claimLabel: string; claimNonceHex: string; claimCommitmentHex: string; domainSepHex: string }
    | undefined;

  if (args.recipientOrClaimHex && args.recipientOrClaimHex.trim()) {
    recipientOrClaim = hexToBytes(args.recipientOrClaimHex);
    if (recipientOrClaim.length !== 32) {
      throw new Error("recipientOrClaimHex must be 32 bytes.");
    }
  } else if (assetKind === VAULT_KIND_FRC20) {
    recipientOrClaim = await getFortShieldedContractTag(args.account, args.assetAddress);
  } else if (assetKind === VAULT_KIND_FRC34_ESCROW) {
    const label = args.tokenClaimLabel || `vault-exit-${bytesToHex(randomCanonicalDigest()).slice(0, 12)}`;
    const computed = await computeWalletClaimCommitment({
      network: args.network,
      account: args.account,
      contractAddress: args.assetAddress,
      claimLabel: label,
    });
    recipientOrClaim = hexToBytes(computed.claimCommitmentHex);
    tokenClaim = {
      claimLabel: label,
      claimNonceHex: computed.claimNonceHex,
      claimCommitmentHex: computed.claimCommitmentHex,
      domainSepHex: computed.domainSepHex,
    };
  } else {
    throw new Error(`Unsupported assetKind ${assetKind} for shieldedWithdraw.`);
  }
  const recipientHash = zkPoseidon2HashBytes(recipientOrClaim);

  const path0 = state.tree.merklePath(in0.leafIndex);
  const active1 = Boolean(in1);
  const in1Tweak = in1 ? in1.tweak : randomCanonicalDigest();
  const in1Blind = in1 ? in1.blinding : randomCanonicalDigest();
  const in1Val = in1 ? in1.value : 0n;
  const in1Stealth = deriveFrcStealthOwner(ownerPk, in1Tweak);
  const in1Cm = in1
    ? in1.commitment
    : deriveVaultNoteCommitment(domainSep, assetHash, in1Stealth, 0n, in1Blind);
  const nf1 = in1 ? in1.nullifier : deriveVaultNullifier(domainSep, spendSk, in1Cm);
  const path1 = in1 ? state.tree.merklePath(in1.leafIndex) : path0;

  const valChange = in0.value + in1Val - args.amount;
  const chTweak = randomCanonicalDigest();
  const chBlind = randomCanonicalDigest();
  const chStealth = deriveFrcStealthOwner(ownerPk, chTweak);
  const changeCm = deriveVaultNoteCommitment(domainSep, assetHash, chStealth, valChange, chBlind);

  const encryptedNotes = sealVaultNoteEnvelope({
    viewingEk: args.account.viewingEk,
    assetBytes,
    tweak: chTweak,
    blinding: chBlind,
    value: valChange,
  });
  const auxHash = zkPoseidon2HashBytes(encryptedNotes);

  const proved = proveForlicaCircuit(resolved.circuit, args.vaultAddress, {
    privateDigests: {
      spendSk,
      tweak0: in0.tweak,
      blind0: in0.blinding,
      tweak1: in1Tweak,
      blind1: in1Blind,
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
      assetHash,
      recipientHash,
      domainSep,
      anchorRoot,
      nf0: in0.nullifier,
      nf1,
      changeCm,
      auxHash,
    },
    publicU128s: {
      amount: args.amount,
    },
    zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
  });

  const sel = fip4Selector(
    "shieldedWithdraw(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
  );
  const payload = concatBytes(
    sel,
    assetBytes,
    assetHash,
    recipientOrClaim,
    recipientHash,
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
    contractAddress: args.vaultAddress,
    payload,
    fee: fortShieldedCallFee(gasLimit),
    gasLimit,
    scoped: false, // B3: ephemeral caller
    anchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
  });

  return {
    envelope,
    verifierIdHex: bytesToHex(proved.verifierId),
    codeHash: resolved.codeHash ?? "",
    assetKind,
    amount: args.amount,
    recipientOrClaimHex: bytesToHex(recipientOrClaim),
    tokenClaim,
  };
}

/**
 * Helper used by `fortswap_vault_withdraw` (`settle_to_wallet: true`) and `fortswap_redeem_claim`
 * to finish redeeming an FRC-34 escrow claim into wallet FRC-34 notes with ephemeral caller.
 */
export async function buildVaultSettleFrc34Envelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  tokenAddress: string;
  claimLabel: string;
  claimNonceHex: string;
  amount?: bigint;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash: string;
  gasLimit?: number;
}) {
  return buildFrc34ClaimFromEscrowEnvelope({
    network: args.network,
    account: args.account,
    tokenAddress: args.tokenAddress,
    claimLabel: args.claimLabel,
    claimNonceHex: args.claimNonceHex,
    amount: args.amount,
    l1Spends: args.l1Spends,
    l1AnchorRoot: args.l1AnchorRoot,
    chainId: args.chainId,
    genesisHash: args.genesisHash,
    gasLimit: args.gasLimit,
  });
}
