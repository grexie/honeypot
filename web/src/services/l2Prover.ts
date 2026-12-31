/**
 * Honeypot — Zero-Custody FRC-2634 Scoped Permit, Claim Commitments (B2) & Verified L2 Prover (B1)
 *
 * Constructs Plonky3 `Fip114L2Air` STARK proofs strictly inside Honeypot's local browser
 * WASM enclave (`fort_zk.wasm`) using Fortscan-verified + live on-chain `code_hash`-checked
 * circuit descriptors and ABIs. `spend_sk`, claim secrets, and note secrets NEVER leave Honeypot RAM.
 */

import {
  computeFrcDomainSeparator,
  decodeFortAddress,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  encodeAbiParam,
  encodeCall,
  encodeL2Proof,
  fip4Selector,
  u128le,
  u64le,
  zkPoseidon2Compress,
  zkPoseidon2HashBytes,
  zkPoseidon2Sponge,
  zkProveFip114L2,
  zkU128ToLimbs5Pad8,
  type CompiledForlicaCircuitJson,
  type Fip4AbiEntry,
  type Fip4ContractAbi,
  type L2MerklePathStep,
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
import { PINNED_TYPED_ACTION_VERIFIER_IDS, resolveVerifiedCircuit } from "./verifiedCircuits";
import scopedPermitCircuitsRaw from "./scopedPermitCircuit.json";

const SCOPED_PERMIT_CIRCUITS = scopedPermitCircuitsRaw as unknown as readonly CompiledForlicaCircuitJson[];

const DOM_FRC2634_SCOPED_SCOPE = 0x46542606;
const DOM_FRC2634_SCOPED_NF = 0x46542607;
const DOM_FRC2634_SCOPED_DIGEST = 0x46542608;
export const DOM_WALLET_CLAIM_SECRET = 0x46545343; // "FTSC" — deterministic wallet-held claim secret
export const DOM_WALLET_CLAIM_NONCE = 0x46545344; // "FTSD" — deterministic seed-recoverable claim nonce
export const DOM_CONTRACT_SPEND_SK = 0x4654534b; // "FTSK" — per-(chainId, contractAddress) isolated spend key (`Grok WALLET-001`)
/**
 * Explicitly audited Poseidon2 domains permitted ONLY with contract-scoped `$wallet.contractSpendSk`
 * in generic L2 derivations (`Grok WALLET-001`, `WALLET-006`). Global `$wallet.spendSk` is NEVER allowed.
 */
export const AUDITED_CONTRACT_SPEND_SK_POSEIDON2_DOMAINS = new Set<number>([
  0x46545201, // Audited contract-scoped tag/deposit nullifier domain
  0x46544c32, // "FTL2" — audited contract-scoped generic L2 app nullifier/commitment domain
]);
const DOM_FS_CLAIM = 0x46545306;
const ZERO_32 = new Uint8Array(32);
const SHIELDED_TREE_DEPTH = 20;

export interface HoneypotForlicaWitness {
  privateDigests?: Record<string, Uint8Array | string>;
  privateU128s?: Record<string, bigint>;
  privateBools?: Record<string, boolean>;
  privateMerklePaths?: Record<string, readonly L2MerklePathStep[]>;
  publicBytes32?: Record<string, Uint8Array | string>;
  publicU128s?: Record<string, bigint>;
  publicU64s?: Record<string, bigint>;
  zkBlindingSeedHex?: string;
}

function asBytes32(v: Uint8Array | string, label: string): Uint8Array {
  const b = v instanceof Uint8Array ? v : hexToBytes(v);
  if (b.length !== 32) {
    throw new Error(`Expected 32 bytes for '${label}', got ${b.length}`);
  }
  return b;
}

function asU128(v: bigint | number | string, label: string): bigint {
  const bi = typeof v === "bigint" ? v : BigInt(v);
  if (bi < 0n || bi > (1n << 128n) - 1n) {
    throw new RangeError(`uint128 '${label}' out of range: ${bi.toString()}`);
  }
  return bi;
}

function asU64(v: bigint | number | string, label: string): bigint {
  const bi = typeof v === "bigint" ? v : BigInt(v);
  if (bi < 0n || bi > (1n << 64n) - 1n) {
    throw new RangeError(`u64 '${label}' out of range: ${bi.toString()}`);
  }
  return bi;
}

/**
 * Protocol V15 (`FTL2ST02`/`FTL2PF02`, `ZK-010`, `Grok WALLET-001`) Forlica circuit prover.
 * Unconditionally binds EVERY L2 proof cryptographically to `(chainId, contractAddress)` (`FTL2PF02`).
 * Legacy unbound `FTL2ST01`/`FTL2PF01` proving is permanently disabled.
 */
export function proveHoneypotForlicaCircuit(
  circuit: CompiledForlicaCircuitJson,
  contractAddress: string,
  witness: HoneypotForlicaWitness,
  opts: { chainId: number; statementVersion?: 2 }
): ReturnType<typeof zkProveFip114L2> {
  if ((opts as { statementVersion?: number } | undefined)?.statementVersion === 1) {
    throw new Error(
      "Security block: legacy unbound FTL2ST01 L2 proving is disabled; contract-bound FTL2ST02 (Protocol V15) is unconditionally required."
    );
  }
  if (!opts || !Number.isSafeInteger(opts.chainId) || opts.chainId <= 0) {
    throw new Error(
      "Security block: proveHoneypotForlicaCircuit requires a positive chainId to enforce contract-bound FTL2ST02/FTL2PF02 proofs."
    );
  }

  const zeroHex = "00".repeat(32);
  const initRegs = Array<string>(8).fill(zeroHex);
  const values = Array<string>(8).fill("0");
  let activeFlag = false;
  let maxWd = 0;
  let maxMp = 0;
  for (const pb of circuit.private_bindings as Array<Record<string, any>>) {
    if ("WitnessDigest" in pb) maxWd = Math.max(maxWd, pb.WitnessDigest.witness_idx + 1);
    if ("MerklePath20" in pb) maxMp = Math.max(maxMp, pb.MerklePath20.path_idx + 1);
  }
  const digests = Array<string>(maxWd).fill(zeroHex);
  const merklePaths: Array<Array<[boolean, string]>> = Array.from({ length: maxMp }, () => []);

  for (const pb of circuit.private_bindings as Array<Record<string, any>>) {
    if ("InitReg" in pb) {
      const { name, reg_idx } = pb.InitReg;
      const v = witness.privateDigests?.[name];
      if (!v) throw new Error(`missing private digest '${name}'`);
      initRegs[reg_idx] = bytesToHex(asBytes32(v, name));
    } else if ("WitnessDigest" in pb) {
      const { name, witness_idx } = pb.WitnessDigest;
      const v = witness.privateDigests?.[name];
      if (!v) throw new Error(`missing private digest '${name}'`);
      digests[witness_idx] = bytesToHex(asBytes32(v, name));
    } else if ("Uint128Val" in pb) {
      const { name, val_idx } = pb.Uint128Val;
      if (typeof name === "string" && name.startsWith("__pub_")) {
        const pubName = name.slice("__pub_".length);
        const v =
          witness.publicU128s?.[pubName] !== undefined
            ? asU128(witness.publicU128s[pubName], pubName)
            : witness.publicU64s?.[pubName] !== undefined
              ? asU64(witness.publicU64s[pubName], pubName)
              : undefined;
        if (v === undefined) throw new Error(`missing public integer '${pubName}'`);
        values[val_idx] = v.toString();
      } else {
        const v = witness.privateU128s?.[name];
        if (v === undefined) throw new Error(`missing private uint128 '${name}'`);
        values[val_idx] = asU128(v, name).toString();
      }
    } else if ("ActiveBool" in pb) {
      const v = witness.privateBools?.[pb.ActiveBool.name];
      if (v === undefined) throw new Error(`missing private bool '${pb.ActiveBool.name}'`);
      activeFlag = Boolean(v);
    } else if ("MerklePath20" in pb) {
      const { name, path_idx } = pb.MerklePath20;
      const p = witness.privateMerklePaths?.[name];
      if (!p) throw new Error(`missing private merkle20 '${name}'`);
      if (p.length !== SHIELDED_TREE_DEPTH) {
        throw new RangeError(`merkle20 '${name}' must have ${SHIELDED_TREE_DEPTH} levels (got ${p.length})`);
      }
      merklePaths[path_idx] = p.map(([dir, sib], lv) => [
        Boolean(dir),
        bytesToHex(asBytes32(sib, `${name}[${lv}]`)),
      ]);
    } else {
      throw new Error(`unrecognized Forlica private_binding variant: ${JSON.stringify(pb)}`);
    }
  }

  const contractAddrBytes = decodeFortAddress(contractAddress);
  const contractDigest = zkPoseidon2HashBytes(contractAddrBytes);
  const publicBlocksHex: string[] = [];
  for (const b of circuit.public_bindings as Array<any>) {
    if (b === "ContractAddress") {
      publicBlocksHex.push(bytesToHex(contractDigest));
    } else if (typeof b === "object" && b !== null && "CanonicalDigest" in b) {
      const pname = b.CanonicalDigest.param_name;
      const v = witness.publicBytes32?.[pname];
      if (!v) throw new Error(`missing public canonical bytes32 '${pname}'`);
      publicBlocksHex.push(bytesToHex(asBytes32(v, pname)));
    } else if (typeof b === "object" && b !== null && "HashedBytes32" in b) {
      const pname = b.HashedBytes32.param_name;
      const v = witness.publicBytes32?.[pname];
      if (!v) throw new Error(`missing public hashed bytes32 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkPoseidon2HashBytes(asBytes32(v, pname))));
    } else if (typeof b === "object" && b !== null && "Uint128Limbs" in b) {
      const pname = b.Uint128Limbs.param_name;
      const v = witness.publicU128s?.[pname];
      if (v === undefined) throw new Error(`missing public uint128 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkU128ToLimbs5Pad8(asU128(v, pname))));
    } else if (typeof b === "object" && b !== null && "ScalarU64Limbs" in b) {
      const pname = b.ScalarU64Limbs.param_name;
      const v = witness.publicU64s?.[pname];
      if (v === undefined) throw new Error(`missing public u64 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkU128ToLimbs5Pad8(asU64(v, pname))));
    } else {
      throw new Error(`unrecognized Forlica public_binding variant: ${JSON.stringify(b)}`);
    }
  }

  const req: any = {
    program: circuit.program,
    init_regs_hex: initRegs,
    digests_hex: digests,
    values,
    active_flag: activeFlag,
    merkle_paths: merklePaths,
    public_blocks_hex: publicBlocksHex,
    zk_blinding_seed_hex: witness.zkBlindingSeedHex,
    chain_id: opts!.chainId,
    contract_address_hex: bytesToHex(contractAddrBytes),
  };
  let res: ReturnType<typeof zkProveFip114L2>;
  try {
    res = zkProveFip114L2(req);
  } catch (err: any) {
    console.error("[honeypot:prover] zkProveFip114L2 failed", {
      code: "ZK_PROVE_ERROR",
      status: 0,
      reason: err?.message || circuit.function_name,
    });
    throw err;
  }
  const magic = new TextDecoder().decode(res.proof.subarray(0, 8));
  if (magic !== "FTL2PF02") {
    console.error("[honeypot:prover] invalid proof magic", {
      code: "INVALID_PROOF_MAGIC",
      status: 0,
      reason: magic,
    });
    throw new Error(
      `Security block: prover did not emit contract-bound FTL2PF02 proof (got "${magic}").`
    );
  }
  const expectedVid = circuit.verifier_id_hex.trim().replace(/^0x/i, "").toLowerCase();
  if (bytesToHex(res.verifierId).toLowerCase() !== expectedVid) {
    console.error("[honeypot:prover] verifierId mismatch", {
      code: "VERIFIER_ID_MISMATCH",
      status: 0,
      reason: circuit.function_name,
    });
    throw new Error(
      `compiled verifierId mismatch for ${circuit.function_name}: expected ${expectedVid}, got ${bytesToHex(res.verifierId)}`
    );
  }
  return res;
}

export interface DecodedPermitCallbackPreview {
  kind: "router_deposit" | "v2_swap" | "v2_claim_swap" | "v2_add_liquidity" | "v2_swap_for_fort" | "raw";
  summary: string;
  byteLength: number;
  rawHexPreview: string;
  heuristicWarning?: string;
  beneficiaryTagHex?: string;
  tokenOutTagHex?: string;
  recipientTagHex?: string;
  amountOutMin?: string;
  deadlineMs?: number;
}

function decodeU256LeLocal(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function decodeU64LeLocal(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = 7; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

/**
 * Decodes known FortSwap / FRC-2634 `callback_data_hex` payloads so users see the exact
 * recipient tag, output token, minimum output, and deadline before authorizing a permit.
 * Always attaches raw hex and flags heuristic decoding when the spender contract is unverified (`WALLET-008`).
 */
export function decodePermitCallbackPreview(
  rawHex?: string | null,
  verifiedSpenderName?: string | null
): DecodedPermitCallbackPreview | null {
  if (!rawHex || typeof rawHex !== "string") return null;
  const clean = rawHex.trim().replace(/^0x/i, "");
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const bytes = hexToBytes(clean);
  const rawHexPreview = `0x${clean}`;
  const isKnownRouter =
    typeof verifiedSpenderName === "string" &&
    /FortSwap|ShieldedAssetVault|Router/i.test(verifiedSpenderName);
  const heuristicWarning = !isKnownRouter
    ? "Heuristic length-based preview for unverified spender contract — verify exact spender address and raw hex bytes below."
    : undefined;
  if (bytes.length === 32) {
    const tagHex = bytesToHex(bytes);
    return {
      kind: "router_deposit",
      summary: `Credit Beneficiary Tag 0x${tagHex}`,
      byteLength: 32,
      rawHexPreview,
      heuristicWarning,
      beneficiaryTagHex: tagHex,
    };
  }
  if (bytes.length === 104) {
    const tokenOutTagHex = bytesToHex(bytes.slice(0, 32));
    const recipientTagHex = bytesToHex(bytes.slice(32, 64));
    const amountOutMin = decodeU256LeLocal(bytes.slice(64, 96)).toString();
    const deadlineMs = Number(decodeU64LeLocal(bytes.slice(96, 104)));
    return {
      kind: "v2_swap",
      summary: `Atomic V2 Swap -> Recipient 0x${recipientTagHex.slice(0, 12)}… (minOut ${amountOutMin})`,
      byteLength: 104,
      rawHexPreview,
      heuristicWarning,
      tokenOutTagHex,
      recipientTagHex,
      amountOutMin,
      deadlineMs,
    };
  }
  if (bytes.length === 105 && (bytes[0] === 1 || bytes[0] === 2)) {
    const tokenOutTagHex = bytesToHex(bytes.slice(1, 33));
    const claimHex = bytesToHex(bytes.slice(33, 65));
    const amountOutMin = decodeU256LeLocal(bytes.slice(65, 97)).toString();
    const deadlineMs = Number(decodeU64LeLocal(bytes.slice(97, 105)));
    return {
      kind: "v2_claim_swap",
      summary:
        bytes[0] === 1
          ? `Atomic V2 Swap -> Token Escrow Claim 0x${claimHex.slice(0, 12)}… (minOut ${amountOutMin})`
          : `Atomic V2 Swap -> Vault Shielded Claim 0x${claimHex.slice(0, 12)}… (minOut ${amountOutMin})`,
      byteLength: 105,
      rawHexPreview,
      heuristicWarning,
      tokenOutTagHex,
      recipientTagHex: claimHex,
      amountOutMin,
      deadlineMs,
    };
  }
  if ((bytes.length === 1918 || bytes.length === 1920) && (bytes[0] === 4 || bytes[0] === 5)) {
    const benefHex = bytesToHex(bytes.slice(1, 33));
    const minOut = decodeU256LeLocal(bytes.slice(33, 65)).toString();
    const payout = decodeU256LeLocal(bytes.slice(65, 97)).toString();
    const deadlineMs = Number(decodeU64LeLocal(bytes.slice(97, 105)));
    return {
      kind: "v2_swap_for_fort",
      summary:
        bytes[0] === 5
          ? `Atomic Swap -> Unwrap ${payout} native FORT (excess to Vault claim 0x${benefHex.slice(0, 12)}…, minOut ${minOut})`
          : `Atomic Swap -> Unwrap ${payout} native FORT (excess to credit tag 0x${benefHex.slice(0, 12)}…, minOut ${minOut})`,
      byteLength: bytes.length,
      rawHexPreview,
      heuristicWarning,
      beneficiaryTagHex: benefHex,
      amountOutMin: minOut,
      deadlineMs,
    };
  }
  return {
    kind: "raw",
    summary: `${bytes.length} bytes opaque callbackData (0x${clean.slice(0, 32)}${clean.length > 32 ? "…" : ""})`,
    byteLength: bytes.length,
    rawHexPreview,
  };
}

/**
 * Namespaces a user/dApp `claim_label` by dApp origin so two dApps can never collide on the same
 * claim secret/nonce (`WALLET-005`, `R4-5`).
 *
 * Security invariant:
 * - Untrusted dApps/MCP callers MUST NEVER bypass origin isolation by supplying a pre-prefixed
 *   `origin:...` label or `|` delimiter; any such label is strictly rejected unless
 *   `opts.allowInternalPreScoped === true` (wallet-internal recovery from encrypted vault only).
 */
export function namespaceClaimLabel(
  claimLabel: string,
  origin?: string | null,
  opts?: { allowInternalPreScoped?: boolean }
): string {
  const clean = claimLabel.trim();
  if (!clean) {
    throw new Error("claim_label must be 1..=128 characters.");
  }
  const hasOriginPrefix = /^origin:/i.test(clean);
  if (hasOriginPrefix || clean.includes("|")) {
    if (opts?.allowInternalPreScoped && hasOriginPrefix && clean.includes("|")) {
      // Allow pre-scoped labels up to 256 chars so valid 80..=128 char raw labels scoped
      // under `origin:mcp:hcid_...|<label>` or `origin:https://...|<label>` are never stranded (`B2`).
      if (clean.length > 256) {
        throw new Error("Pre-scoped claim_label exceeds maximum length (256 characters).");
      }
      return clean;
    }
    throw new Error(
      "Security block: untrusted claim_label must not start with 'origin:' or contain '|'."
    );
  }
  if (clean.length > 128) {
    throw new Error("claim_label must be 1..=128 characters.");
  }
  if (!origin || !origin.trim()) return clean;
  let normOrigin = origin.trim();
  try {
    const parsed = new URL(normOrigin);
    // Only extract `.origin` for standard web origins (`http:`/`https:`).
    // Custom scheme namespaces such as `mcp:<client_id>` yield `URL.origin === "null"`,
    // which would otherwise collapse every MCP client into `origin:null|...`!
    if (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.origin &&
      parsed.origin !== "null"
    ) {
      normOrigin = parsed.origin.toLowerCase();
    } else {
      normOrigin = normOrigin.replace(/\|/g, "_").toLowerCase();
    }
  } catch {
    normOrigin = normOrigin.replace(/\|/g, "_").toLowerCase();
  }
  return `origin:${normOrigin}|${clean}`;
}

/**
 * Derives a chain- and contract-isolated spend key `P(0x4654534B, spendSk, H(u64_le(chainId)), H(contractAddress))`
 * so generic third-party L2 circuits can authenticate wallet ownership for a specific `(chainId, contractAddress)`
 * without ever receiving the user's global L1/Vault/FRC-34 `spendSk` (`Grok WALLET-001`).
 */
export function deriveContractScopedSpendSk(
  spendSk: Uint8Array,
  contractAddress: string,
  chainId: number | bigint
): Uint8Array {
  const cid = typeof chainId === "bigint" ? chainId : BigInt(chainId);
  if (cid <= 0n || cid > (1n << 64n) - 1n) {
    throw new Error(`deriveContractScopedSpendSk requires a valid positive u64 chainId (got ${cid.toString()}).`);
  }
  const addrHash = zkPoseidon2HashBytes(decodeFortAddress(contractAddress));
  const chainHash = zkPoseidon2HashBytes(u64le(cid));
  return zkPoseidon2Sponge(DOM_CONTRACT_SPEND_SK, [spendSk, chainHash, addrHash]);
}

export interface ClaimSecretScope {
  chainId?: number | bigint | null;
  targetContractAddress?: string | null;
  sessionTopic?: string | null;
}

function deriveScopedClaimLabelHash(scopedLabel: string, scope?: ClaimSecretScope): Uint8Array {
  const clean = scopedLabel.trim();
  if (!clean || clean.length > 256) {
    throw new Error("claim_label must be 1..=256 characters.");
  }
  const hasScopeFields = Boolean(
    scope &&
      ((scope.chainId !== undefined && scope.chainId !== null && Number(scope.chainId) > 0) ||
        (scope.targetContractAddress && scope.targetContractAddress.trim().length > 0) ||
        (scope.sessionTopic && scope.sessionTopic.trim().length > 0))
  );
  if (!hasScopeFields) {
    return zkPoseidon2HashBytes(new TextEncoder().encode(clean));
  }
  const chainPart =
    scope?.chainId !== undefined && scope?.chainId !== null && Number(scope.chainId) > 0
      ? BigInt(scope.chainId).toString()
      : "";
  const contractPart = scope?.targetContractAddress
    ? scope.targetContractAddress.trim().toLowerCase()
    : "";
  const topicPart = scope?.sessionTopic ? scope.sessionTopic.trim() : "";
  const canonical = `claim_scope_v2\0chain=${chainPart}\0contract=${contractPart}\0topic=${topicPart}\0label=${clean}`;
  return zkPoseidon2HashBytes(new TextEncoder().encode(canonical));
}

/**
 * Derives a deterministic, per-account, wallet-local claim secret from a (possibly origin-scoped) label
 * bound to `(chainId, targetContractAddress, sessionTopic, label)` (`WALLET-002`)
 * so dApps and MCP agents never generate, hold, or transmit raw `claim_secret_hex`.
 */
export function deriveWalletClaimSecret(
  spendSk: Uint8Array,
  scopedLabel: string,
  scope?: ClaimSecretScope
): Uint8Array {
  const labelHash = deriveScopedClaimLabelHash(scopedLabel, scope);
  return zkPoseidon2Sponge(DOM_WALLET_CLAIM_SECRET, [spendSk, labelHash]);
}

/**
 * Derives a deterministic, seed-recoverable claim nonce (`P(0x46545344, spendSk, domainSep, H(scope, scopedLabel))`)
 * so claims remain recoverable from the wallet's 24-word seed even if dApp/browser storage is lost.
 */
export function deriveDeterministicClaimNonce(
  spendSk: Uint8Array,
  domainSep: Uint8Array,
  scopedLabel: string,
  scope?: ClaimSecretScope
): Uint8Array {
  const labelHash = deriveScopedClaimLabelHash(scopedLabel, scope);
  return zkPoseidon2Sponge(DOM_WALLET_CLAIM_NONCE, [spendSk, domainSep, labelHash]);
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

function encodeFip4Bytes(data: Uint8Array): Uint8Array {
  if (data.length > 65535) {
    throw new Error("FIP-4 bytes field exceeds 65,535 bytes");
  }
  const out = new Uint8Array(2 + data.length);
  new DataView(out.buffer).setUint16(0, data.length, true);
  out.set(data, 2);
  return out;
}

function randomCanonicalDigest(): Uint8Array {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  return zkPoseidon2HashBytes(raw);
}

/**
 * Computes the FortSwap v0.8.7 `domainSeparator` folding `(contractAddr, chainId, genesisHash)`:
 * `poseidon2Compress(poseidon2Compress(poseidon2(contractAddr), poseidon2(u64_le(chainId))), poseidon2(genesisHash))`.
 * Contracts also expose `domainSeparator()` (`0x91e6d412`) via `fort_call`, which Honeypot queries on-chain.
 */
export function computeFortSwapV087DomainSeparator(
  contractAddr: string,
  chainId: bigint | number,
  genesisHash: Uint8Array | string
): Uint8Array {
  const addrBytes = decodeFortAddress(contractAddr);
  const genesisBytes = typeof genesisHash === "string" ? hexToBytes(genesisHash) : genesisHash;
  if (genesisBytes.length !== 32) {
    throw new Error("genesisHash must be 32 bytes.");
  }
  const baseDom = zkPoseidon2Compress(
    zkPoseidon2HashBytes(addrBytes),
    zkPoseidon2HashBytes(u64le(BigInt(chainId)))
  );
  return zkPoseidon2Compress(baseDom, zkPoseidon2HashBytes(genesisBytes));
}

export async function queryContractDomainSeparator(
  network: NetworkConfig,
  contractAddr: string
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
        data_hex: bytesToHex(fip4Selector("domainSeparator()")),
      },
    }),
  });
  if (!res.ok) {
    throw new Error(`Failed reading domainSeparator() from ${contractAddr} (HTTP ${res.status})`);
  }
  const data = await res.json();
  const raw = data?.output_hex ?? data?.return_data;
  const bytes =
    typeof raw === "string"
      ? hexToBytes(raw)
      : Array.isArray(raw)
        ? Uint8Array.from(raw)
        : new Uint8Array(0);
  if (bytes.length !== 32) {
    throw new Error(`Contract ${contractAddr} did not return a 32-byte domainSeparator().`);
  }
  return bytes;
}

async function tryQueryDomainSeparator(
  network: NetworkConfig,
  contractAddr: string
): Promise<Uint8Array | null> {
  try {
    return await queryContractDomainSeparator(network, contractAddr);
  } catch {
    return null;
  }
}

/**
 * B2: Computes a wallet-held claim commitment (`P(0x46545306, domainSep, secret, nonce)`) for any
 * `ShieldedAssetVault` or `ShieldedFRC34Token` contract, reading `domainSeparator()` on-chain.
 * Never reveals `claimSecret` or `spendSk` outside Honeypot RAM.
 */
export async function computeWalletClaimCommitment(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  contractAddress: string;
  claimLabel: string;
  origin?: string | null;
  sessionTopic?: string | null;
  claimNonceHex?: string | null;
  allowInternalPreScoped?: boolean;
}): Promise<{
  claimCommitmentHex: string;
  claimNonceHex: string;
  claimLabel: string;
  scopedLabel: string;
  domainSepHex: string;
}> {
  await ensureFortZkReady();
  const domainSep = await queryContractDomainSeparator(args.network, args.contractAddress);
  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  let claimSecret: Uint8Array | null = null;
  try {
    const scopedLabel = namespaceClaimLabel(args.claimLabel, args.origin, {
      allowInternalPreScoped: args.allowInternalPreScoped,
    });
    const scope: ClaimSecretScope = {
      chainId: args.network.chainId,
      targetContractAddress: args.contractAddress,
      sessionTopic: args.sessionTopic ?? null,
    };
    claimSecret = deriveWalletClaimSecret(spendSk, scopedLabel, scope);
    const claimNonce =
      args.claimNonceHex && args.claimNonceHex.trim()
        ? hexToBytes(args.claimNonceHex.trim())
        : deriveDeterministicClaimNonce(spendSk, domainSep, scopedLabel, scope);
    if (claimNonce.length !== 32) {
      throw new Error("claim_nonce_hex must be 32 bytes (64 hex chars).");
    }
    const claimCommitment = zkPoseidon2Sponge(DOM_FS_CLAIM, [domainSep, claimSecret, claimNonce]);
    return {
      claimCommitmentHex: bytesToHex(claimCommitment),
      claimNonceHex: bytesToHex(claimNonce),
      claimLabel: args.claimLabel.trim(),
      scopedLabel,
      domainSepHex: bytesToHex(domainSep),
    };
  } finally {
    spendSk.fill(0);
    if (claimSecret) claimSecret.fill(0);
  }
}

export interface SignedFrc2634ScopedPermit {
  standard: "FRC-2634-scoped-v1";
  chain_id: number;
  genesis_hash_hex: string;
  token_address: string;
  spender_address: string;
  token_owner_tag_hex: string;
  spender_hash_hex: string;
  asset_hash_hex: string;
  genesis_digest_hex: string;
  domain_sep_hex: string;
  operation_hash_hex: string;
  permit_digest_hex: string;
  permit_nf_hex: string;
  max_amount: string;
  amount: string;
  expiry_ms: number;
  callback_data_hex: string;
  zk_proof_hex: string;
  verifier_id_hex: string;
  circuit_source: "fortscan-verified" | "bundled";
  calldata_hex: string;
}

export async function buildFrc2634ScopedPermit(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  chainId: number;
  genesisHashHex: string;
  tokenAddress: string;
  spenderAddress: string;
  maxAmount: bigint;
  amount?: bigint;
  expiryMs: number;
  callbackDataHex?: string;
  operationHashHex?: string;
}): Promise<SignedFrc2634ScopedPermit> {
  await ensureFortZkReady();
  const amount = args.amount ?? args.maxAmount;
  if (amount <= 0n || args.maxAmount <= 0n || amount > args.maxAmount) {
    throw new Error("Permit amount must be > 0 and <= maxAmount.");
  }
  if (!Number.isSafeInteger(args.expiryMs) || args.expiryMs <= Date.now()) {
    throw new Error("Permit expiryMs must be in the future.");
  }

  const tokenRaw = decodeFortAddress(args.tokenAddress);
  const spenderRaw = decodeFortAddress(args.spenderAddress);
  const genesisRaw = hexToBytes(args.genesisHashHex);
  if (genesisRaw.length !== 32) {
    throw new Error("Invalid 32-byte genesisHashHex.");
  }

  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  let permitNonce: Uint8Array | null = null;
  try {
    const tokenOwnerTag = await getFortShieldedContractTag(args.account, args.tokenAddress);
    const assetHash = zkPoseidon2HashBytes(tokenRaw);
    const spenderHash = zkPoseidon2HashBytes(spenderRaw);
    const genesisDigest = zkPoseidon2HashBytes(genesisRaw);

    const callbackBytes = args.callbackDataHex
      ? hexToBytes(args.callbackDataHex)
      : new Uint8Array(0);
    const computedOpHash = zkPoseidon2HashBytes(callbackBytes);
    const operationHash = args.operationHashHex
      ? hexToBytes(args.operationHashHex)
      : computedOpHash;
    if (operationHash.length !== 32) {
      throw new Error("operationHash must be 32 bytes.");
    }
    // Reject mismatched operationHashHex when non-empty callbackDataHex is also supplied (`WALLET-008`).
    if (args.operationHashHex && callbackBytes.length > 0 && !bytesEqual(operationHash, computedOpHash)) {
      throw new Error(
        "Security block: supplied operation_hash_hex does not match Poseidon2(callback_data_hex)."
      );
    }

    const liveDomainSep = await tryQueryDomainSeparator(args.network, args.tokenAddress);
    const baseDom = computeFrcDomainSeparator(tokenRaw, BigInt(args.chainId));
    const domainSep = liveDomainSep ?? zkPoseidon2Compress(baseDom, genesisDigest);

    permitNonce = randomCanonicalDigest();
    const scopeHash = zkPoseidon2Sponge(DOM_FRC2634_SCOPED_SCOPE, [
      domainSep,
      genesisDigest,
      assetHash,
      spenderHash,
      operationHash,
    ]);
    const permitDigest = zkPoseidon2Sponge(DOM_FRC2634_SCOPED_DIGEST, [
      scopeHash,
      tokenOwnerTag,
      zkU128ToLimbs5Pad8(args.maxAmount),
      zkU128ToLimbs5Pad8(BigInt(args.expiryMs)),
      permitNonce,
    ]);
    const permitNf = zkPoseidon2Sponge(DOM_FRC2634_SCOPED_NF, [domainSep, spendSk, permitDigest]);

    const resolved = await resolveVerifiedCircuit(
      args.network,
      args.tokenAddress,
      "consumeScopedPermitAndCall",
      SCOPED_PERMIT_CIRCUITS,
      false,
      { allowedVerifierIds: PINNED_TYPED_ACTION_VERIFIER_IDS.consumeScopedPermitAndCall }
    );

    const usesTagSalt = (resolved.circuit.private_bindings as Array<Record<string, any>>).some(
      (b) => b?.WitnessDigest?.name === "tagSalt"
    );
    const usesLegacyZeroSalt = (resolved.circuit.public_bindings as Array<Record<string, any>>).some(
      (b) => b?.CanonicalDigest?.param_name === "zeroSalt"
    );

    const proved = proveHoneypotForlicaCircuit(
      resolved.circuit,
      args.tokenAddress,
      {
        privateDigests: {
          spendSk,
          ...(usesTagSalt ? { tagSalt: ZERO_32 } : {}),
          permitNonce,
        },
        privateU128s: {
          remainingCap: args.maxAmount - amount,
        },
        publicBytes32: {
          assetHash,
          ...(usesLegacyZeroSalt ? { zeroSalt: ZERO_32 } : {}),
          tokenOwnerTag,
          domainSep,
          genesisDigest,
          spender: spenderRaw,
          spenderHash,
          operationHash,
          permitDigest,
          permitNf,
        },
        publicU128s: {
          maxAmount: args.maxAmount,
          amount,
        },
        publicU64s: {
          expiryMs: BigInt(args.expiryMs),
        },
        zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
      },
      { chainId: args.chainId, statementVersion: resolved.statementVersion }
    );

    const calldata = usesLegacyZeroSalt
      ? concatBytes(
          fip4Selector(
            "consumeScopedPermitAndCall(bytes32,tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
          ),
          tokenOwnerTag,
          spenderRaw,
          spenderHash,
          operationHash,
          genesisDigest,
          assetHash,
          domainSep,
          ZERO_32,
          permitDigest,
          permitNf,
          u128le(args.maxAmount),
          u128le(amount),
          u64le(BigInt(args.expiryMs)),
          encodeFip4Bytes(callbackBytes),
          encodeL2Proof(proved.proof)
        )
      : concatBytes(
          fip4Selector(
            "consumeScopedPermitAndCall(bytes32,tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
          ),
          tokenOwnerTag,
          spenderRaw,
          spenderHash,
          operationHash,
          genesisDigest,
          assetHash,
          domainSep,
          permitDigest,
          permitNf,
          u128le(args.maxAmount),
          u128le(amount),
          u64le(BigInt(args.expiryMs)),
          encodeFip4Bytes(callbackBytes),
          encodeL2Proof(proved.proof)
        );

    return {
      standard: "FRC-2634-scoped-v1",
      chain_id: args.chainId,
      genesis_hash_hex: args.genesisHashHex.replace(/^0x/i, "").toLowerCase(),
      token_address: args.tokenAddress,
      spender_address: args.spenderAddress,
      token_owner_tag_hex: bytesToHex(tokenOwnerTag),
      spender_hash_hex: bytesToHex(spenderHash),
      asset_hash_hex: bytesToHex(assetHash),
      genesis_digest_hex: bytesToHex(genesisDigest),
      domain_sep_hex: bytesToHex(domainSep),
      operation_hash_hex: bytesToHex(operationHash),
      permit_digest_hex: bytesToHex(permitDigest),
      permit_nf_hex: bytesToHex(permitNf),
      max_amount: args.maxAmount.toString(),
      amount: amount.toString(),
      expiry_ms: args.expiryMs,
      callback_data_hex: bytesToHex(callbackBytes),
      zk_proof_hex: bytesToHex(proved.proof),
      verifier_id_hex: bytesToHex(proved.verifierId),
      circuit_source: resolved.source,
      calldata_hex: bytesToHex(calldata),
    };
  } finally {
    spendSk.fill(0);
    if (permitNonce) permitNonce.fill(0);
  }
}

export interface CalldataSlotSpec {
  byte_offset: number;
  public_input: string;
}

export interface GenericVerifiedL2CallParams {
  contractAddress: string;
  functionName: string;
  /** Preferred B1 mode: non-circuit ABI arguments keyed by parameter name; wallet encodes full calldata from verified ABI. */
  args?: Record<string, unknown>;
  /** Legacy/explicit prefix mode: exact FIP-4 calldata prefix BEFORE trailing `u32-len || zkProof`. */
  calldataPrefixHex?: string;
  /** Optional explicit byte offsets in `calldataPrefixHex` to patch with resolved public inputs. */
  calldataSlots?: CalldataSlotSpec[];
  privateDigests?: Record<string, string>;
  privateU128s?: Record<string, string>;
  privateBools?: Record<string, boolean>;
  privateMerklePaths?: Record<string, Array<[boolean, string]>>;
  publicBytes32?: Record<string, string>;
  publicU128s?: Record<string, string>;
  publicU64s?: Record<string, string | number>;
  gasLimit?: number;
  scoped?: boolean;
  attachedValue?: bigint;
  /** Optional dApp origin for claim_label namespacing. */
  origin?: string | null;
  /** Optional WalletConnect session topic binding for claim secrets (`WALLET-002`). */
  sessionTopic?: string | null;
}

export function inspectL2RequestForSpendAuthority(sp: Record<string, any>): {
  touchesSpendAuthority: boolean;
  usesGlobalSpendSk: boolean;
  reasons: string[];
} {
  const reasons: string[] = [];
  let usesGlobalSpendSk = false;
  const checkMap = (label: string, obj: Record<string, unknown> | undefined) => {
    if (!obj || typeof obj !== "object") return;
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v !== "string") continue;
      if (v.includes("$wallet.spendSk")) {
        usesGlobalSpendSk = true;
        reasons.push(`${label}.${k} references global $wallet.spendSk`);
      }
      if (v.includes("$wallet.contractSpendSk")) {
        reasons.push(`${label}.${k} references contract-scoped $wallet.contractSpendSk`);
      }
      if (v.includes("$wallet.ownerPk")) {
        reasons.push(`${label}.${k} references $wallet.ownerPk`);
      }
      if (v.includes("$wallet.claimSecret:")) {
        reasons.push(`${label}.${k} references $wallet.claimSecret`);
      }
    }
  };
  checkMap("private_digests", sp.private_digests ?? sp.privateDigests);
  checkMap("public_bytes32", sp.public_bytes32 ?? sp.publicBytes32);
  checkMap("args", sp.args);
  return { touchesSpendAuthority: reasons.length > 0, usesGlobalSpendSk, reasons };
}

/**
 * Extracts all foreign `fort1...` contract addresses referenced via `$wallet.scopedTag:<addr>`
 * in a `verified_l2_call` request that differ from `targetContractAddress` (`WALLET-006`).
 */
export function extractCrossContractTagTargets(
  sp: Record<string, any>,
  targetContractAddress: string
): string[] {
  const targetLower = targetContractAddress.trim().toLowerCase();
  const foreign = new Set<string>();
  const scanStr = (s: string) => {
    const re = /\$wallet\.scopedTag:\s*(fort1[a-z0-9]{58})/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(s)) !== null) {
      const addr = m[1].toLowerCase();
      if (addr !== targetLower) foreign.add(addr);
    }
  };
  const scanObj = (obj: Record<string, unknown> | undefined) => {
    if (!obj || typeof obj !== "object") return;
    for (const v of Object.values(obj)) {
      if (typeof v === "string") scanStr(v);
    }
  };
  scanObj(sp.private_digests ?? sp.privateDigests);
  scanObj(sp.public_bytes32 ?? sp.publicBytes32);
  scanObj(sp.args);
  return Array.from(foreign);
}

function splitTopLevelArgs(inner: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth < 0) throw new Error("Unbalanced ')' in wallet derivation expression.");
    } else if (ch === "," && depth === 0) {
      out.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (depth !== 0) throw new Error("Unbalanced '(' in wallet derivation expression.");
  const tail = inner.slice(start).trim();
  if (tail.length > 0) out.push(tail);
  return out;
}

function exprReferencesSecret(raw: string): {
  spendSk: boolean;
  contractSpendSk: boolean;
  ownerPk: boolean;
  claimSecret: boolean;
} {
  return {
    spendSk: raw.includes("$wallet.spendSk"),
    contractSpendSk: raw.includes("$wallet.contractSpendSk"),
    ownerPk: raw.includes("$wallet.ownerPk"),
    claimSecret: raw.includes("$wallet.claimSecret:"),
  };
}

export interface WalletDerivationContext {
  spendSk: Uint8Array;
  ownerPk: Uint8Array;
  contractSpendSk?: Uint8Array;
  targetContractAddress?: string;
  chainId?: number;
  deriveScopedTag: (contractAddress: string) => Promise<Uint8Array>;
  resolveDomainSeparator?: (contractAddress: string) => Promise<Uint8Array>;
  origin?: string | null;
  sessionTopic?: string | null;
  /** True ONLY for Honeypot's explicitly pinned typed-action circuits; always false for generic `verified_l2_call` (`WALLET-002`). */
  isPinnedTypedAction?: boolean;
}

const EXACT_FORT1_RE = /^fort1[a-z0-9]{58}$/i;
const EXACT_HEX32_RE = /^(?:0x)?[0-9a-fA-F]{64}$/;

/**
 * Verifies strict exact structural contract-address binding for a single top-level `$wallet.poseidon2`
 * operand (`Grok WALLET-001`). Rejects substring spoofing inside labels, claim commitments, or unrelated
 * expressions — ONLY exact structural forms decoding to `targetBytes` (or `H(targetBytes)` /
 * `domainSeparator(target)` / `scopedTag(target)`) pass.
 */
async function isOperandStructurallyBoundToContract(
  rawArg: string,
  resolvedArgBytes: Uint8Array,
  ctx: WalletDerivationContext,
  targetContractAddress: string,
  targetBytes: Uint8Array,
  targetHash: Uint8Array
): Promise<boolean> {
  const trimmed = rawArg.trim();

  // Form 1: Exact canonical Bech32m fort1... contract address literal
  if (EXACT_FORT1_RE.test(trimmed)) {
    try {
      const dec = decodeFortAddress(trimmed);
      return bytesEqual(dec, targetBytes) && bytesEqual(resolvedArgBytes, targetBytes);
    } catch {
      return false;
    }
  }

  // Form 2: Exact 32-byte hex literal matching decoded target contract address bytes
  if (EXACT_HEX32_RE.test(trimmed)) {
    try {
      const raw = hexToBytes(trimmed);
      return bytesEqual(raw, targetBytes) && bytesEqual(resolvedArgBytes, targetBytes);
    } catch {
      return false;
    }
  }

  // Form 3: Exact `$wallet.hash(<targetContractAddress | 32-byte hex of targetBytes>)`
  if (trimmed.startsWith("$wallet.hash(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.hash(".length, -1).trim();
    if (EXACT_FORT1_RE.test(inner)) {
      try {
        return (
          bytesEqual(decodeFortAddress(inner), targetBytes) &&
          bytesEqual(resolvedArgBytes, targetHash)
        );
      } catch {
        return false;
      }
    }
    if (EXACT_HEX32_RE.test(inner)) {
      try {
        return (
          bytesEqual(hexToBytes(inner), targetBytes) &&
          bytesEqual(resolvedArgBytes, targetHash)
        );
      } catch {
        return false;
      }
    }
    return false;
  }

  // Form 4: Exact `$wallet.domainSeparator:<targetContractAddress>`
  if (trimmed.startsWith("$wallet.domainSeparator:")) {
    const inner = trimmed.slice("$wallet.domainSeparator:".length).trim();
    if (!EXACT_FORT1_RE.test(inner) || !ctx.resolveDomainSeparator) return false;
    try {
      if (!bytesEqual(decodeFortAddress(inner), targetBytes)) return false;
      const expectedDomSep = await ctx.resolveDomainSeparator(targetContractAddress);
      return expectedDomSep.length === 32 && bytesEqual(resolvedArgBytes, expectedDomSep);
    } catch {
      return false;
    }
  }

  // Form 5: Exact `$wallet.scopedTag:<targetContractAddress>`
  if (trimmed.startsWith("$wallet.scopedTag:")) {
    const inner = trimmed.slice("$wallet.scopedTag:".length).trim();
    if (!EXACT_FORT1_RE.test(inner)) return false;
    try {
      return bytesEqual(decodeFortAddress(inner), targetBytes);
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Pure, testable B1 derivation evaluator (`WALLET-006`, `Grok WALLET-001`):
 * - Global `$wallet.spendSk` is UNCONDITIONALLY FORBIDDEN in generic verified L2 derivations!
 * - Supports contract-scoped `$wallet.contractSpendSk` derived per `(chainId, contractAddress)`,
 *   `$wallet.ownerPk` / `$wallet.claimSecret:<label>` (strictly private inputs only, forbidden in
 *   public inputs and inside `$wallet.hash`/`$wallet.compress`/`$wallet.poseidon2`),
 *   same-contract `$wallet.scopedTag:<targetContractAddress>` ONLY (cross-contract tags unconditionally
 *   rejected), `$wallet.claimCommitment:...`, `$wallet.claimNonce:...`, `$wallet.hash(...)`,
 *   `$wallet.compress(a, b)`, `$wallet.poseidon2(domain, arg1, ...)`, and `u128:<value>` up to depth 8.
 * - Strict semantic allowlist for `$wallet.poseidon2` with secrets:
 *   - `$wallet.spendSk`, `$wallet.ownerPk`, and `$wallet.claimSecret:*` are STRICTLY FORBIDDEN.
 *   - `$wallet.contractSpendSk` is ONLY permitted with explicitly allowlisted domains
 *     (`AUDITED_CONTRACT_SPEND_SK_POSEIDON2_DOMAINS`) AND exact structural contract-address binding
 *     to `ctx.targetContractAddress` (NO substring check, NO function-name waiver).
 */
export async function resolveWalletDigestExpr(
  raw: string,
  ctx: WalletDerivationContext,
  allowTopLevelSecrets: boolean,
  depth = 0
): Promise<Uint8Array> {
  if (depth > 8) {
    throw new Error("Wallet derivation expression exceeds max nesting depth (8).");
  }
  const trimmed = raw.trim();
  if (trimmed === "$wallet.spendSk") {
    throw new Error(
      "Security block: global `$wallet.spendSk` is unconditionally forbidden in generic verified L2 calls; use contract-scoped `$wallet.contractSpendSk`."
    );
  }
  if (trimmed === "$wallet.contractSpendSk") {
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.contractSpendSk` is strictly forbidden in public inputs or $wallet.hash/$wallet.compress."
      );
    }
    if (ctx.contractSpendSk) return ctx.contractSpendSk;
    if (ctx.targetContractAddress && Number.isSafeInteger(ctx.chainId) && (ctx.chainId ?? 0) > 0) {
      return deriveContractScopedSpendSk(ctx.spendSk, ctx.targetContractAddress, ctx.chainId!);
    }
    throw new Error(
      "`$wallet.contractSpendSk` requires both targetContractAddress and a positive chainId."
    );
  }
  if (trimmed === "$wallet.ownerPk") {
    if (!ctx.isPinnedTypedAction) {
      throw new Error(
        "Security block: `$wallet.ownerPk` is strictly forbidden on non-pinned verified_l2_call circuits (use `$wallet.scopedTag:<addr>`)."
      );
    }
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.ownerPk` is forbidden in public inputs to prevent cross-protocol linking (use `$wallet.scopedTag:<addr>`)."
      );
    }
    return ctx.ownerPk;
  }
  if (trimmed.startsWith("$wallet.claimSecret:")) {
    if (!ctx.isPinnedTypedAction) {
      throw new Error(
        "Security block: `$wallet.claimSecret:<label>` is strictly forbidden on non-pinned verified_l2_call circuits."
      );
    }
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.claimSecret:<label>` is strictly forbidden in public inputs (use `$wallet.claimCommitment:...`)."
      );
    }
    const label = namespaceClaimLabel(trimmed.slice("$wallet.claimSecret:".length), ctx.origin);
    return deriveWalletClaimSecret(ctx.spendSk, label, {
      chainId: ctx.chainId,
      targetContractAddress: ctx.targetContractAddress,
      sessionTopic: ctx.sessionTopic,
    });
  }
  if (trimmed.startsWith("$wallet.scopedTag:")) {
    const target = trimmed.slice("$wallet.scopedTag:".length).trim();
    if (!EXACT_FORT1_RE.test(target)) {
      throw new Error(`Invalid $wallet.scopedTag contract address: ${target}`);
    }
    if (!ctx.targetContractAddress || !EXACT_FORT1_RE.test(ctx.targetContractAddress.trim())) {
      throw new Error(
        "Security block: $wallet.scopedTag requires an explicit targetContractAddress."
      );
    }
    const targetBytes = decodeFortAddress(target);
    const callTargetBytes = decodeFortAddress(ctx.targetContractAddress.trim());
    if (!bytesEqual(targetBytes, callTargetBytes)) {
      throw new Error(
        `Security block: cross-contract $wallet.scopedTag:${target} is unconditionally forbidden in generic verified L2 calls.`
      );
    }
    return await ctx.deriveScopedTag(target);
  }
  if (trimmed.startsWith("u128:")) {
    const numStr = trimmed.slice("u128:".length).trim();
    if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(numStr)) {
      throw new Error(`Invalid u128 operand in derivation expression: ${trimmed}`);
    }
    const val = BigInt(numStr);
    if (val < 0n || val > (1n << 128n) - 1n) {
      throw new Error(`u128 operand out of range: ${numStr}`);
    }
    return zkU128ToLimbs5Pad8(val);
  }
  if (trimmed.startsWith("$wallet.domainSeparator:")) {
    const target = trimmed.slice("$wallet.domainSeparator:".length).trim();
    if (!ctx.resolveDomainSeparator) {
      throw new Error("`$wallet.domainSeparator:<fort1...>` requires a domainSeparator resolver.");
    }
    return await ctx.resolveDomainSeparator(target);
  }
  if (trimmed.startsWith("$wallet.claimNonce:")) {
    const parts = trimmed.slice("$wallet.claimNonce:".length).split(":");
    if (parts.length !== 2) {
      throw new Error(
        "Invalid `$wallet.claimNonce`: expected `$wallet.claimNonce:<domainSepHex_or_fort1>:<claimLabel>`."
      );
    }
    const domPart = parts[0].trim();
    const domBytes =
      domPart.toLowerCase().startsWith("fort1") && ctx.resolveDomainSeparator
        ? await ctx.resolveDomainSeparator(domPart)
        : hexToBytes(domPart);
    const scopedLabel = namespaceClaimLabel(parts[1].trim(), ctx.origin);
    const claimScope: ClaimSecretScope = {
      chainId: ctx.chainId,
      targetContractAddress:
        ctx.targetContractAddress ?? (domPart.toLowerCase().startsWith("fort1") ? domPart : undefined),
      sessionTopic: ctx.sessionTopic,
    };
    return deriveDeterministicClaimNonce(ctx.spendSk, domBytes, scopedLabel, claimScope);
  }
  if (trimmed.startsWith("$wallet.claimCommitment:")) {
    const parts = trimmed.slice("$wallet.claimCommitment:".length).split(":");
    if (parts.length !== 2 && parts.length !== 3) {
      throw new Error(
        "Invalid `$wallet.claimCommitment`: expected `$wallet.claimCommitment:<domainSepHex_or_fort1>:<claimLabel>[:<nonceHex>]`."
      );
    }
    const domPart = parts[0].trim();
    const domainSep =
      domPart.toLowerCase().startsWith("fort1") && ctx.resolveDomainSeparator
        ? await ctx.resolveDomainSeparator(domPart)
        : hexToBytes(domPart);
    const scopedLabel = namespaceClaimLabel(parts[1].trim(), ctx.origin);
    const claimScope: ClaimSecretScope = {
      chainId: ctx.chainId,
      targetContractAddress:
        ctx.targetContractAddress ?? (domPart.toLowerCase().startsWith("fort1") ? domPart : undefined),
      sessionTopic: ctx.sessionTopic,
    };
    const claimSecret = deriveWalletClaimSecret(ctx.spendSk, scopedLabel, claimScope);
    try {
      const claimNonce =
        parts.length === 3 && parts[2].trim()
          ? hexToBytes(parts[2].trim())
          : deriveDeterministicClaimNonce(ctx.spendSk, domainSep, scopedLabel, claimScope);
      return zkPoseidon2Sponge(DOM_FS_CLAIM, [domainSep, claimSecret, claimNonce]);
    } finally {
      claimSecret.fill(0);
    }
  }
  if (trimmed.startsWith("$wallet.hash(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.hash(".length, -1).trim();
    if (!inner) throw new Error("`$wallet.hash(...)` requires exactly 1 argument.");
    // Never pass allowTopLevelSecrets=true into $wallet.hash() (`WALLET-006`)!
    const argBytes = await resolveWalletDigestExpr(inner, ctx, false, depth + 1);
    return zkPoseidon2HashBytes(argBytes);
  }
  if (trimmed.startsWith("$wallet.compress(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.compress(".length, -1);
    const args = splitTopLevelArgs(inner);
    if (args.length !== 2) {
      throw new Error("`$wallet.compress(a, b)` requires exactly 2 digest arguments.");
    }
    // Never pass allowTopLevelSecrets=true into $wallet.compress() (`WALLET-006`)!
    const a = await resolveWalletDigestExpr(args[0], ctx, false, depth + 1);
    const b = await resolveWalletDigestExpr(args[1], ctx, false, depth + 1);
    if (a.length !== 32 || b.length !== 32) {
      throw new Error("`$wallet.compress(a, b)` operands must each be 32 bytes.");
    }
    return zkPoseidon2Compress(a, b);
  }
  if (trimmed.startsWith("$wallet.poseidon2(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.poseidon2(".length, -1);
    const args = splitTopLevelArgs(inner);
    if (args.length < 2 || args.length > 17) {
      throw new Error("`$wallet.poseidon2(domain, arg1, ...)` requires a domain and 1..=16 digest inputs.");
    }
    const domStr = args[0];
    const domain =
      domStr.startsWith("0x") || domStr.startsWith("0X")
        ? parseInt(domStr.slice(2), 16)
        : Number(domStr);
    if (!Number.isSafeInteger(domain) || domain < 0 || domain > 0xffffffff) {
      throw new Error(`Invalid Poseidon2 domain separator: ${domStr}`);
    }
    // Strict semantic allowlist for secret-bearing $wallet.poseidon2 derivations (`Grok WALLET-001`, `WALLET-006`):
    const operandStr = args.slice(1).join(",");
    const refs = exprReferencesSecret(operandStr);
    if (refs.spendSk) {
      throw new Error(
        "Security block: global `$wallet.spendSk` is unconditionally forbidden inside generic $wallet.poseidon2 derivations; use `$wallet.contractSpendSk`."
      );
    }
    if (refs.ownerPk) {
      throw new Error(
        "Security block: `$wallet.ownerPk` is forbidden inside generic $wallet.poseidon2 derivations to prevent cross-protocol note/account linking."
      );
    }
    if (refs.claimSecret) {
      throw new Error(
        "Security block: `$wallet.claimSecret:*` is forbidden inside generic $wallet.poseidon2 derivations (use `$wallet.claimCommitment:...`)."
      );
    }
    if (refs.contractSpendSk) {
      if (!AUDITED_CONTRACT_SPEND_SK_POSEIDON2_DOMAINS.has(domain)) {
        throw new Error(
          `Security block: Poseidon2 domain 0x${domain.toString(16).padStart(8, "0")} is not allowlisted for $wallet.contractSpendSk derivations.`
        );
      }
      if (!ctx.targetContractAddress || !EXACT_FORT1_RE.test(ctx.targetContractAddress.trim())) {
        throw new Error(
          "Security block: $wallet.poseidon2 with $wallet.contractSpendSk requires a valid targetContractAddress."
        );
      }
    }
    const allowSecretsForArgs =
      refs.contractSpendSk && AUDITED_CONTRACT_SPEND_SK_POSEIDON2_DOMAINS.has(domain);
    const resolvedArgs: Uint8Array[] = [];
    for (let i = 1; i < args.length; i++) {
      resolvedArgs.push(
        await resolveWalletDigestExpr(args[i], ctx, allowSecretsForArgs, depth + 1)
      );
    }
    if (refs.contractSpendSk) {
      const targetAddr = ctx.targetContractAddress!.trim();
      const targetBytes = decodeFortAddress(targetAddr);
      const targetHash = zkPoseidon2HashBytes(targetBytes);
      let hasStrictContractBinding = false;
      for (let i = 1; i < args.length; i++) {
        if (
          await isOperandStructurallyBoundToContract(
            args[i],
            resolvedArgs[i - 1],
            ctx,
            targetAddr,
            targetBytes,
            targetHash
          )
        ) {
          hasStrictContractBinding = true;
          break;
        }
      }
      if (!hasStrictContractBinding) {
        throw new Error(
          "Security block: $wallet.poseidon2 with $wallet.contractSpendSk requires exact structural contract-address binding to targetContractAddress."
        );
      }
    }
    return zkPoseidon2Sponge(domain, resolvedArgs);
  }
  if (/^fort1[a-z0-9]{58}$/i.test(trimmed)) {
    return decodeFortAddress(trimmed);
  }
  return hexToBytes(trimmed);
}

export async function resolveWalletDigestPlaceholder(
  raw: string,
  account: FortitudeAccount,
  spendSk: Uint8Array,
  ownerPk: Uint8Array,
  allowTopLevelSecrets: boolean,
  depth = 0,
  network?: NetworkConfig,
  origin?: string | null
): Promise<Uint8Array> {
  return resolveWalletDigestExpr(
    raw,
    {
      spendSk,
      ownerPk,
      deriveScopedTag: (target) => getFortShieldedContractTag(account, target),
      resolveDomainSeparator: network
        ? (target) => queryContractDomainSeparator(network, target)
        : undefined,
      origin,
    },
    allowTopLevelSecrets,
    depth
  );
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function normalizeAbiParamType(raw: string): string {
  const t = raw.trim();
  if (t === "u8") return "uint8";
  if (t === "u16") return "uint16";
  if (t === "u32") return "uint32";
  if (t === "u64") return "uint64";
  if (t === "u128") return "uint128";
  if (t === "u256" || t === "uint") return "uint256";
  return t;
}

function fixedAbiParamByteSize(rawType: string): number | null {
  const t = normalizeAbiParamType(rawType);
  if (t === "bool" || t === "uint8" || t === "int8") return 1;
  if (t === "uint16" || t === "int16") return 2;
  if (t === "uint32" || t === "int32" || t === "bytes4") return 4;
  if (t === "uint64" || t === "int64") return 8;
  if (t === "uint128" || t === "int128") return 16;
  if (t === "uint256" || t === "int256" || t === "tag32" || t === "address" || t === "bytes32") {
    return 32;
  }
  const m = /^bytes(\d+)$/.exec(t);
  if (m) return Number(m[1]);
  return null;
}

/**
 * Pure B1 prover + calldata builder (tested directly in Honeypot CI against local devnet & compiled circuits!).
 * Ensures that EVERY wallet-derived public input appears identically in BOTH the L2 STARK proof AND
 * the encoded FIP-4 calldata.
 */
export async function proveAndBuildVerifiedL2Payload(args: {
  circuit: CompiledForlicaCircuitJson;
  abi?: Fip4ContractAbi | null;
  contractAddress: string;
  params: GenericVerifiedL2CallParams;
  ctx: WalletDerivationContext;
  /** Protocol V15 `FTL2ST02`/`FTL2PF02` chainId (unconditionally required for contract-bound proofs). */
  chainId: number;
  statementVersion?: 2;
}): Promise<{
  payload: Uint8Array;
  verifierIdHex: string;
  publicInputs: Record<string, string>;
}> {
  const { circuit, abi, contractAddress, params, ctx } = args;

  if (!Number.isSafeInteger(args.chainId) || args.chainId <= 0) {
    throw new Error(
      "Security block: proveAndBuildVerifiedL2Payload requires a positive chainId for FTL2ST02/FTL2PF02 binding."
    );
  }

  // Validate every declared public input name against the circuit's public_bindings
  const declaredPublicNames = new Set<string>();
  for (const b of circuit.public_bindings as Array<Record<string, any>>) {
    const inner =
      b.CanonicalDigest ?? b.HashedBytes32 ?? b.Uint128Limbs ?? b.ScalarU64Limbs ?? null;
    if (inner && typeof inner.param_name === "string") {
      declaredPublicNames.add(inner.param_name);
    }
  }
  const checkDeclared = (kind: string, rec?: Record<string, unknown>) => {
    for (const k of Object.keys(rec ?? {})) {
      if (!declaredPublicNames.has(k)) {
        throw new Error(
          `Undeclared public circuit input "${k}" in ${kind} (circuit ${circuit.function_name} does not bind "${k}").`
        );
      }
    }
  };
  checkDeclared("public_bytes32", params.publicBytes32);
  checkDeclared("public_u128s", params.publicU128s);
  checkDeclared("public_u64s", params.publicU64s);

  const effectiveCtx: WalletDerivationContext = {
    ...ctx,
    chainId: ctx.chainId ?? args.chainId,
    targetContractAddress: contractAddress,
    sessionTopic: ctx.sessionTopic ?? params.sessionTopic ?? null,
    isPinnedTypedAction: false,
    contractSpendSk:
      ctx.contractSpendSk ?? deriveContractScopedSpendSk(ctx.spendSk, contractAddress, args.chainId),
  };

  const privateDigests: Record<string, Uint8Array> = {};
  for (const [k, v] of Object.entries(params.privateDigests ?? {})) {
    privateDigests[k] = await resolveWalletDigestExpr(v, effectiveCtx, true);
  }
  const privateU128s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(params.privateU128s ?? {})) {
    privateU128s[k] = BigInt(v);
  }
  const privateMerklePaths: Record<string, readonly L2MerklePathStep[]> = {};
  for (const [k, steps] of Object.entries(params.privateMerklePaths ?? {})) {
    privateMerklePaths[k] = steps.map(([isRight, sibHex]) => [
      Boolean(isRight),
      hexToBytes(sibHex),
    ] as L2MerklePathStep);
  }

  const publicBytes32: Record<string, Uint8Array> = {};
  const publicInputsOut: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.publicBytes32 ?? {})) {
    const resolved = await resolveWalletDigestExpr(v, effectiveCtx, false);
    if (resolved.length !== 32) {
      throw new Error(`Public input "${k}" must resolve to 32 bytes (got ${resolved.length}).`);
    }
    publicBytes32[k] = resolved;
    publicInputsOut[k] = `0x${bytesToHex(resolved)}`;
  }
  const publicU128s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(params.publicU128s ?? {})) {
    const bi = BigInt(v);
    publicU128s[k] = bi;
    publicInputsOut[k] = bi.toString();
  }
  const publicU64s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(params.publicU64s ?? {})) {
    const bi = BigInt(v);
    publicU64s[k] = bi;
    publicInputsOut[k] = bi.toString();
  }

  // Promote any circuit-declared public binding supplied in `params.args` (e.g. `depositNonce` in B1's
  // `depositFRC20WithTagProof` example) so callers don't have to duplicate plain args in `public_*`.
  if (params.args && typeof params.args === "object") {
    for (const b of circuit.public_bindings as Array<Record<string, any>>) {
      const digestBind = b.CanonicalDigest ?? b.HashedBytes32;
      if (digestBind && typeof digestBind.param_name === "string") {
        const pn = digestBind.param_name;
        if (
          !Object.prototype.hasOwnProperty.call(publicBytes32, pn) &&
          Object.prototype.hasOwnProperty.call(params.args, pn)
        ) {
          const rawVal = params.args[pn];
          if (typeof rawVal !== "string") {
            throw new Error(`Circuit public digest arg "${pn}" must be a hex/wallet string.`);
          }
          const resolved = await resolveWalletDigestExpr(rawVal, effectiveCtx, false);
          if (resolved.length !== 32) {
            throw new Error(`Circuit public digest arg "${pn}" must resolve to 32 bytes.`);
          }
          publicBytes32[pn] = resolved;
          publicInputsOut[pn] = `0x${bytesToHex(resolved)}`;
        }
      }
      if (b.Uint128Limbs && typeof b.Uint128Limbs.param_name === "string") {
        const pn = b.Uint128Limbs.param_name;
        if (
          !Object.prototype.hasOwnProperty.call(publicU128s, pn) &&
          Object.prototype.hasOwnProperty.call(params.args, pn)
        ) {
          const bi = BigInt(String(params.args[pn]));
          publicU128s[pn] = bi;
          publicInputsOut[pn] = bi.toString();
        }
      }
      if (b.ScalarU64Limbs && typeof b.ScalarU64Limbs.param_name === "string") {
        const pn = b.ScalarU64Limbs.param_name;
        if (
          !Object.prototype.hasOwnProperty.call(publicU64s, pn) &&
          Object.prototype.hasOwnProperty.call(params.args, pn)
        ) {
          const rawVal = params.args[pn];
          const bi = typeof rawVal === "boolean" ? (rawVal ? 1n : 0n) : BigInt(String(rawVal));
          publicU64s[pn] = bi;
          publicInputsOut[pn] = bi.toString();
        }
      }
    }
  }

  const abiEntries: readonly Fip4AbiEntry[] = Array.isArray(abi)
    ? (abi as readonly Fip4AbiEntry[])
    : Array.isArray((abi as Fip4ContractAbi | null | undefined)?.entries)
      ? (abi as Fip4ContractAbi).entries
      : [];
  const normSelector = (s?: string | null) =>
    (s ?? "").trim().replace(/^0x/i, "").toLowerCase();
  const circuitSelHex = normSelector(circuit.selector);
  const abiEntry = abiEntries.find(
    (e) =>
      (e.name === circuit.function_name &&
        (!e.selector || normSelector(e.selector) === circuitSelHex)) ||
      (Boolean(e.selector) && normSelector(e.selector) === circuitSelHex)
  );

  // Fail closed BEFORE spending CPU on STARK proving if Mode 1 ABI is missing or selector-mismatched (`B5`).
  if (!params.calldataPrefixHex) {
    if (!abi || !abiEntry) {
      throw new Error(
        `Verified ABI entry matching selector 0x${circuitSelHex} for ${circuit.function_name} is required when calldata_prefix_hex is omitted.`
      );
    }
    if (abiEntry.selector && normSelector(abiEntry.selector) !== circuitSelHex) {
      throw new Error(
        `Security block: ABI entry selector (0x${normSelector(abiEntry.selector)}) does not match verified circuit selector (0x${circuitSelHex}).`
      );
    }
  }

  const proved = proveHoneypotForlicaCircuit(
    circuit,
    contractAddress,
    {
      privateDigests,
      privateU128s,
      privateBools: params.privateBools,
      privateMerklePaths: Object.keys(privateMerklePaths).length > 0 ? privateMerklePaths : undefined,
      publicBytes32,
      publicU128s,
      publicU64s,
      zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
    },
    { chainId: args.chainId, statementVersion: args.statementVersion }
  );

  // Mode 1 (Preferred B1 API): Encode calldata directly from verified ABI + resolved public inputs + args!
  if (!params.calldataPrefixHex) {
    if (!abi || !abiEntry) {
      throw new Error(
        `Verified ABI entry matching selector 0x${circuitSelHex} for ${circuit.function_name} is required when calldata_prefix_hex is omitted.`
      );
    }
    if (abiEntry.selector && normSelector(abiEntry.selector) !== circuitSelHex) {
      throw new Error(
        `Security block: ABI entry selector (0x${normSelector(abiEntry.selector)}) does not match verified circuit selector (0x${circuitSelHex}).`
      );
    }
    const abiInputs = abiEntry.inputs ?? [];
    if (abiInputs.length === 0) {
      throw new Error(`ABI entry ${circuit.function_name} has no inputs.`);
    }
    const nonProofParams = abiInputs.slice(0, -1);
    const paramNameSet = new Set(nonProofParams.map((p) => p.name));
    // Reject unknown extra keys in params.args
    for (const argName of Object.keys(params.args ?? {})) {
      if (!paramNameSet.has(argName)) {
        throw new Error(
          `Unknown argument "${argName}" in args (not declared on ${circuit.function_name}).`
        );
      }
    }

    const encodedValues: unknown[] = [];
    for (const param of nonProofParams) {
      const pname = param.name;
      const ptype = normalizeAbiParamType(param.type);
      const hasPubB32 = Object.prototype.hasOwnProperty.call(publicBytes32, pname);
      const hasPubU128 = Object.prototype.hasOwnProperty.call(publicU128s, pname);
      const hasPubU64 = Object.prototype.hasOwnProperty.call(publicU64s, pname);
      const hasArg = Boolean(params.args && Object.prototype.hasOwnProperty.call(params.args, pname));

      if (!hasPubB32 && !hasPubU128 && !hasPubU64 && !hasArg) {
        throw new Error(
          `Missing parameter "${pname}" (${param.type}) for ${circuit.function_name}: provide it in public inputs or args.`
        );
      }

      let pubVal: unknown = undefined;
      if (hasPubB32) pubVal = publicBytes32[pname];
      else if (hasPubU128) pubVal = publicU128s[pname];
      else if (hasPubU64) pubVal = publicU64s[pname];

      let argVal: unknown = undefined;
      if (hasArg) {
        const rawArg = params.args![pname];
        if (typeof rawArg === "string") {
          const trimmed = rawArg.trim();
          if (trimmed.startsWith("$wallet.")) {
            argVal = await resolveWalletDigestExpr(trimmed, effectiveCtx, false);
          } else if ((ptype === "tag32" || ptype === "address") && /^fort1[a-z0-9]{58}$/i.test(trimmed)) {
            argVal = decodeFortAddress(trimmed);
          } else {
            argVal = trimmed;
          }
        } else {
          argVal = rawArg;
        }
      }

      if (pubVal !== undefined && argVal !== undefined) {
        const encPub = encodeAbiParam(param.type, pubVal);
        const encArg = encodeAbiParam(param.type, argVal);
        if (!bytesEqual(encPub, encArg)) {
          throw new Error(
            `Parameter "${pname}" in args disagrees with resolved public circuit input.`
          );
        }
      }
      encodedValues.push(pubVal !== undefined ? pubVal : argVal);
    }

    const payload = encodeCall(
      abiEntries,
      abiEntry.signature ?? abiEntry.name,
      [...encodedValues, proved.proof],
      { isShielded: true }
    );
    if (circuitSelHex.length === 8 && bytesToHex(payload.subarray(0, 4)) !== circuitSelHex) {
      throw new Error(
        `Security block: encoded calldata selector (0x${bytesToHex(payload.subarray(0, 4))}) does not match verified circuit selector (0x${circuitSelHex}).`
      );
    }
    return {
      payload,
      verifierIdHex: bytesToHex(proved.verifierId),
      publicInputs: publicInputsOut,
    };
  }

  // Mode 2 (Legacy `calldata_prefix_hex` with optional `calldata_slots` + ABI consistency verification)
  const prefixBytes = new Uint8Array(hexToBytes(params.calldataPrefixHex));
  if (prefixBytes.length < 4) {
    throw new Error("calldataPrefixHex must include the 4-byte FIP-4 selector.");
  }
  const expectedSel = hexToBytes(circuit.selector);
  if (
    expectedSel.length === 4 &&
    (prefixBytes[0] !== expectedSel[0] ||
      prefixBytes[1] !== expectedSel[1] ||
      prefixBytes[2] !== expectedSel[2] ||
      prefixBytes[3] !== expectedSel[3])
  ) {
    throw new Error(
      `Calldata selector does not match verified circuit ${circuit.function_name} (${circuit.selector}).`
    );
  }

  // Apply explicit `calldata_slots` if supplied
  for (const slot of params.calldataSlots ?? []) {
    const off = Number(slot.byte_offset);
    const name = String(slot.public_input || "").trim();
    let patch: Uint8Array;
    if (Object.prototype.hasOwnProperty.call(publicBytes32, name)) {
      patch = publicBytes32[name];
    } else if (Object.prototype.hasOwnProperty.call(publicU128s, name)) {
      patch = u128le(publicU128s[name]);
    } else if (Object.prototype.hasOwnProperty.call(publicU64s, name)) {
      patch = u64le(publicU64s[name]);
    } else {
      throw new Error(`calldata_slots references unknown public_input "${name}".`);
    }
    if (!Number.isInteger(off) || off < 4 || off + patch.length > prefixBytes.length) {
      throw new Error(
        `calldata_slots byte_offset ${slot.byte_offset} out of bounds for "${name}" (${patch.length}B).`
      );
    }
    prefixBytes.set(patch, off);
  }

  // Verify every public input matches the exact bytes at its ABI offset in `prefixBytes`!
  if (abiEntry?.inputs) {
    const nonProofParams = abiEntry.inputs.slice(0, -1);
    let cursor = 4;
    for (const param of nonProofParams) {
      const ptype = normalizeAbiParamType(param.type);
      const fixedSize = fixedAbiParamByteSize(ptype);
      if (fixedSize !== null) {
        if (cursor + fixedSize > prefixBytes.length) {
          throw new Error(
            `calldata_prefix_hex truncated at parameter "${param.name}" (${param.type}, offset ${cursor}).`
          );
        }
        const slice = prefixBytes.subarray(cursor, cursor + fixedSize);
        if (Object.prototype.hasOwnProperty.call(publicBytes32, param.name)) {
          if (!bytesEqual(slice, publicBytes32[param.name])) {
            throw new Error(
              `Calldata mismatch for public input "${param.name}" at offset ${cursor}: calldata bytes disagree with proved public input (pass \`args\` instead of \`calldata_prefix_hex\`, or add \`calldata_slots\`).`
            );
          }
        } else if (Object.prototype.hasOwnProperty.call(publicU128s, param.name)) {
          if (!bytesEqual(slice, u128le(publicU128s[param.name]))) {
            throw new Error(
              `Calldata mismatch for public u128 "${param.name}" at offset ${cursor}.`
            );
          }
        } else if (Object.prototype.hasOwnProperty.call(publicU64s, param.name)) {
          const expectedBytes =
            ptype === "bool"
              ? new Uint8Array([publicU64s[param.name] ? 1 : 0])
              : u64le(publicU64s[param.name]);
          if (!bytesEqual(slice, expectedBytes)) {
            throw new Error(
              `Calldata mismatch for public ${ptype} "${param.name}" at offset ${cursor}.`
            );
          }
        }
        cursor += fixedSize;
      } else if (ptype === "bytes" || ptype === "string") {
        if (cursor + 2 > prefixBytes.length) {
          throw new Error(`calldata_prefix_hex truncated at dynamic parameter "${param.name}".`);
        }
        const dynLen = new DataView(
          prefixBytes.buffer,
          prefixBytes.byteOffset + cursor,
          2
        ).getUint16(0, true);
        cursor += 2 + dynLen;
      } else {
        // Stop offset checking if an exotic array type appears before trailing bytes
        break;
      }
    }
  }

  const payload = concatBytes(prefixBytes, encodeL2Proof(proved.proof));
  return {
    payload,
    verifierIdHex: bytesToHex(proved.verifierId),
    publicInputs: publicInputsOut,
  };
}

export async function buildVerifiedGenericL2CallEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  params: GenericVerifiedL2CallParams;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash: string;
}): Promise<{
  envelope: ShieldedTxEnvelope;
  verifierIdHex: string;
  codeHash: string;
  publicInputs: Record<string, string>;
}> {
  await ensureFortZkReady();
  const resolved = await resolveVerifiedCircuit(
    args.network,
    args.params.contractAddress,
    args.params.functionName,
    undefined,
    true // MUST be Fortscan-verified + live on-chain code_hash matched!
  );

  const spendSk = deriveFrcKoalaSpendSk(args.account.spendKey);
  const ownerPk = deriveFrcOwnerPk(spendSk);
  const contractSpendSk = deriveContractScopedSpendSk(
    spendSk,
    args.params.contractAddress,
    args.chainId
  );
  try {
    const built = await proveAndBuildVerifiedL2Payload({
      circuit: resolved.circuit,
      abi: resolved.abi,
      contractAddress: args.params.contractAddress,
      params: args.params,
      chainId: args.chainId,
      statementVersion: resolved.statementVersion,
      ctx: {
        spendSk,
        ownerPk,
        contractSpendSk,
        chainId: args.chainId,
        targetContractAddress: args.params.contractAddress,
        deriveScopedTag: (target) => getFortShieldedContractTag(args.account, target),
        resolveDomainSeparator: (target) => queryContractDomainSeparator(args.network, target),
        origin: args.params.origin,
        sessionTopic: args.params.sessionTopic,
        isPinnedTypedAction: false,
      },
    });

    const gasLimit = Math.min(10_000_000, Math.max(100_000, args.params.gasLimit ?? 6_000_000));
    const attachedValue = args.params.attachedValue ?? 0n;
    const envelope = buildFortShieldedContractCall({
      account: args.account,
      spends: args.l1Spends,
      contractAddress: args.params.contractAddress,
      payload: built.payload,
      attachedValue,
      disclosedValue: attachedValue > 0n ? attachedValue : null,
      fee: fortShieldedCallFee(gasLimit),
      gasLimit,
      scoped: args.params.scoped !== false,
      anchorRoot: args.l1AnchorRoot,
      chainId: args.chainId,
      genesisHash: args.genesisHash,
    });

    return {
      envelope,
      verifierIdHex: built.verifierIdHex,
      codeHash: resolved.codeHash ?? "",
      publicInputs: built.publicInputs,
    };
  } finally {
    spendSk.fill(0);
    ownerPk.fill(0);
    contractSpendSk.fill(0);
  }
}
