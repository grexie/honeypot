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
  proveForlicaCircuit,
  u128le,
  u64le,
  zkPoseidon2Compress,
  zkPoseidon2HashBytes,
  zkPoseidon2Sponge,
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
import { resolveVerifiedCircuit } from "./verifiedCircuits";
import scopedPermitCircuitsRaw from "./scopedPermitCircuit.json";

const SCOPED_PERMIT_CIRCUITS = scopedPermitCircuitsRaw as unknown as readonly CompiledForlicaCircuitJson[];

const DOM_SPEND_PK = 0x46540101;
const DOM_CALLER_TAG = 0x46540107;
const DOM_FRC2634_SCOPED_SCOPE = 0x46542606;
const DOM_FRC2634_SCOPED_NF = 0x46542607;
const DOM_FRC2634_SCOPED_DIGEST = 0x46542608;
export const DOM_WALLET_CLAIM_SECRET = 0x46545343; // "FTSC" — deterministic wallet-held claim secret
export const DOM_WALLET_CLAIM_NONCE = 0x46545344; // "FTSD" — deterministic seed-recoverable claim nonce
const DOM_FS_CLAIM = 0x46545306;
const ZERO_32 = new Uint8Array(32);

export interface DecodedPermitCallbackPreview {
  kind: "router_deposit" | "v2_swap" | "v2_claim_swap" | "v2_add_liquidity" | "v2_swap_for_fort" | "raw";
  summary: string;
  byteLength: number;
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
 */
export function decodePermitCallbackPreview(rawHex?: string | null): DecodedPermitCallbackPreview | null {
  if (!rawHex || typeof rawHex !== "string") return null;
  const clean = rawHex.trim().replace(/^0x/i, "");
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const bytes = hexToBytes(clean);
  if (bytes.length === 32) {
    const tagHex = bytesToHex(bytes);
    return {
      kind: "router_deposit",
      summary: `Credit Beneficiary Tag 0x${tagHex}`,
      byteLength: 32,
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
      tokenOutTagHex,
      recipientTagHex: claimHex,
      amountOutMin,
      deadlineMs,
    };
  }
  if (bytes.length === 1439 && bytes[0] === 4) {
    const benefHex = bytesToHex(bytes.slice(1, 33));
    const minOut = decodeU256LeLocal(bytes.slice(33, 65)).toString();
    const payout = decodeU256LeLocal(bytes.slice(65, 97)).toString();
    const deadlineMs = Number(decodeU64LeLocal(bytes.slice(97, 105)));
    return {
      kind: "v2_swap_for_fort",
      summary: `Atomic Swap -> Unwrap ${payout} native FORT (minOut ${minOut})`,
      byteLength: 1439,
      beneficiaryTagHex: benefHex,
      amountOutMin: minOut,
      deadlineMs,
    };
  }
  return {
    kind: "raw",
    summary: `${bytes.length} bytes opaque callbackData (0x${clean.slice(0, 32)}${clean.length > 32 ? "…" : ""})`,
    byteLength: bytes.length,
  };
}

/**
 * Namespaces a user/dApp `claim_label` by dApp origin so two dApps can never collide on the same
 * claim secret/nonce, while preserving direct MCP labels unchanged.
 */
export function namespaceClaimLabel(claimLabel: string, origin?: string | null): string {
  const clean = claimLabel.trim();
  if (!clean || clean.length > 128) {
    throw new Error("claim_label must be 1..=128 characters.");
  }
  if (!origin || !origin.trim()) return clean;
  if (clean.startsWith("origin:")) return clean;
  let normOrigin = origin.trim();
  try {
    normOrigin = new URL(normOrigin).origin.toLowerCase();
  } catch {
    normOrigin = normOrigin.toLowerCase();
  }
  return `origin:${normOrigin}|${clean}`;
}

/**
 * Derives a deterministic, per-account, wallet-local claim secret from a (possibly origin-scoped) label
 * so dApps and MCP agents never generate, hold, or transmit raw `claim_secret_hex`.
 */
export function deriveWalletClaimSecret(spendSk: Uint8Array, scopedLabel: string): Uint8Array {
  const clean = scopedLabel.trim();
  if (!clean || clean.length > 256) {
    throw new Error("claim_label must be 1..=256 characters.");
  }
  const labelHash = zkPoseidon2HashBytes(new TextEncoder().encode(clean));
  return zkPoseidon2Sponge(DOM_WALLET_CLAIM_SECRET, [spendSk, labelHash]);
}

/**
 * Derives a deterministic, seed-recoverable claim nonce (`P(0x46545344, spendSk, domainSep, H(scopedLabel))`)
 * so claims remain recoverable from the wallet's 24-word seed even if dApp/browser storage is lost.
 */
export function deriveDeterministicClaimNonce(
  spendSk: Uint8Array,
  domainSep: Uint8Array,
  scopedLabel: string
): Uint8Array {
  const labelHash = zkPoseidon2HashBytes(new TextEncoder().encode(scopedLabel.trim()));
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
  claimNonceHex?: string | null;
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
  const scopedLabel = namespaceClaimLabel(args.claimLabel, args.origin);
  const claimSecret = deriveWalletClaimSecret(spendSk, scopedLabel);
  const claimNonce =
    args.claimNonceHex && args.claimNonceHex.trim()
      ? hexToBytes(args.claimNonceHex.trim())
      : deriveDeterministicClaimNonce(spendSk, domainSep, scopedLabel);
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
  const tokenOwnerTag = await getFortShieldedContractTag(args.account, args.tokenAddress);
  const assetHash = zkPoseidon2HashBytes(tokenRaw);
  const spenderHash = zkPoseidon2HashBytes(spenderRaw);
  const genesisDigest = zkPoseidon2HashBytes(genesisRaw);

  const callbackBytes = args.callbackDataHex
    ? hexToBytes(args.callbackDataHex)
    : new Uint8Array(0);
  const operationHash = args.operationHashHex
    ? hexToBytes(args.operationHashHex)
    : zkPoseidon2HashBytes(callbackBytes);
  if (operationHash.length !== 32) {
    throw new Error("operationHash must be 32 bytes.");
  }

  const liveDomainSep = await tryQueryDomainSeparator(args.network, args.tokenAddress);
  const baseDom = computeFrcDomainSeparator(tokenRaw, BigInt(args.chainId));
  const domainSep = liveDomainSep ?? zkPoseidon2Compress(baseDom, genesisDigest);

  const permitNonce = randomCanonicalDigest();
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
    false
  );

  const proved = proveForlicaCircuit(resolved.circuit, args.tokenAddress, {
    privateDigests: {
      spendSk,
      permitNonce,
    },
    privateU128s: {
      remainingCap: args.maxAmount - amount,
    },
    publicBytes32: {
      assetHash,
      zeroSalt: ZERO_32,
      tokenOwnerTag,
      domainSep,
      genesisDigest,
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
  });

  const sel = fip4Selector(
    "consumeScopedPermitAndCall(bytes32,tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
  );
  const calldata = concatBytes(
    sel,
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
}

export function inspectL2RequestForSpendAuthority(sp: Record<string, any>): {
  touchesSpendAuthority: boolean;
  reasons: string[];
} {
  const reasons: string[] = [];
  const checkMap = (label: string, obj: Record<string, unknown> | undefined) => {
    if (!obj || typeof obj !== "object") return;
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v !== "string") continue;
      if (v.includes("$wallet.spendSk")) {
        reasons.push(`${label}.${k} references $wallet.spendSk`);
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
  return { touchesSpendAuthority: reasons.length > 0, reasons };
}

function splitTopLevelArgs(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth < 0) throw new Error("Unbalanced parentheses in wallet derivation expression.");
    } else if (ch === "," && depth === 0) {
      parts.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (depth !== 0) throw new Error("Unbalanced parentheses in wallet derivation expression.");
  const tail = inner.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

export interface WalletDerivationContext {
  spendSk: Uint8Array;
  ownerPk: Uint8Array;
  deriveScopedTag: (contractAddress: string) => Promise<Uint8Array>;
  resolveDomainSeparator?: (contractAddress: string) => Promise<Uint8Array>;
  origin?: string | null;
}

/**
 * Pure, testable B1 derivation evaluator:
 * - Supports `$wallet.spendSk`, `$wallet.ownerPk`, `$wallet.claimSecret:<label>` (strictly forbidden as top-level public outputs)
 * - Supports `$wallet.scopedTag:<fort1...>`, `$wallet.claimCommitment:<domHex_or_fort1>:<label>[:<nonceHex>]`,
 *   `$wallet.claimNonce:<domHex_or_fort1>:<label>`, `$wallet.hash(<expr>)`, `$wallet.compress(<a>, <b>)`,
 *   `$wallet.poseidon2(<domain>, <arg1>, ...)`, and `u128:<value>` operands
 * - Nesting depth up to 8 (B1 requires >= 6)
 * - Denies reserved domains in generic `$wallet.poseidon2(...)`:
 *   - `0x46540107` (`DOM_CALLER_TAG` — must use `$wallet.scopedTag:<addr>`)
 *   - `0x46540101` (`DOM_SPEND_PK`) with 1 operand
 *   - `0x46545343` (`DOM_WALLET_CLAIM_SECRET`)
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
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.spendSk` is strictly forbidden in public inputs (private_digests or hashed inside $wallet.poseidon2 only)."
      );
    }
    return ctx.spendSk;
  }
  if (trimmed === "$wallet.ownerPk") {
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.ownerPk` is forbidden in public inputs to prevent cross-protocol linking (use `$wallet.scopedTag:<addr>` or `$wallet.poseidon2(...)`)."
      );
    }
    return ctx.ownerPk;
  }
  if (trimmed.startsWith("$wallet.claimSecret:")) {
    if (!allowTopLevelSecrets) {
      throw new Error(
        "Security block: `$wallet.claimSecret:<label>` is strictly forbidden in public inputs (use `$wallet.claimCommitment:...`)."
      );
    }
    const label = namespaceClaimLabel(trimmed.slice("$wallet.claimSecret:".length), ctx.origin);
    return deriveWalletClaimSecret(ctx.spendSk, label);
  }
  if (trimmed.startsWith("$wallet.scopedTag:")) {
    const target = trimmed.slice("$wallet.scopedTag:".length).trim();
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
    return deriveDeterministicClaimNonce(ctx.spendSk, domBytes, scopedLabel);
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
    const claimSecret = deriveWalletClaimSecret(ctx.spendSk, scopedLabel);
    const claimNonce =
      parts.length === 3 && parts[2].trim()
        ? hexToBytes(parts[2].trim())
        : deriveDeterministicClaimNonce(ctx.spendSk, domainSep, scopedLabel);
    return zkPoseidon2Sponge(DOM_FS_CLAIM, [domainSep, claimSecret, claimNonce]);
  }
  if (trimmed.startsWith("$wallet.hash(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.hash(".length, -1).trim();
    if (!inner) throw new Error("`$wallet.hash(...)` requires exactly 1 argument.");
    const argBytes = await resolveWalletDigestExpr(inner, ctx, true, depth + 1);
    return zkPoseidon2HashBytes(argBytes);
  }
  if (trimmed.startsWith("$wallet.compress(") && trimmed.endsWith(")")) {
    const inner = trimmed.slice("$wallet.compress(".length, -1);
    const args = splitTopLevelArgs(inner);
    if (args.length !== 2) {
      throw new Error("`$wallet.compress(a, b)` requires exactly 2 digest arguments.");
    }
    const a = await resolveWalletDigestExpr(args[0], ctx, true, depth + 1);
    const b = await resolveWalletDigestExpr(args[1], ctx, true, depth + 1);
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
    // B1 Guard Rail: deny reserved domains in generic derivations
    if (domain === DOM_CALLER_TAG) {
      throw new Error(
        "Security block: domain 0x46540107 (DOM_CALLER_TAG) is forbidden in generic $wallet.poseidon2 derivations (use $wallet.scopedTag:<fort1...>)."
      );
    }
    if (domain === DOM_WALLET_CLAIM_SECRET) {
      throw new Error(
        "Security block: domain 0x46545343 (DOM_WALLET_CLAIM_SECRET) is forbidden in generic $wallet.poseidon2 derivations."
      );
    }
    if (domain === DOM_SPEND_PK && args.length === 2) {
      throw new Error(
        "Security block: 1-operand domain 0x46540101 (DOM_SPEND_PK) is forbidden in generic $wallet.poseidon2 derivations."
      );
    }
    const resolvedArgs: Uint8Array[] = [];
    for (let i = 1; i < args.length; i++) {
      resolvedArgs.push(await resolveWalletDigestExpr(args[i], ctx, true, depth + 1));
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
}): Promise<{
  payload: Uint8Array;
  verifierIdHex: string;
  publicInputs: Record<string, string>;
}> {
  const { circuit, abi, contractAddress, params, ctx } = args;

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

  const privateDigests: Record<string, Uint8Array> = {};
  for (const [k, v] of Object.entries(params.privateDigests ?? {})) {
    privateDigests[k] = await resolveWalletDigestExpr(v, ctx, true);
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
    const resolved = await resolveWalletDigestExpr(v, ctx, false);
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
          const resolved = await resolveWalletDigestExpr(rawVal, ctx, false);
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
          const bi = BigInt(String(params.args[pn]));
          publicU64s[pn] = bi;
          publicInputsOut[pn] = bi.toString();
        }
      }
    }
  }

  const proved = proveForlicaCircuit(circuit, contractAddress, {
    privateDigests,
    privateU128s,
    privateBools: params.privateBools,
    privateMerklePaths: Object.keys(privateMerklePaths).length > 0 ? privateMerklePaths : undefined,
    publicBytes32,
    publicU128s,
    publicU64s,
    zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
  });

  const abiEntries: readonly Fip4AbiEntry[] = Array.isArray(abi)
    ? (abi as readonly Fip4AbiEntry[])
    : Array.isArray((abi as Fip4ContractAbi | null | undefined)?.entries)
      ? (abi as Fip4ContractAbi).entries
      : [];
  const abiEntry = abiEntries.find(
    (e) => e.name === circuit.function_name || e.selector === circuit.selector
  );

  // Mode 1 (Preferred B1 API): Encode calldata directly from verified ABI + resolved public inputs + args!
  if (!params.calldataPrefixHex) {
    if (!abi || !abiEntry) {
      throw new Error(
        `Verified ABI entry for ${circuit.function_name} is required when calldata_prefix_hex is omitted.`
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
            argVal = await resolveWalletDigestExpr(trimmed, ctx, false);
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

    const payload = encodeCall(abiEntries, abiEntry.signature ?? abiEntry.name, [
      ...encodedValues,
      proved.proof,
    ]);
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
          if (!bytesEqual(slice, u64le(publicU64s[param.name]))) {
            throw new Error(
              `Calldata mismatch for public u64 "${param.name}" at offset ${cursor}.`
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

  const built = await proveAndBuildVerifiedL2Payload({
    circuit: resolved.circuit,
    abi: resolved.abi,
    contractAddress: args.params.contractAddress,
    params: args.params,
    ctx: {
      spendSk,
      ownerPk,
      deriveScopedTag: (target) => getFortShieldedContractTag(args.account, target),
      resolveDomainSeparator: (target) => queryContractDomainSeparator(args.network, target),
      origin: args.params.origin,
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
}
