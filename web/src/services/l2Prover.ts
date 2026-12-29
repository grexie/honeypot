/**
 * Honeypot — Zero-Custody FRC-2634 Scoped Permit & Generic Verified L2 Prover
 *
 * Constructs Plonky3 `Fip114L2Air` STARK proofs strictly inside Honeypot's local browser
 * WASM enclave (`fort_zk.wasm`) using Fortscan-verified + live on-chain `code_hash`-checked
 * circuit descriptors. `spend_sk` and note secrets NEVER leave Honeypot RAM.
 */

import {
  computeFrcDomainSeparator,
  decodeFortAddress,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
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

const DOM_FRC2634_SCOPED_SCOPE = 0x46542606;
const DOM_FRC2634_SCOPED_NF = 0x46542607;
const DOM_FRC2634_SCOPED_DIGEST = 0x46542608;
const ZERO_32 = new Uint8Array(32);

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

async function queryDomainSeparator(
  network: NetworkConfig,
  contractAddr: string
): Promise<Uint8Array | null> {
  try {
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
    if (!res.ok) return null;
    const data = await res.json();
    const raw = data?.output_hex ?? data?.return_data;
    const bytes =
      typeof raw === "string"
        ? hexToBytes(raw)
        : Array.isArray(raw)
          ? Uint8Array.from(raw)
          : new Uint8Array(0);
    return bytes.length === 32 ? bytes : null;
  } catch {
    return null;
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
  /** Ready-to-submit top-level FIP-4 calldata for `ScopedPermitFRC20.consumeScopedPermitAndCall(...)`. */
  calldata_hex: string;
}

/**
 * Builds and proves an atomic FRC-2634 Scoped Cross-Contract Permit locally in WASM RAM.
 * Binds token contract, spender contract, maxAmount, amount <= maxAmount, operation/callbackData
 * commitment, expiryMs, single-use nonce/nullifier, chainId + genesisHash + domainSeparator,
 * and proof of spending authority from the owner's contract-scoped token identity.
 */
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

  const liveDomainSep = await queryDomainSeparator(args.network, args.tokenAddress);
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

export interface GenericVerifiedL2CallParams {
  contractAddress: string;
  functionName: string;
  /** Exact FIP-4 calldata prefix BEFORE the trailing `u32-len || zkProof` bytes. */
  calldataPrefixHex: string;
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
}

/**
 * Resolves wallet-local secret placeholders (`$wallet.spendSk`, `$wallet.ownerPk`,
 * `$wallet.scopedTag:<fort1...>`) strictly inside Honeypot's browser RAM so external dApps
 * can request Plonky3 STARK proofs for ANY Fortscan-verified contract without ever seeing
 * `spend_sk` or private note openings.
 */
async function resolveWalletDigestPlaceholder(
  raw: string,
  account: FortitudeAccount,
  spendSk: Uint8Array,
  ownerPk: Uint8Array
): Promise<Uint8Array> {
  const trimmed = raw.trim();
  if (trimmed === "$wallet.spendSk") return spendSk;
  if (trimmed === "$wallet.ownerPk") return ownerPk;
  if (trimmed.startsWith("$wallet.scopedTag:")) {
    const target = trimmed.slice("$wallet.scopedTag:".length).trim();
    return await getFortShieldedContractTag(account, target);
  }
  return hexToBytes(trimmed);
}

export async function buildVerifiedGenericL2CallEnvelope(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  params: GenericVerifiedL2CallParams;
  l1Spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  l1AnchorRoot: Uint8Array;
  chainId: number;
  genesisHash: string;
}): Promise<{ envelope: ShieldedTxEnvelope; verifierIdHex: string; codeHash: string }> {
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

  const privateDigests: Record<string, Uint8Array> = {};
  for (const [k, v] of Object.entries(args.params.privateDigests ?? {})) {
    privateDigests[k] = await resolveWalletDigestPlaceholder(v, args.account, spendSk, ownerPk);
  }
  const privateU128s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(args.params.privateU128s ?? {})) {
    privateU128s[k] = BigInt(v);
  }
  const privateMerklePaths: Record<string, readonly L2MerklePathStep[]> = {};
  for (const [k, steps] of Object.entries(args.params.privateMerklePaths ?? {})) {
    privateMerklePaths[k] = steps.map(([isRight, sibHex]) => [
      Boolean(isRight),
      hexToBytes(sibHex),
    ] as L2MerklePathStep);
  }
  const publicBytes32: Record<string, Uint8Array> = {};
  for (const [k, v] of Object.entries(args.params.publicBytes32 ?? {})) {
    publicBytes32[k] = await resolveWalletDigestPlaceholder(v, args.account, spendSk, ownerPk);
  }
  const publicU128s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(args.params.publicU128s ?? {})) {
    publicU128s[k] = BigInt(v);
  }
  const publicU64s: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(args.params.publicU64s ?? {})) {
    publicU64s[k] = BigInt(v);
  }

  const proved = proveForlicaCircuit(resolved.circuit, args.params.contractAddress, {
    privateDigests,
    privateU128s,
    privateBools: args.params.privateBools,
    privateMerklePaths: Object.keys(privateMerklePaths).length > 0 ? privateMerklePaths : undefined,
    publicBytes32,
    publicU128s,
    publicU64s,
    zkBlindingSeedHex: bytesToHex(randomCanonicalDigest()),
  });

  const prefixBytes = hexToBytes(args.params.calldataPrefixHex);
  if (prefixBytes.length < 4) {
    throw new Error("calldataPrefixHex must include the 4-byte FIP-4 selector.");
  }
  const expectedSel = hexToBytes(resolved.circuit.selector);
  if (
    expectedSel.length === 4 &&
    (prefixBytes[0] !== expectedSel[0] ||
      prefixBytes[1] !== expectedSel[1] ||
      prefixBytes[2] !== expectedSel[2] ||
      prefixBytes[3] !== expectedSel[3])
  ) {
    throw new Error(
      `Calldata selector does not match verified circuit ${resolved.circuit.function_name} (${resolved.circuit.selector}).`
    );
  }

  const payload = concatBytes(prefixBytes, encodeL2Proof(proved.proof));
  const gasLimit = Math.min(10_000_000, Math.max(100_000, args.params.gasLimit ?? 6_000_000));
  const attachedValue = args.params.attachedValue ?? 0n;
  const envelope = buildFortShieldedContractCall({
    account: args.account,
    spends: args.l1Spends,
    contractAddress: args.params.contractAddress,
    payload,
    attachedValue,
    disclosedValue: attachedValue > 0n ? attachedValue : null,
    fee: fortShieldedCallFee(gasLimit),
    gasLimit,
    scoped: args.params.scoped ?? false,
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
