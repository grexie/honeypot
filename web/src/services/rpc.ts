/**
 * Honeypot — Unified EVM JSON-RPC, Fortitude Testnet RPC & Live USD Price Client
 *
 * All external traffic flows through Honeypot's Solid Hosted `/api/*` zero-trust egress proxy
 * so the browser adheres strictly to Solid Hosted's `default-src 'self'` CSP.
 */

import {
  computeLocalNoteMerklePath,
  FORTITUDE_TESTNET_ROSTER,
  parseJsonSafeBigInt,
  strictBftQuorum,
  verifyFinalityCertificate,
  verifyNoteMerklePath,
  type FinalityCertificateJson,
} from "libfortitude";
import { encodeAbiParameters, type Hex } from "viem";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  decodeErc20DecimalsResult,
  decodeErc20SymbolResult,
  encodeErc20Allowance,
  encodeErc20BalanceOf,
  encodeErc20Decimals,
  encodeErc20Symbol,
} from "../crypto/evm";
import {
  buildFortShieldedTransfer,
  decodeFip4String,
  decodeU256Le,
  deriveTag40Bytes,
  encodeFrc20BalanceOf,
  encodeFrc20BalanceOfTag40,
  encodeFrc20IconUrl,
  ensureFortZkReady,
  fip4Selector,
  FORT_SHIELDED_TRANSFER_FEE,
  getFortShieldedAddressString,
  getFortShieldedContractTag,
  scanFortOwnedNotes,
  stringifyFortJson,
  type FortitudeAccount,
  type FortTxEnvelope,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedNoteRecord,
  type ShieldedPaymentAddress,
  type ShieldedTxEnvelope,
} from "../crypto/fortitude";
import {
  getEffectiveEvmFeeCap,
  validateEvmFeeParams,
  type EvmChainFeeCapOverride,
  type EvmFeeCheckResult,
  type EvmTxCategory,
} from "./evmFeePolicy";
import type { NetworkConfig } from "./networks";
import { syncFrc34AccountState } from "./frc34";
import {
  accountCacheKey,
  chainCacheKey,
  getPendingSubmittedPublicNullifiers,
  getVolatileAccountNoteState,
  loadCachedCommitments,
  loadCachedPublicNullifiers,
  markSubmittedPublicNullifiers,
  MAX_EPOCH_LEAVES,
  NOTE_SYNC_PAGE_LIMIT,
  resetCachedPublicNullifiers,
  saveCachedCommitments,
  saveCachedPublicNullifiers,
} from "./noteSyncCache";
import { DEFAULT_FORT_TFRC20_ADDR, type TokenConfig } from "./tokens";

let rpcIdCounter = 1;

function sanitizeHttpError(label: string, status: number, rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return `${label} returned HTTP ${status}`;
  if (/^<!doctype|^<html|^<\?xml|<head>|<body/i.test(trimmed)) {
    const titleMatch = trimmed.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    const hint = titleMatch?.[1]?.replace(/\s+/g, " ").trim();
    return hint
      ? `${label} error (HTTP ${status}: ${hint})`
      : `${label} temporarily unavailable (HTTP ${status})`;
  }
  return trimmed.length > 220 ? `${trimmed.slice(0, 220)}…` : trimmed;
}

export async function evmRpcCall<T = any>(
  network: NetworkConfig,
  method: string,
  params: unknown[] = []
): Promise<T> {
  const res = await fetch("/api/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chainId: network.chainId,
      rpcUrl: network.rpcUrl,
      payload: {
        jsonrpc: "2.0",
        id: rpcIdCounter++,
        method,
        params,
      },
    }),
  });
  const text = await res.text();
  let data: any;
  try {
    data = JSON.parse(text);
  } catch {
    console.error("[honeypot:rpc] evmRpcCall parse failed", {
      code: "PARSE_ERROR",
      status: res.status,
      reason: method,
    });
    throw new Error(sanitizeHttpError(`${network.shortName} RPC`, res.status, text));
  }
  if (!res.ok) {
    console.error("[honeypot:rpc] evmRpcCall failed", {
      code: "HTTP_ERROR",
      status: res.status,
      reason: data?.error || data?.message || method,
    });
    throw new Error(data?.error || data?.message || `${network.shortName} RPC HTTP ${res.status}`);
  }
  if (data?.error) {
    console.error("[honeypot:rpc] evmRpcCall jsonrpc error", {
      code: data.error.code ?? "JSONRPC_ERROR",
      status: res.status,
      reason: data.error.message || method,
    });
    throw new Error(data.error.message || JSON.stringify(data.error));
  }
  return data.result as T;
}

export async function evmRpcBatchCall<T = any>(
  network: NetworkConfig,
  calls: Array<{ method: string; params?: unknown[] }>
): Promise<Array<T | null>> {
  if (calls.length === 0) return [];
  const startId = rpcIdCounter;
  rpcIdCounter += calls.length;
  const payload = calls.map((c, idx) => ({
    jsonrpc: "2.0",
    id: startId + idx,
    method: c.method,
    params: c.params ?? [],
  }));
  const res = await fetch("/api/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chainId: network.chainId,
      rpcUrl: network.rpcUrl,
      payload,
    }),
  });
  const text = await res.text();
  let data: any;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(sanitizeHttpError(`${network.shortName} RPC`, res.status, text));
  }
  if (!res.ok) {
    throw new Error(data?.error || data?.message || `${network.shortName} RPC HTTP ${res.status}`);
  }
  if (!Array.isArray(data)) {
    if (data?.error) {
      throw new Error(data.error.message || JSON.stringify(data.error));
    }
    throw new Error(`${network.shortName} RPC batch did not return an array.`);
  }
  const byId = new Map<number, any>();
  for (const item of data) {
    if (item && typeof item === "object" && typeof item.id === "number") {
      byId.set(item.id, item);
    }
  }
  return calls.map((_, idx) => {
    const item = byId.get(startId + idx);
    if (!item || item.error) return null;
    return (item.result ?? null) as T | null;
  });
}

export async function getEvmNativeBalance(
  network: NetworkConfig,
  address: `0x${string}`
): Promise<bigint> {
  const hex = await evmRpcCall<string>(network, "eth_getBalance", [address, "latest"]);
  return BigInt(hex || "0x0");
}

export async function getErc20Balance(
  network: NetworkConfig,
  tokenAddress: `0x${string}`,
  owner: `0x${string}`
): Promise<bigint> {
  const data = encodeErc20BalanceOf(owner);
  const res = await evmRpcCall<string>(network, "eth_call", [
    { to: tokenAddress, data },
    "latest",
  ]);
  if (!res || res === "0x") return 0n;
  return BigInt(res);
}

export async function getErc20Allowance(
  network: NetworkConfig,
  tokenAddress: `0x${string}`,
  owner: `0x${string}`,
  spender: `0x${string}`
): Promise<bigint> {
  const data = encodeErc20Allowance(owner, spender);
  const res = await evmRpcCall<string>(network, "eth_call", [
    { to: tokenAddress, data },
    "latest",
  ]);
  if (!res || res === "0x") return 0n;
  return BigInt(res);
}

export interface EvmTxParamsResult {
  nonce: number;
  gas: bigint;
  gasEstimated: boolean;
  simulationReverted: boolean;
  revertReason?: string;
  feeType: "eip1559" | "legacy";
  baseFeePerGas?: bigint;
  gasPrice?: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  estimatedFeeWei: bigint;
  maxFeeWei: bigint;
  l1DataFeeWei: bigint;
  l1DataFeeNote?: string;
  feeCheck: EvmFeeCheckResult;
}

export interface GetEvmTxParamsOptions {
  txType?: EvmTxCategory;
  transferValueWei?: bigint;
  gasOverride?: bigint;
  overrides?: Record<number, EvmChainFeeCapOverride> | null;
  allowOverride?: boolean;
  /** Default `true`: blocks immediately by throwing when fees exceed `evmFeePolicy` caps. Set `false` ONLY for pre-sign UI preview rendering so the UI can display exact cap violations while keeping signing disabled. */
  throwOnCapExceeded?: boolean;
  /** Default `false`: when `true`, skips throwing on `eth_estimateGas` failure (still surfaces `simulationReverted: true` + `revertReason`). */
  allowRevertFallback?: boolean;
}

const OP_STACK_GAS_PRICE_ORACLE = "0x420000000000000000000000000000000000000f" as const;
const OP_GET_L1_FEE_SELECTOR = "0x49948e0e";

function parseRpcBigIntStrict(raw: unknown, label: string): bigint {
  if (typeof raw !== "string" && typeof raw !== "number" && typeof raw !== "bigint") {
    throw new Error(`Malformed RPC ${label}: ${String(raw)}`);
  }
  const s = String(raw).trim();
  if (!s || s === "0x" || s === "0X") return 0n;
  if (!/^0x[0-9a-fA-F]+$/.test(s) && !/^\d+$/.test(s)) {
    throw new Error(`Malformed RPC ${label}: ${s}`);
  }
  return BigInt(s);
}

async function estimateOpStackL1DataFee(
  network: NetworkConfig,
  tx: { to?: `0x${string}`; value?: bigint; data?: `0x${string}` }
): Promise<{ l1DataFeeWei: bigint; l1DataFeeNote: string }> {
  try {
    // Approximate unsigned tx byte payload for GasPriceOracle.getL1Fee(bytes):
    // 110 bytes fixed RLP/signature header overhead + calldata bytes.
    const cleanData = (tx.data && tx.data !== "0x" ? tx.data : "0x").replace(/^0x/i, "");
    const approxHex = `0x${"f8".repeat(110)}${cleanData}` as Hex;
    const encodedArgs = encodeAbiParameters([{ type: "bytes" }], [approxHex]).slice(2);
    const resHex = await evmRpcCall<string>(network, "eth_call", [
      { to: OP_STACK_GAS_PRICE_ORACLE, data: `${OP_GET_L1_FEE_SELECTOR}${encodedArgs}` },
      "latest",
    ]);
    const fee = parseRpcBigIntStrict(resHex, "getL1Fee");
    if (fee > 0n) {
      return {
        l1DataFeeWei: fee,
        l1DataFeeNote: "Includes estimated OP-Stack L1 data posting fee.",
      };
    }
  } catch {
    // Fall back to explicit exclusion disclosure when oracle call unavailable
  }
  return {
    l1DataFeeWei: 0n,
    l1DataFeeNote: "Excludes OP-Stack L1 data posting fee (actual L1 blob fee may add a small charge).",
  };
}

export async function getEvmTxParams(
  network: NetworkConfig,
  from: `0x${string}`,
  tx: { to?: `0x${string}`; value?: bigint; data?: `0x${string}` },
  options: GetEvmTxParamsOptions = {}
): Promise<EvmTxParamsResult> {
  const txType: EvmTxCategory =
    options.txType ??
    (tx.data && tx.data !== "0x" ? "wc_contract_call" : "native_transfer");
  const { cap } = getEffectiveEvmFeeCap(
    network.chainId,
    options.overrides,
    options.allowOverride ?? true
  );

  const [nonceHex, latestBlock, gasPriceHex] = await Promise.all([
    evmRpcCall<string>(network, "eth_getTransactionCount", [from, "pending"]),
    evmRpcCall<{ baseFeePerGas?: string | null } | null>(network, "eth_getBlockByNumber", [
      "latest",
      false,
    ]).catch(() => null),
    evmRpcCall<string>(network, "eth_gasPrice", []).catch(() => null),
  ]);

  const nonceBi = parseRpcBigIntStrict(nonceHex ?? "0x0", "nonce");
  if (nonceBi < 0n || nonceBi > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Invalid EVM account nonce: ${nonceBi.toString()}`);
  }
  const nonce = Number(nonceBi);

  let gas = options.gasOverride ?? 21_000n;
  let gasEstimated = false;
  let simulationReverted = false;
  let revertReason: string | undefined;

  if (options.gasOverride !== undefined) {
    gas = options.gasOverride;
    gasEstimated = true;
  } else {
    try {
      const estHex = await evmRpcCall<string>(network, "eth_estimateGas", [
        {
          from,
          to: tx.to,
          value: tx.value ? `0x${tx.value.toString(16)}` : undefined,
          data: tx.data && tx.data !== "0x" ? tx.data : undefined,
        },
      ]);
      const est = parseRpcBigIntStrict(estHex, "eth_estimateGas");
      if (est <= 0n) throw new Error("RPC returned zero gas estimate.");
      gas = (est * 125n) / 100n; // +25% safety margin
      gasEstimated = true;
    } catch (estErr: any) {
      simulationReverted = true;
      revertReason = estErr instanceof Error ? estErr.message : String(estErr || "eth_estimateGas reverted");
      // F6: Fail closed by default when `eth_estimateGas` reverts; only UI previews pass `allowRevertFallback: true`.
      if (!(options.allowRevertFallback ?? false)) {
        throw new Error(`Transaction simulation reverted: ${revertReason}`);
      }
      gas = tx.data && tx.data !== "0x" ? 180_000n : 21_000n;
      gasEstimated = false;
    }
  }

  const rawBaseFee =
    latestBlock && typeof latestBlock === "object" && latestBlock.baseFeePerGas
      ? parseRpcBigIntStrict(latestBlock.baseFeePerGas, "baseFeePerGas")
      : 0n;

  let feeType: "eip1559" | "legacy";
  let baseFeePerGas: bigint | undefined;
  let gasPrice: bigint | undefined;
  let maxFeePerGas: bigint;
  let maxPriorityFeePerGas: bigint;
  let estimatedFeePerGas: bigint;

  if (rawBaseFee > 0n && !cap?.supportsLegacyFallback) {
    feeType = "eip1559";
    baseFeePerGas = rawBaseFee;
    const defaultPrio = cap?.defaultPriorityFeePerGasWei ?? 1_000_000_000n;
    let priority = defaultPrio;
    try {
      const prioHex = await evmRpcCall<string>(network, "eth_maxPriorityFeePerGas", []);
      const parsedPrio = parseRpcBigIntStrict(prioHex, "eth_maxPriorityFeePerGas");
      if (parsedPrio > 0n) priority = parsedPrio;
    } catch {
      priority = defaultPrio;
    }
    // Enforce Polygon PoS minimum tip floor (25-30 gwei) so txs aren't dropped by validators
    if ((network.chainId === 137 || network.chainId === 80002) && priority < 25_000_000_000n) {
      priority = 30_000_000_000n;
    }
    maxPriorityFeePerGas = priority;
    maxFeePerGas = 2n * rawBaseFee + priority;
    estimatedFeePerGas = rawBaseFee + priority;
  } else if (cap?.supportsLegacyFallback && rawBaseFee === 0n) {
    // BSC / BSC Testnet legacy Type-0 gasPrice path when baseFeePerGas is 0 or absent
    feeType = "legacy";
    const gp = gasPriceHex ? parseRpcBigIntStrict(gasPriceHex, "eth_gasPrice") : 0n;
    if (gp <= 0n) {
      throw new Error(`${network.shortName} RPC returned zero or unavailable gasPrice.`);
    }
    gasPrice = gp;
    maxFeePerGas = gp;
    maxPriorityFeePerGas = 0n;
    estimatedFeePerGas = gp;
  } else if (rawBaseFee > 0n) {
    // BSC or other chain reporting non-zero baseFeePerGas: use EIP-1559 cleanly
    feeType = "eip1559";
    baseFeePerGas = rawBaseFee;
    const defaultPrio = cap?.defaultPriorityFeePerGasWei ?? 1_000_000_000n;
    let priority = defaultPrio;
    try {
      const prioHex = await evmRpcCall<string>(network, "eth_maxPriorityFeePerGas", []);
      const parsedPrio = parseRpcBigIntStrict(prioHex, "eth_maxPriorityFeePerGas");
      if (parsedPrio > 0n) priority = parsedPrio;
    } catch {
      priority = defaultPrio;
    }
    maxPriorityFeePerGas = priority;
    maxFeePerGas = 2n * rawBaseFee + priority;
    estimatedFeePerGas = rawBaseFee + priority;
  } else {
    // Fallback when eth_getBlockByNumber omitted baseFeePerGas: use gasPrice
    const gp = gasPriceHex ? parseRpcBigIntStrict(gasPriceHex, "eth_gasPrice") : 0n;
    if (gp <= 0n) {
      throw new Error(`${network.shortName} RPC returned zero or unavailable gas price.`);
    }
    if (cap?.supportsLegacyFallback) {
      feeType = "legacy";
      gasPrice = gp;
      maxFeePerGas = gp;
      maxPriorityFeePerGas = 0n;
      estimatedFeePerGas = gp;
    } else {
      feeType = "eip1559";
      const defaultPrio = cap?.defaultPriorityFeePerGasWei ?? 1_000_000_000n;
      let priority = defaultPrio;
      try {
        const prioHex = await evmRpcCall<string>(network, "eth_maxPriorityFeePerGas", []);
        const parsedPrio = parseRpcBigIntStrict(prioHex, "eth_maxPriorityFeePerGas");
        if (parsedPrio > 0n) priority = parsedPrio;
      } catch {
        priority = gp / 10n > 0n ? gp / 10n : defaultPrio;
      }
      // F7: Enforce Polygon PoS minimum tip floor (25 -> 30 gwei) in fallback EIP-1559 branch too
      if ((network.chainId === 137 || network.chainId === 80002) && priority < 25_000_000_000n) {
        priority = 30_000_000_000n;
      }
      maxPriorityFeePerGas = priority;
      maxFeePerGas = (gp * 135n) / 100n + priority;
      estimatedFeePerGas = gp;
    }
  }

  let l1DataFeeWei = 0n;
  let l1DataFeeNote: string | undefined;
  if (cap?.isOpStack) {
    const l1 = await estimateOpStackL1DataFee(network, tx);
    l1DataFeeWei = l1.l1DataFeeWei;
    l1DataFeeNote = l1.l1DataFeeNote;
  }

  const feeCheck = validateEvmFeeParams({
    chainId: network.chainId,
    txType,
    gas,
    feeType,
    maxFeePerGas: feeType === "eip1559" ? maxFeePerGas : undefined,
    maxPriorityFeePerGas: feeType === "eip1559" ? maxPriorityFeePerGas : undefined,
    gasPrice: feeType === "legacy" ? gasPrice : undefined,
    estimatedFeePerGas,
    l1DataFeeWei,
    l1DataFeeNote,
    transferValueWei: options.transferValueWei,
    overrides: options.overrides,
    allowOverride: options.allowOverride ?? true,
  });

  if (!feeCheck.ok && (options.throwOnCapExceeded ?? true)) {
    throw new Error(`Security block (EVM fee policy): ${feeCheck.violations.join(" ")}`);
  }

  return {
    nonce,
    gas,
    gasEstimated,
    simulationReverted,
    revertReason,
    feeType,
    baseFeePerGas,
    gasPrice,
    maxFeePerGas,
    maxPriorityFeePerGas,
    estimatedFeeWei: feeCheck.estimatedFeeWei,
    maxFeeWei: feeCheck.maxFeeWei,
    l1DataFeeWei,
    l1DataFeeNote,
    feeCheck,
  };
}

/**
 * Live on-chain ERC-20 `decimals()` & `symbol()` verification (prevents MCP `decimals` spoofing).
 */
export async function fetchLiveErc20Metadata(
  network: NetworkConfig,
  tokenAddress: `0x${string}`
): Promise<{ decimals: number; symbol: string }> {
  const [decHex, symHex] = await Promise.all([
    evmRpcCall<string>(network, "eth_call", [
      { to: tokenAddress, data: encodeErc20Decimals() },
      "latest",
    ]),
    evmRpcCall<string>(network, "eth_call", [
      { to: tokenAddress, data: encodeErc20Symbol() },
      "latest",
    ]).catch(() => "0x"),
  ]);
  if (!decHex || decHex === "0x") {
    throw new Error(`Live on-chain decimals() call returned empty data for ${tokenAddress}.`);
  }
  const decimals = decodeErc20DecimalsResult(decHex);
  const symbol = symHex ? decodeErc20SymbolResult(symHex) : "";
  return { decimals, symbol };
}

const FRC20_SEL_DECIMALS_HEX = bytesToHex(fip4Selector("decimals()"));
const FRC20_SEL_SYMBOL_HEX = bytesToHex(fip4Selector("symbol()"));

/**
 * Live on-chain FRC-20 `decimals()` & `symbol()` verification via `/api/fortitude` `/call`.
 */
export async function fetchLiveFrc20Metadata(
  network: NetworkConfig,
  contractAddress: string
): Promise<{ decimals: number; symbol: string }> {
  const [decRes, symRes] = await Promise.all([
    fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: { to: contractAddress, data_hex: FRC20_SEL_DECIMALS_HEX },
    }),
    fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: { to: contractAddress, data_hex: FRC20_SEL_SYMBOL_HEX },
    }).catch(() => ({ output_hex: undefined })),
  ]);
  if (!decRes?.output_hex) {
    throw new Error(`Live on-chain FRC-20 decimals() returned empty output for ${contractAddress}.`);
  }
  const decBytes = hexToBytes(decRes.output_hex);
  if (decBytes.length === 0) {
    throw new Error(`Live on-chain FRC-20 decimals() returned 0 bytes for ${contractAddress}.`);
  }
  // Support u8 (1 byte), u64 LE (8 bytes), or u256 LE (32 bytes)
  const decVal =
    decBytes.length === 1
      ? BigInt(decBytes[0])
      : decBytes.length >= 32
        ? decodeU256Le(decBytes.slice(0, 32))
        : decBytes.reduceRight((acc, b) => (acc << 8n) | BigInt(b), 0n);
  if (decVal < 0n || decVal > 36n) {
    throw new Error(`Live on-chain FRC-20 decimals() out of safe range (0..36): ${decVal.toString()}.`);
  }
  let symbol = "";
  if (symRes?.output_hex) {
    try {
      symbol = decodeFip4String(hexToBytes(symRes.output_hex)).trim().slice(0, 32);
    } catch {
      symbol = "";
    }
  }
  return { decimals: Number(decVal), symbol };
}

export interface VerifiedMcpTokenMetadata {
  decimals: number;
  symbol: string;
  symbolMismatchWarning?: string;
}

/**
 * Queries live on-chain `decimals()` & `symbol()` for any MCP ERC-20 or FRC-20 `send` and
 * FAILS CLOSED if the live query fails or if the agent-supplied `claimedDecimals` disagrees
 * with the live on-chain `decimals()`.
 */
export async function verifyMcpTokenSendMetadata(args: {
  network: NetworkConfig;
  tokenAddress: string;
  claimedDecimals?: unknown;
  claimedSymbol?: string;
}): Promise<VerifiedMcpTokenMetadata> {
  const cleanAddr = args.tokenAddress.trim();
  const live =
    args.network.kind === "evm"
      ? await fetchLiveErc20Metadata(args.network, cleanAddr as `0x${string}`)
      : await fetchLiveFrc20Metadata(args.network, cleanAddr);

  if (args.claimedDecimals !== undefined && args.claimedDecimals !== null) {
    if (
      typeof args.claimedDecimals !== "number" ||
      !Number.isInteger(args.claimedDecimals) ||
      args.claimedDecimals !== live.decimals
    ) {
      throw new Error(
        `Security block: agent-supplied token decimals (${String(args.claimedDecimals)}) disagrees with live on-chain decimals() (${live.decimals}) for ${cleanAddr}.`
      );
    }
  }

  let symbolMismatchWarning: string | undefined;
  const claimedSym = (args.claimedSymbol || "").trim();
  if (claimedSym && live.symbol && claimedSym.toLowerCase() !== live.symbol.toLowerCase()) {
    symbolMismatchWarning = `Agent claimed symbol "${claimedSym}", but live on-chain symbol() is "${live.symbol}".`;
  }

  return {
    decimals: live.decimals,
    symbol: live.symbol || claimedSym || (args.network.kind === "fortitude" ? "FRC-20" : "ERC-20"),
    symbolMismatchWarning,
  };
}

export async function broadcastEvmRawTx(
  network: NetworkConfig,
  signedRawHex: `0x${string}`
): Promise<string> {
  return evmRpcCall<string>(network, "eth_sendRawTransaction", [signedRawHex]);
}

export async function waitForEvmTransactionReceipt(
  network: NetworkConfig,
  txHash: string,
  timeoutMs = 90_000
): Promise<{ status: string; blockNumber: string }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const receipt = await evmRpcCall<{ status?: string; blockNumber?: string } | null>(
      network,
      "eth_getTransactionReceipt",
      [txHash]
    ).catch(() => null);
    if (receipt && receipt.blockNumber) {
      if (receipt.status === "0x0") {
        throw new Error(`Approval transaction reverted on-chain (${txHash}).`);
      }
      return {
        status: receipt.status ?? "0x1",
        blockNumber: receipt.blockNumber,
      };
    }
    await new Promise((r) => setTimeout(r, 2500));
  }
  throw new Error(`Timed out waiting for confirmation of transaction ${txHash}.`);
}

// --- Fortitude Testnet RPC via `/api/fortitude` ---

export async function fortitudeApi<T = any>(
  network: NetworkConfig,
  path: string,
  options: {
    method?: "GET" | "POST";
    body?: unknown;
    rawBody?: string;
    extract?: "nullifiers";
  } = {}
): Promise<T> {
  const method = options.method ?? "GET";
  const reqBody = options.rawBody
    ? `{"method":${JSON.stringify(method)},"path":${JSON.stringify(path)},"rpcUrl":${JSON.stringify(network.rpcUrl)},"body":${options.rawBody}}`
    : JSON.stringify({
        method,
        path,
        rpcUrl: network.rpcUrl,
        body: options.body,
        ...(options.extract ? { extract: options.extract } : {}),
      });
  // `[C2]` Bounded retry with exponential backoff on HTTP 503/429 for idempotent reads & `/call`
  const retryable = method === "GET" || path === "/call";
  const maxAttempts = retryable ? 3 : 1;
  let lastErr: Error | null = null;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      const res = await fetch("/api/fortitude", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: reqBody,
        signal: typeof AbortSignal !== "undefined" && "timeout" in AbortSignal ? AbortSignal.timeout(12_000) : undefined,
      });
      if ((res.status === 503 || res.status === 429) && attempt + 1 < maxAttempts) {
        const retryAfter = Number(res.headers.get("retry-after") || "0");
        const delayMs = retryAfter > 0 ? Math.min(retryAfter * 1000, 4000) : 450 * (1 << attempt);
        await new Promise((r) => setTimeout(r, delayMs));
        continue;
      }
      const text = await res.text();
      let data: any;
      try {
        data = parseJsonSafeBigInt(text);
      } catch {
        const err = new Error(sanitizeHttpError("Fortitude RPC", res.status, text)) as Error & {
          status?: number;
        };
        err.status = res.status;
        throw err;
      }
      if (!res.ok) {
        const err = new Error(
          data?.error || data?.message || `Fortitude RPC HTTP ${res.status}`
        ) as Error & { status?: number };
        err.status = res.status;
        throw err;
      }
      return data as T;
    } catch (err: any) {
      lastErr = err instanceof Error ? err : new Error(String(err));
      const status = Number(err?.status ?? 0);
      // Fail fast on deterministic client/policy/payload-size errors instead of retrying
      if (status === 400 || status === 401 || status === 403 || status === 405 || status === 413) {
        console.error("[honeypot:rpc] fortitudeApi rejected", {
          code: "HTTP_CLIENT_ERROR",
          status,
          reason: lastErr.message,
        });
        throw lastErr;
      }
      if (attempt + 1 < maxAttempts) {
        await new Promise((r) => setTimeout(r, 450 * (1 << attempt)));
        continue;
      }
    }
  }
  console.error("[honeypot:rpc] fortitudeApi failed", {
    code: "RPC_UNAVAILABLE",
    status: Number((lastErr as any)?.status ?? 0),
    reason: lastErr?.message || "Fortitude RPC request failed",
  });
  throw lastErr ?? new Error("Fortitude RPC request failed");
}

export async function getFortitudeAccountState(
  network: NetworkConfig,
  fortAddress: string
): Promise<{ nonce: number; balance: bigint }> {
  const data = await fortitudeApi<{ nonce: number; balance: string | number }>(
    network,
    `/account/${encodeURIComponent(fortAddress)}`
  );
  return {
    nonce: Number(data.nonce ?? 0),
    balance: BigInt(data.balance ?? "0"),
  };
}

export async function listFortitudeNotes(
  network: NetworkConfig,
  from = 0,
  limit = 200
): Promise<ShieldedNoteRecord[]> {
  return fortitudeApi<ShieldedNoteRecord[]>(network, `/notes?from=${from}&limit=${limit}`);
}

interface CompactShieldedNoteRecord {
  leaf_index: number;
  commitment: string | number[];
}

interface NotesEnvelopeResponse<T> {
  epoch: number;
  from: number;
  limit: number;
  next_cursor: number;
  has_more: boolean;
  notes: T[];
}

function parseNoteCommitmentBytes(raw: string | number[] | Uint8Array): Uint8Array {
  const bytes =
    typeof raw === "string"
      ? hexToBytes(raw)
      : raw instanceof Uint8Array
        ? raw
        : Uint8Array.from(raw);
  if (bytes.length !== 32) {
    throw new Error(`Invalid note commitment length: ${bytes.length}`);
  }
  return bytes;
}

export async function listFortitudeCompactNotes(
  network: NetworkConfig,
  from = 0,
  limit = NOTE_SYNC_PAGE_LIMIT
): Promise<CompactShieldedNoteRecord[]> {
  return fortitudeApi<CompactShieldedNoteRecord[]>(
    network,
    `/notes?from=${from}&limit=${limit}&compact=1`
  );
}

/**
 * Fetches a cursor-paginated page of `/notes` (works seamlessly against both `v0.6.0` array
 * responses and `v0.7.0` `envelope=1` cursor responses).
 */
async function listFortitudeNotesCursorPage<T extends { leaf_index: number }>(
  network: NetworkConfig,
  cursor: number,
  limit: number,
  compact: boolean,
  explicitEpoch?: number
): Promise<{ notes: T[]; nextCursor: number; hasMore: boolean; epoch?: number }> {
  const basePath =
    explicitEpoch !== undefined ? `/notes/epoch/${explicitEpoch}` : `/notes`;
  const qs = `${basePath}?cursor=${cursor}&from=${cursor}&limit=${limit}${compact ? "&compact=1" : ""}&envelope=1`;
  const resp = await fortitudeApi<T[] | NotesEnvelopeResponse<T>>(network, qs);
  if (Array.isArray(resp)) {
    const nextCursor = resp.length > 0 ? resp[resp.length - 1].leaf_index + 1 : cursor;
    return {
      notes: resp,
      nextCursor,
      hasMore: resp.length >= limit && nextCursor > cursor,
      epoch: explicitEpoch,
    };
  }
  const notes = Array.isArray(resp?.notes) ? resp.notes : [];
  const nextCursor =
    typeof resp?.next_cursor === "number" && resp.next_cursor > cursor
      ? resp.next_cursor
      : notes.length > 0
        ? notes[notes.length - 1].leaf_index + 1
        : cursor;
  return {
    notes,
    nextCursor,
    hasMore: Boolean(resp?.has_more) && nextCursor > cursor,
    epoch: typeof resp?.epoch === "number" ? resp.epoch : explicitEpoch,
  };
}

function normalizeNullifierEntry(raw: unknown): string | null {
  if (typeof raw === "string") {
    const c = raw.trim().replace(/^0x/i, "").toLowerCase();
    return /^[0-9a-f]{64}$/.test(c) ? c : null;
  }
  if (Array.isArray(raw) && raw.length === 32) {
    let out = "";
    for (const b of raw) {
      if (typeof b !== "number" || b < 0 || b > 255) return null;
      out += b.toString(16).padStart(2, "0");
    }
    return out;
  }
  return null;
}

const inFlightNullifierSync = new Map<
  string,
  { targetTip: number; promise: Promise<Set<string>> }
>();

const inFlightAccountNoteSync = new Map<
  string,
  Promise<{
    notes: Array<OwnedShieldedNote & { epoch?: number }>;
    totalBalance: bigint;
    commitments: Uint8Array[];
    commitmentsByEpoch: Record<number, Uint8Array[]>;
    activeEpoch: number;
  }>
>();

const inFlightWsDeltaSync = new Map<string, Promise<FortitudeWsDeltaResult>>();

/**
 * Syncs ALL public spent L1 shielded nullifiers in bulk from finalized blocks
 * (`GET /blocks?from=H&to=H+N&witnesses=false` with server-side `extract: "nullifiers"`
 * compact projection — ~200 B/block instead of 77 KB/block!) and caches them in IndexedDB.
 * Uses strict per-chain single-flight coalescing so concurrent callers NEVER overlap and
 * download the same ranges in parallel, plus bounded 10-block batches with adaptive bisection
 * on HTTP 413/502.
 * Eliminates per-note `/nullifier/<nf>` RPC probes that deanonymize wallet nullifier sets (`WALLET-014`, `Grok WALLET-004`).
 */
export async function syncPublicSpentNullifiers(
  network: NetworkConfig,
  tipHeight: number
): Promise<Set<string>> {
  const chainKey = chainCacheKey(network.chainId, network.genesisHash);
  while (true) {
    const existing = inFlightNullifierSync.get(chainKey);
    if (existing) {
      const res = await existing.promise;
      if (!Number.isSafeInteger(tipHeight) || existing.targetTip >= tipHeight) {
        return res;
      }
      continue;
    }
    const promise = syncPublicSpentNullifiersUnlocked(network, tipHeight).finally(() => {
      if (inFlightNullifierSync.get(chainKey)?.promise === promise) {
        inFlightNullifierSync.delete(chainKey);
      }
    });
    inFlightNullifierSync.set(chainKey, { targetTip: tipHeight, promise });
    return promise;
  }
}

async function syncPublicSpentNullifiersUnlocked(
  network: NetworkConfig,
  tipHeight: number
): Promise<Set<string>> {
  const { lastHeight, nullifiers } = await loadCachedPublicNullifiers(
    network.chainId,
    network.genesisHash
  );
  if (!Number.isSafeInteger(tipHeight) || tipHeight <= lastHeight) {
    return nullifiers;
  }

  let fromH = lastHeight + 1;
  let updated = false;
  let syncedTo = lastHeight;
  // Upstream Fortitude blocks include ~52 KiB ML-DSA-87 BFT quorum certs (before server-side
  // `extract: "nullifiers"` strips them down to ~200 B/block), so 10-block batches stay safely
  // under the 3 MiB upstream proxy cap while returning ~2 KiB to the browser.
  const MAX_BLOCK_BATCH = 10;
  const WAVE_CONCURRENCY = 4;
  let batchesSinceSave = 0;

  // Parses block nullifiers from BOTH compact `{ height, nullifiers }` server projections AND
  // full legacy block objects (`txs[*].kind.{Shielded,...}.nullifiers`), returning the contiguous
  // upper height genuinely covered by `resp`.
  // On real fort-node `/blocks` envelopes (`{ from, to, count, blocks }`), NEVER advance past
  // missing heights when a lagging ALB RPC replica returns fewer blocks than requested — otherwise
  // the durable cursor would permanently skip the missing block's spent nullifiers!
  const ingestBlocksResp = (resp: any, rangeStart: number, rangeEnd: number): number => {
    const blocks: any[] = Array.isArray(resp)
      ? resp
      : Array.isArray(resp?.blocks)
        ? resp.blocks
        : [];
    const seenHeights = new Set<number>();
    const addNullifierList = (nfs: unknown) => {
      if (!Array.isArray(nfs)) return;
      for (const nf of nfs) {
        const hex = normalizeNullifierEntry(nf);
        if (hex) {
          nullifiers.add(hex);
          updated = true;
        }
      }
    };
    for (const blk of blocks) {
      // Compact server-projected shape: `{ height, nullifiers: ["0x...", ...] }`
      if (Array.isArray(blk?.nullifiers)) {
        addNullifierList(blk.nullifiers);
      }
      // Full block shape (fallback / legacy / mocks)
      const txs: any[] = Array.isArray(blk?.txs)
        ? blk.txs
        : Array.isArray(blk?.transactions)
          ? blk.transactions
          : [];
      for (const tx of txs) {
        addNullifierList(tx?.nullifiers);
        const kindObj = tx?.body?.kind ?? tx?.kind;
        if (kindObj && typeof kindObj === "object") {
          for (const variantKey of [
            "Shielded",
            "ShieldedTransfer",
            "ShieldedContractCall",
            "ShieldedDeploy",
            "ShieldedSystem",
          ]) {
            addNullifierList(kindObj[variantKey]?.nullifiers);
          }
        }
        addNullifierList(tx?.Shielded?.nullifiers);
      }
      const bh = Number(blk?.height ?? blk?.header?.height ?? 0);
      if (Number.isSafeInteger(bh) && bh > 0) seenHeights.add(bh);
    }

    const isFullNodeEnvelope =
      !Array.isArray(resp) &&
      typeof resp?.count === "number" &&
      typeof resp?.from === "number" &&
      typeof resp?.to === "number";

    if (isFullNodeEnvelope) {
      let covered = rangeStart - 1;
      while (covered < rangeEnd && seenHeights.has(covered + 1)) {
        covered++;
      }
      return covered;
    }

    // Sparse mock or legacy array response without envelope metadata: if blocks were returned
    // starting contiguously at rangeStart and stopped early, honor contiguous coverage.
    if (seenHeights.size > 0 && seenHeights.has(rangeStart)) {
      let covered = rangeStart - 1;
      while (covered < rangeEnd && seenHeights.has(covered + 1)) {
        covered++;
      }
      return covered;
    }
    return rangeEnd;
  };

  const isOversizeError = (err: any): boolean => {
    const status = Number(err?.status ?? 0);
    if (status === 413 || status === 502 || status === 504) return true;
    const msg = String(err?.message ?? err ?? "").toLowerCase();
    return msg.includes("too large") || msg.includes("502") || msg.includes("413");
  };

  const fetchRangeAdaptive = async (
    startH: number,
    endH: number,
    initialStep?: number
  ): Promise<number> => {
    let cur = startH;
    let coveredUpTo = startH - 1;
    let step = initialStep ?? (endH - startH + 1);
    while (cur <= endH) {
      const to = Math.min(cur + step - 1, endH);
      try {
        const resp = await fortitudeApi<any>(
          network,
          `/blocks?from=${cur}&to=${to}&witnesses=false`,
          { extract: "nullifiers" }
        );
        const chunkCovered = ingestBlocksResp(resp, cur, to);
        batchesSinceSave++;
        if (chunkCovered >= cur) {
          coveredUpTo = chunkCovered;
        }
        if (chunkCovered < to) {
          // Lagging replica did not have blocks past `chunkCovered` yet; do not skip the gap.
          return coveredUpTo;
        }
        cur = to + 1;
      } catch (err) {
        if (step > 1 && isOversizeError(err)) {
          step = Math.max(1, Math.floor(step / 2));
          continue;
        }
        throw err;
      }
    }
    return coveredUpTo;
  };

  // Paginate until fully caught up to `tipHeight` with NO 50k-block truncation (`WALLET-014` M1),
  // advancing `syncedTo` strictly contiguously so a lagging RPC replica can never poison the cache.
  let lagRetried = false;
  while (fromH <= tipHeight) {
    const waveRanges: Array<[number, number]> = [];
    let cursor = fromH;
    for (let w = 0; w < WAVE_CONCURRENCY && cursor <= tipHeight; w++) {
      const toH = Math.min(cursor + MAX_BLOCK_BATCH - 1, tipHeight);
      waveRanges.push([cursor, toH]);
      cursor = toH + 1;
    }

    let waveStoppedShort = false;
    if (waveRanges.length === 1) {
      const [s, e] = waveRanges[0];
      const covered = await fetchRangeAdaptive(s, e);
      if (covered > syncedTo) syncedTo = covered;
      if (covered < e) waveStoppedShort = true;
    } else {
      const settled = await Promise.all(
        waveRanges.map(([s, e]) =>
          fortitudeApi<any>(network, `/blocks?from=${s}&to=${e}&witnesses=false`, {
            extract: "nullifiers",
          })
            .then((resp) => ({ ok: true as const, s, e, resp }))
            .catch((err) => ({ ok: false as const, s, e, err }))
        )
      );
      let gapFound = false;
      for (const item of settled) {
        let covered: number;
        if (item.ok) {
          covered = ingestBlocksResp(item.resp, item.s, item.e);
          batchesSinceSave++;
        } else if (item.e > item.s && isOversizeError(item.err)) {
          // Bisect just the oversized chunk down to smaller batches (down to 1 block)
          covered = await fetchRangeAdaptive(
            item.s,
            item.e,
            Math.max(1, Math.floor((item.e - item.s + 1) / 2))
          );
        } else {
          throw item.err;
        }
        if (!gapFound) {
          if (covered > syncedTo) syncedTo = covered;
          if (covered < item.e) {
            gapFound = true;
            waveStoppedShort = true;
          }
        }
      }
    }

    if (waveStoppedShort) {
      if (!lagRetried) {
        lagRetried = true;
        fromH = syncedTo + 1;
        await new Promise((r) => setTimeout(r, 350));
        continue;
      }
      break;
    }

    fromH = cursor;
    if (batchesSinceSave >= 50) {
      await saveCachedPublicNullifiers(network.chainId, network.genesisHash, syncedTo, nullifiers);
      batchesSinceSave = 0;
      updated = false;
    }
  }

  if (updated || syncedTo > lastHeight) {
    await saveCachedPublicNullifiers(network.chainId, network.genesisHash, syncedTo, nullifiers);
  }
  return nullifiers;
}

/**
 * Incrementally syncs all public note commitments past 40,000+ notes using persistent IndexedDB
 * cursor checkpointing (`noteSyncCache.ts`) up to full depth-20 epoch capacity.
 */
async function syncAllFortNoteCommitments(
  network: NetworkConfig,
  existing?: Uint8Array[],
  knownEpoch?: number,
  explicitEpochPath = false
): Promise<Uint8Array[]> {
  let epoch = knownEpoch ?? 0;
  if (knownEpoch === undefined) {
    try {
      const st = await getFortitudeStatus(network);
      if (typeof st?.note_tree_epoch === "number") epoch = st.note_tree_epoch;
    } catch {
      // Fallback to epoch 0 when status unavailable
    }
  }
  const commitments =
    existing && existing.length > 0
      ? existing.slice()
      : await loadCachedCommitments(network.chainId, network.genesisHash, epoch);

  let cursor = commitments.length;
  let appended = false;
  while (cursor < MAX_EPOCH_LEAVES) {
    const page = await listFortitudeNotesCursorPage<CompactShieldedNoteRecord>(
      network,
      cursor,
      NOTE_SYNC_PAGE_LIMIT,
      true,
      explicitEpochPath ? epoch : undefined
    );
    if (!explicitEpochPath && page.epoch !== undefined && page.epoch !== epoch) {
      // Active note-tree epoch rolled over: persist prior epoch commitments before switching!
      if (appended) {
        await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
      }
      epoch = page.epoch;
      const nextCached = await loadCachedCommitments(network.chainId, network.genesisHash, epoch);
      commitments.length = 0;
      commitments.push(...nextCached);
      cursor = commitments.length;
      appended = false;
      continue;
    }
    if (page.notes.length === 0) break;
    for (const rec of page.notes) {
      if (rec.leaf_index !== commitments.length) {
        throw new Error(
          `Non-contiguous Fortitude note leaf_index ${rec.leaf_index} (expected ${commitments.length}).`
        );
      }
      commitments.push(parseNoteCommitmentBytes(rec.commitment));
      appended = true;
    }
    if (!page.hasMore || page.nextCursor <= cursor) break;
    cursor = page.nextCursor;
  }
  if (appended) {
    await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
  }
  return commitments;
}

/**
 * Incrementally scans shielded notes for `account` across ALL epochs (`0..activeEpoch`),
 * retaining prior-epoch notes on note-tree rollover (`WALLET-015`) and checking spent nullifiers
 * purely locally from bulk `/blocks?...&witnesses=false` sync (ZERO `/nullifier/<nf>` probes — `WALLET-014`, `Grok WALLET-004`).
 * Single-flight coalesced per `(chainId, genesisHash, account.address)` so concurrent refreshes
 * never duplicate `/notes` or `/blocks` downloads.
 */
export async function getFortitudeUnspentNotes(
  network: NetworkConfig,
  account: FortitudeAccount
): Promise<{
  notes: Array<OwnedShieldedNote & { epoch?: number }>;
  totalBalance: bigint;
  commitments: Uint8Array[];
  commitmentsByEpoch: Record<number, Uint8Array[]>;
  activeEpoch: number;
}> {
  const acctKey = accountCacheKey(network.chainId, network.genesisHash, account.address);
  const existing = inFlightAccountNoteSync.get(acctKey);
  if (existing) return existing;

  const promise = getFortitudeUnspentNotesUnlocked(network, account).finally(() => {
    if (inFlightAccountNoteSync.get(acctKey) === promise) {
      inFlightAccountNoteSync.delete(acctKey);
    }
  });
  inFlightAccountNoteSync.set(acctKey, promise);
  return promise;
}

async function getFortitudeUnspentNotesUnlocked(
  network: NetworkConfig,
  account: FortitudeAccount
): Promise<{
  notes: Array<OwnedShieldedNote & { epoch?: number }>;
  totalBalance: bigint;
  commitments: Uint8Array[];
  commitmentsByEpoch: Record<number, Uint8Array[]>;
  activeEpoch: number;
}> {
  await ensureFortZkReady();
  let epoch = 0;
  let tipHeight = 0;
  try {
    const st = await getFortitudeStatus(network);
    if (typeof st?.note_tree_epoch === "number") epoch = st.note_tree_epoch;
    tipHeight = Number((st as any)?.finalized_height ?? st?.height ?? 0);
  } catch {
    // Fallback to finality endpoint below
  }
  if (tipHeight === 0) {
    try {
      const fin = await getFortitudeFinalityLatest(network);
      if (typeof (fin as any)?.note_epoch === "number" && epoch === 0) {
        epoch = Number((fin as any).note_epoch);
      }
      tipHeight = Number((fin as any)?.height ?? 0);
    } catch {
      // Non-fatal
    }
  }

  const acctState = getVolatileAccountNoteState(
    network.chainId,
    network.genesisHash,
    account.address,
    epoch
  );

  const scanEpoch = async (
    targetEpoch: number,
    isHistorical: boolean
  ): Promise<{ commitments: Uint8Array[]; rolledToEpoch?: number }> => {
    const commitments = await loadCachedCommitments(
      network.chainId,
      network.genesisHash,
      targetEpoch
    );
    let cursor = acctState.lastScannedCursorByEpoch.get(targetEpoch) ?? 0;
    let commitsChanged = false;
    while (cursor < MAX_EPOCH_LEAVES) {
      const page = await listFortitudeNotesCursorPage<ShieldedNoteRecord>(
        network,
        cursor,
        NOTE_SYNC_PAGE_LIMIT,
        false,
        isHistorical ? targetEpoch : undefined
      );
      if (!isHistorical && page.epoch !== undefined && page.epoch !== targetEpoch) {
        if (commitsChanged) {
          await saveCachedCommitments(network.chainId, network.genesisHash, targetEpoch, commitments);
        }
        return { commitments, rolledToEpoch: page.epoch };
      }
      if (page.notes.length === 0) break;

      for (const rec of page.notes) {
        const parsedCm = parseNoteCommitmentBytes(rec.commitment as any);
        if (rec.leaf_index < commitments.length) {
          if (!bytesEqual32(parsedCm, commitments[rec.leaf_index])) {
            commitments.length = rec.leaf_index;
            commitments.push(parsedCm);
            commitsChanged = true;
          }
        } else if (rec.leaf_index === commitments.length) {
          commitments.push(parsedCm);
          commitsChanged = true;
        }
      }
      const newlyOwned = scanFortOwnedNotes(account, page.notes, network.chainId);
      for (const owned of newlyOwned) {
        const noteKey = `${targetEpoch}:${owned.leaf_index}`;
        acctState.ownedNotes.set(noteKey, { ...owned, epoch: targetEpoch });
      }
      acctState.lastScannedCursorByEpoch.set(targetEpoch, page.nextCursor);
      if (!page.hasMore || page.nextCursor <= cursor) break;
      cursor = page.nextCursor;
    }
    if (commitsChanged) {
      await saveCachedCommitments(network.chainId, network.genesisHash, targetEpoch, commitments);
    }
    return { commitments };
  };

  // Scan active epoch; if it rolled over mid-scan, update `epoch` without clearing prior-epoch notes!
  let activeRes = await scanEpoch(epoch, false);
  if (activeRes.rolledToEpoch !== undefined && activeRes.rolledToEpoch > epoch) {
    epoch = activeRes.rolledToEpoch;
    acctState.epoch = epoch;
    activeRes = await scanEpoch(epoch, false);
  }

  // Ensure all prior epochs `0 .. epoch-1` are also scanned via `/notes/epoch/<ep>` (`WALLET-015`)!
  const commitmentsByEpoch: Record<number, Uint8Array[]> = {};
  for (let priorEp = 0; priorEp < epoch; priorEp++) {
    try {
      const priorRes = await scanEpoch(priorEp, true);
      commitmentsByEpoch[priorEp] = priorRes.commitments;
    } catch {
      // Non-fatal if older RPC node does not serve historical epoch endpoint
    }
  }

  const activeCursor = acctState.lastScannedCursorByEpoch.get(epoch) ?? 0;
  const fullCommitments =
    activeRes.commitments.length < activeCursor
      ? await syncAllFortNoteCommitments(network, activeRes.commitments, epoch)
      : activeRes.commitments;
  commitmentsByEpoch[epoch] = fullCommitments;

  // Bulk public nullifier sync via `/blocks?from=...&to=...&witnesses=false` — ZERO `/nullifier/<nf>` probes (`WALLET-014`, `Grok WALLET-004`)!
  const publicSpentNullifiers = await syncPublicSpentNullifiers(network, tipHeight);
  const pendingSubmitted = getPendingSubmittedPublicNullifiers(network.chainId, network.genesisHash);

  const unspent: Array<OwnedShieldedNote & { epoch?: number }> = [];
  let totalBalance = 0n;
  for (const n of acctState.ownedNotes.values()) {
    const nfNorm = n.nullifier_hex.replace(/^0x/i, "").toLowerCase();
    if (n.value <= 0n || acctState.spentNullifiers.has(nfNorm)) continue;
    if (publicSpentNullifiers.has(nfNorm)) {
      acctState.spentNullifiers.add(nfNorm);
    } else if (!pendingSubmitted.has(nfNorm)) {
      unspent.push(n);
      totalBalance += n.value;
    }
  }
  unspent.sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
  return {
    notes: unspent,
    totalBalance,
    commitments: fullCommitments,
    commitmentsByEpoch,
    activeEpoch: epoch,
  };
}

export interface FortitudeWsDeltaResult {
  fortChanged: boolean;
  totalBalance: bigint;
  unspentCount: number;
  notesScanned: number;
  checkedNullifiers: boolean;
}

function summarizeOwnedUnspent(
  ownedNotes: Map<string, OwnedShieldedNote & { epoch?: number }>,
  acctSpent: Set<string>,
  publicSpent: Set<string>,
  pendingSubmitted: Set<string>
): { totalBalance: bigint; unspentCount: number; signature: string } {
  let totalBalance = 0n;
  let unspentCount = 0;
  const activeKeys: string[] = [];
  for (const [noteKey, n] of ownedNotes.entries()) {
    const nfNorm = n.nullifier_hex.replace(/^0x/i, "").toLowerCase();
    if (n.value <= 0n || acctSpent.has(nfNorm)) continue;
    if (publicSpent.has(nfNorm)) {
      acctSpent.add(nfNorm);
      continue;
    }
    if (pendingSubmitted.has(nfNorm)) continue;
    unspentCount++;
    totalBalance += n.value;
    activeKeys.push(noteKey);
  }
  activeKeys.sort();
  return { totalBalance, unspentCount, signature: activeKeys.join(",") };
}

/**
 * Lightweight WebSocket-driven Fortitude delta sync:
 * - Single-flight per `(chainId, genesisHash, account.address)`.
 * - When `noteRootChanged`: scans ONLY incremental `/notes` past `lastScannedCursor` and
 *   trial-decrypts ONLY the new notes locally.
 * - When `nullifierRootChanged` AND this account actually owns >= 1 unspent note: syncs ONLY
 *   the tiny `extract: "nullifiers"` `/blocks` delta (~200 B/block); if the account owns 0
 *   unspent notes, skips `/blocks` completely!
 * - Reports `fortChanged` so `App.tsx` skips full `refreshBalances()`, `/api/prices`, and
 *   contract `fort_call` queries on unrelated account traffic!
 */
export async function syncFortitudeWsDelta(
  network: NetworkConfig,
  account: FortitudeAccount,
  opts: {
    noteRootChanged: boolean;
    nullifierRootChanged: boolean;
    tipHeight?: number;
  }
): Promise<FortitudeWsDeltaResult> {
  const acctKey = accountCacheKey(network.chainId, network.genesisHash, account.address);
  const existing = inFlightWsDeltaSync.get(acctKey);
  if (existing) return existing;

  const promise = (async (): Promise<FortitudeWsDeltaResult> => {
    // Wait for any in-flight full note scan on this account so cursors never race.
    const fullInFlight = inFlightAccountNoteSync.get(acctKey);
    if (fullInFlight) {
      await fullInFlight.catch(() => {});
    }

    const acctState = getVolatileAccountNoteState(
      network.chainId,
      network.genesisHash,
      account.address,
      0
    );
    const pendingSubmitted = getPendingSubmittedPublicNullifiers(
      network.chainId,
      network.genesisHash
    );
    const cachedBefore = await loadCachedPublicNullifiers(network.chainId, network.genesisHash);
    const before = summarizeOwnedUnspent(
      acctState.ownedNotes,
      acctState.spentNullifiers,
      cachedBefore.nullifiers,
      pendingSubmitted
    );

    let notesScanned = 0;
    if (opts.noteRootChanged) {
      let epoch = acctState.epoch;
      for (let rolloverGuard = 0; rolloverGuard < 2; rolloverGuard++) {
        const commitments = await loadCachedCommitments(
          network.chainId,
          network.genesisHash,
          epoch
        );
        let cursor = acctState.lastScannedCursorByEpoch.get(epoch) ?? 0;
        let commitsChanged = false;
        let rolledToEpoch: number | undefined;
        while (cursor < MAX_EPOCH_LEAVES) {
          const page = await listFortitudeNotesCursorPage<ShieldedNoteRecord>(
            network,
            cursor,
            NOTE_SYNC_PAGE_LIMIT,
            false
          );
          if (page.epoch !== undefined && page.epoch !== epoch) {
            if (commitsChanged) {
              await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
            }
            rolledToEpoch = page.epoch;
            break;
          }
          if (page.notes.length === 0) break;
          await ensureFortZkReady();
          notesScanned += page.notes.length;
          for (const rec of page.notes) {
            const parsedCm = parseNoteCommitmentBytes(rec.commitment as any);
            if (rec.leaf_index < commitments.length) {
              if (!bytesEqual32(parsedCm, commitments[rec.leaf_index])) {
                commitments.length = rec.leaf_index;
                commitments.push(parsedCm);
                commitsChanged = true;
              }
            } else if (rec.leaf_index === commitments.length) {
              commitments.push(parsedCm);
              commitsChanged = true;
            }
          }
          const newlyOwned = scanFortOwnedNotes(account, page.notes, network.chainId);
          for (const owned of newlyOwned) {
            const noteKey = `${epoch}:${owned.leaf_index}`;
            acctState.ownedNotes.set(noteKey, { ...owned, epoch });
          }
          acctState.lastScannedCursorByEpoch.set(epoch, page.nextCursor);
          if (!page.hasMore || page.nextCursor <= cursor) break;
          cursor = page.nextCursor;
        }
        if (commitsChanged && rolledToEpoch === undefined) {
          await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
        }
        if (rolledToEpoch !== undefined && rolledToEpoch > epoch) {
          epoch = rolledToEpoch;
          acctState.epoch = epoch;
          continue;
        }
        break;
      }
    }

    // Check if this account owns ANY potentially-unspent notes before syncing `/blocks` nullifiers.
    let hasPotentiallyUnspentNotes = false;
    for (const n of acctState.ownedNotes.values()) {
      const nfNorm = n.nullifier_hex.replace(/^0x/i, "").toLowerCase();
      if (n.value > 0n && !acctState.spentNullifiers.has(nfNorm)) {
        hasPotentiallyUnspentNotes = true;
        break;
      }
    }

    let publicSpent = cachedBefore.nullifiers;
    let checkedNullifiers = false;
    if (opts.nullifierRootChanged && hasPotentiallyUnspentNotes) {
      let tipHeight =
        typeof opts.tipHeight === "number" && Number.isSafeInteger(opts.tipHeight) && opts.tipHeight > 0
          ? opts.tipHeight
          : 0;
      if (tipHeight === 0) {
        try {
          const st = await getFortitudeStatus(network);
          tipHeight = Number((st as any)?.finalized_height ?? st?.height ?? 0);
        } catch {
          tipHeight = 0;
        }
      }
      if (tipHeight > 0) {
        publicSpent = await syncPublicSpentNullifiers(network, tipHeight);
        checkedNullifiers = true;
      }
    }

    const after = summarizeOwnedUnspent(
      acctState.ownedNotes,
      acctState.spentNullifiers,
      publicSpent,
      pendingSubmitted
    );
    const fortChanged =
      after.totalBalance !== before.totalBalance || after.signature !== before.signature;

    return {
      fortChanged,
      totalBalance: after.totalBalance,
      unspentCount: after.unspentCount,
      notesScanned,
      checkedNullifiers,
    };
  })().finally(() => {
    if (inFlightWsDeltaSync.get(acctKey) === promise) {
      inFlightWsDeltaSync.delete(acctKey);
    }
  });

  inFlightWsDeltaSync.set(acctKey, promise);
  return promise;
}

export function trySelectFortNotesForSpend<T extends { value: bigint; epoch?: number }>(
  notes: T[],
  needed: bigint
): T[] | null {
  const single = notes.find((n) => n.value >= needed);
  if (single) return [single];
  // Never mix notes from different note-tree epochs in a single L1 spend (`WALLET-015` M2)!
  const byEpoch = new Map<number, T[]>();
  for (const n of notes) {
    const ep = n.epoch ?? 0;
    const arr = byEpoch.get(ep) ?? [];
    arr.push(n);
    byEpoch.set(ep, arr);
  }
  for (const epNotes of byEpoch.values()) {
    if (epNotes.length >= 2) {
      epNotes.sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
      if (epNotes[0].value + epNotes[1].value >= needed) {
        return [epNotes[0], epNotes[1]];
      }
    }
  }
  return null;
}

export function selectFortNotesForSpend(
  notes: Array<OwnedShieldedNote & { epoch?: number }>,
  needed: bigint
): Array<OwnedShieldedNote & { epoch?: number }> {
  const selected = trySelectFortNotesForSpend(notes, needed);
  if (selected) return selected;
  throw new Error(
    "Insufficient single-epoch shielded FORT note balance (max 2 same-epoch notes per ZK-STARK spend)."
  );
}

export interface FortConsolidationStepPlan {
  kind: "merge_pair" | "migrate_epoch";
  epoch: number;
  sumValue: bigint;
  outputValue: bigint;
}

export interface FortConsolidationPlan {
  feasible: boolean;
  steps: FortConsolidationStepPlan[];
  totalBalance: bigint;
  reason?: "insufficient_total" | "too_many_notes";
}

function pickNextConsolidationNotes<T extends { value: bigint; epoch?: number }>(
  notes: T[],
  fee: bigint
): { kind: "merge_pair" | "migrate_epoch"; epoch: number; chosen: T[]; sumValue: bigint } | null {
  const byEpoch = new Map<number, T[]>();
  let maxEpoch = 0;
  for (const n of notes) {
    if (n.value <= 0n) continue;
    const ep = n.epoch ?? 0;
    if (ep > maxEpoch) maxEpoch = ep;
    const arr = byEpoch.get(ep) ?? [];
    arr.push(n);
    byEpoch.set(ep, arr);
  }

  // Priority 1: merge the 2 largest same-epoch notes whose combined value exceeds fee
  let bestPair: { epoch: number; chosen: T[]; sumValue: bigint } | null = null;
  for (const [ep, epNotes] of byEpoch.entries()) {
    if (epNotes.length < 2) continue;
    const sorted = epNotes.slice().sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
    const sum = sorted[0].value + sorted[1].value;
    if (sum > fee && (!bestPair || sum > bestPair.sumValue)) {
      bestPair = { epoch: ep, chosen: [sorted[0], sorted[1]], sumValue: sum };
    }
  }
  if (bestPair) {
    return { kind: "merge_pair", ...bestPair };
  }

  // Priority 2: migrate the largest note from an older epoch into the current active epoch
  if (byEpoch.size >= 2) {
    let bestOlder: { epoch: number; note: T } | null = null;
    for (const [ep, epNotes] of byEpoch.entries()) {
      if (ep >= maxEpoch) continue;
      for (const n of epNotes) {
        if (n.value > fee && (!bestOlder || n.value > bestOlder.note.value)) {
          bestOlder = { epoch: ep, note: n };
        }
      }
    }
    if (bestOlder) {
      return {
        kind: "migrate_epoch",
        epoch: bestOlder.epoch,
        chosen: [bestOlder.note],
        sumValue: bestOlder.note.value,
      };
    }
  }

  return null;
}

/**
 * Pure planner that simulates self-consolidation merges (2 same-epoch notes -> 1 active-epoch note,
 * or 1 older-epoch note -> 1 active-epoch note) to determine whether a spend of `needed` can be
 * satisfied within `maxSteps` consolidation transactions.
 */
export function planFortNoteConsolidation(
  notes: Array<{ value: bigint; epoch?: number }>,
  needed: bigint,
  fee: bigint = FORT_SHIELDED_TRANSFER_FEE,
  maxSteps = 8
): FortConsolidationPlan {
  const totalBalance = notes.reduce((acc, n) => acc + (n.value > 0n ? n.value : 0n), 0n);
  if (trySelectFortNotesForSpend(notes, needed)) {
    return { feasible: true, steps: [], totalBalance };
  }
  if (totalBalance < needed + fee) {
    return { feasible: false, steps: [], totalBalance, reason: "insufficient_total" };
  }

  let sim = notes
    .filter((n) => n.value > 0n)
    .map((n, idx) => ({ id: idx, value: n.value, epoch: n.epoch ?? 0 }));
  let nextId = sim.length;
  const activeEpoch = sim.reduce((m, n) => (n.epoch > m ? n.epoch : m), 0);
  const steps: FortConsolidationStepPlan[] = [];

  for (let i = 0; i < maxSteps; i++) {
    const pick = pickNextConsolidationNotes(sim, fee);
    if (!pick) {
      return { feasible: false, steps, totalBalance, reason: "insufficient_total" };
    }
    const outputValue = pick.sumValue - fee;
    steps.push({
      kind: pick.kind,
      epoch: pick.epoch,
      sumValue: pick.sumValue,
      outputValue,
    });
    const usedIds = new Set(pick.chosen.map((c) => c.id));
    sim = sim.filter((n) => !usedIds.has(n.id));
    sim.push({ id: nextId++, value: outputValue, epoch: activeEpoch });
    if (trySelectFortNotesForSpend(sim, needed)) {
      return { feasible: true, steps, totalBalance };
    }
  }

  return { feasible: false, steps, totalBalance, reason: "too_many_notes" };
}

function formatFortAmountShort(wei: bigint): string {
  const whole = wei / 1_000_000_000_000_000_000n;
  const frac = (wei % 1_000_000_000_000_000_000n)
    .toString()
    .padStart(18, "0")
    .slice(0, 6)
    .replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

/**
 * Selects 1–2 same-epoch shielded FORT notes covering `needed`, automatically running bounded
 * self-consolidation merge transactions when the account holds sufficient total FORT fragmented
 * across 3+ notes (or split across note-tree epochs).
 */
export async function ensureFortNotesForSpend(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  needed: bigint;
  chainId: number;
  genesisHash: string;
  initialNotes?: Array<OwnedShieldedNote & { epoch?: number }>;
  initialFinality?: FinalityCertificateJson;
  initialCommitments?: Uint8Array[];
  initialCommitmentsByEpoch?: Record<number, Uint8Array[]>;
  onStatus?: (msg: string) => void;
  maxSteps?: number;
}): Promise<{
  selected: Array<OwnedShieldedNote & { epoch?: number }>;
  finality: FinalityCertificateJson;
  commitments: Uint8Array[];
  commitmentsByEpoch?: Record<number, Uint8Array[]>;
  consolidatedCount: number;
}> {
  const maxSteps = args.maxSteps ?? 8;
  let notes = args.initialNotes;
  let commitments = args.initialCommitments;
  let commitmentsByEpoch = args.initialCommitmentsByEpoch;
  let finality = args.initialFinality;

  if (!notes || !commitments || !finality) {
    const [noteRes, fin] = await Promise.all([
      getFortitudeUnspentNotes(args.network, args.account),
      getFortitudeFinalityLatest(args.network),
    ]);
    notes = noteRes.notes;
    commitments = noteRes.commitments;
    commitmentsByEpoch = noteRes.commitmentsByEpoch;
    finality = fin;
  }

  const immediate = trySelectFortNotesForSpend(notes, args.needed);
  if (immediate) {
    return {
      selected: immediate,
      finality,
      commitments,
      commitmentsByEpoch,
      consolidatedCount: 0,
    };
  }

  const plan = planFortNoteConsolidation(notes, args.needed, FORT_SHIELDED_TRANSFER_FEE, maxSteps);
  if (!plan.feasible) {
    if (plan.reason === "too_many_notes") {
      throw new Error(
        `Shielded FORT balance (${formatFortAmountShort(plan.totalBalance)} FORT) is split across ${notes.length} small notes (more than ${maxSteps} consolidation steps needed). Send a smaller amount first to merge notes.`
      );
    }
    throw new Error(
      `Insufficient shielded FORT balance: have ${formatFortAmountShort(plan.totalBalance)} FORT across ${notes.length} note(s), need ${formatFortAmountShort(args.needed)} FORT (plus consolidation fees).`
    );
  }

  const selfForts3 = await getFortShieldedAddressString(args.account);
  const estSteps = plan.steps.length;
  let consolidatedCount = 0;

  for (let step = 1; step <= maxSteps; step++) {
    const readyNow = trySelectFortNotesForSpend(notes, args.needed);
    if (readyNow) {
      return {
        selected: readyNow,
        finality,
        commitments,
        commitmentsByEpoch,
        consolidatedCount,
      };
    }

    const pick = pickNextConsolidationNotes(notes, FORT_SHIELDED_TRANSFER_FEE);
    if (!pick) break;

    args.onStatus?.(
      `Consolidating shielded FORT notes (${step}/${Math.max(step, estSteps)})…`
    );
    const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
      args.network,
      pick.chosen,
      finality,
      commitments,
      commitmentsByEpoch
    );
    const mergeTx = buildFortShieldedTransfer({
      account: args.account,
      spends,
      recipientStr: selfForts3,
      amount: pick.sumValue - FORT_SHIELDED_TRANSFER_FEE,
      anchorRoot,
      chainId: args.chainId,
      genesisHash: args.genesisHash,
    });
    const sub = await submitFortitudeTx(args.network, mergeTx);
    consolidatedCount++;

    args.onStatus?.(
      `Confirming note consolidation (${step}/${Math.max(step, estSteps)})…`
    );
    await waitForFortitudeTxReceipt(args.network, sub.tx_hash, 60_000, 1_500);

    const [freshNotes, freshFin] = await Promise.all([
      getFortitudeUnspentNotes(args.network, args.account),
      getFortitudeFinalityLatest(args.network),
    ]);
    notes = freshNotes.notes;
    commitments = freshNotes.commitments;
    commitmentsByEpoch = freshNotes.commitmentsByEpoch;
    finality = freshFin;
  }

  const finalSelected = trySelectFortNotesForSpend(notes, args.needed);
  if (finalSelected) {
    return {
      selected: finalSelected,
      finality,
      commitments,
      commitmentsByEpoch,
      consolidatedCount,
    };
  }
  throw new Error(
    `Insufficient shielded FORT balance after ${consolidatedCount} consolidation step(s) (need ${formatFortAmountShort(args.needed)} FORT).`
  );
}

function bytesEqual32(a: Uint8Array, b: Uint8Array | number[] | string): boolean {
  const bBytes = typeof b === "string" ? hexToBytes(b) : b;
  if (a.length !== 32 || bBytes.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ bBytes[i];
  return diff === 0;
}

function assertVerifiedFinalityCert(network: NetworkConfig, cert: FinalityCertificateJson, label: string): void {
  // `[H4]` Fail closed on ALL Fortitude networks (never silently skip verification on non-4314 chains!).
  const roster =
    network.chainId === 4314
      ? Array.from(FORTITUDE_TESTNET_ROSTER)
      : (network as NetworkConfig & { trustedValidators?: readonly string[] }).trustedValidators
      ? Array.from((network as NetworkConfig & { trustedValidators?: readonly string[] }).trustedValidators!)
      : [];
  if (roster.length === 0) {
    throw new Error(
      `Fortitude ${label} cannot be verified: no pinned validator roster configured for chain ${network.chainId}.`
    );
  }
  const expectedGenesis = network.genesisHash ? hexToBytes(network.genesisHash) : undefined;
  const minQuorum = strictBftQuorum(roster.length);
  const valid = verifyFinalityCertificate(
    cert,
    network.chainId,
    roster,
    minQuorum,
    expectedGenesis
  );
  if (!valid) {
    throw new Error(
      `Fortitude ${label} failed strict ${minQuorum}-of-${roster.length} ML-DSA-65 verification against pinned validator roster.`
    );
  }
}

export async function getFortitudeFinalityAtHeight(
  network: NetworkConfig,
  height: number
): Promise<FinalityCertificateJson> {
  if (!Number.isSafeInteger(height) || height < 0) {
    throw new Error("Invalid Fortitude finality height.");
  }
  const cert = await fortitudeApi<FinalityCertificateJson>(network, `/finality/${height}`);
  assertVerifiedFinalityCert(network, cert, `/finality/${height}`);
  return cert;
}

export function resolveCertifiedRootForEpoch(
  cert: FinalityCertificateJson,
  targetEpoch?: number
): { root: Uint8Array | number[] | string; isHistorical: boolean } | null {
  const activeEpoch =
    typeof (cert as any)?.note_epoch === "number"
      ? Number((cert as any).note_epoch)
      : typeof (cert as any)?.note_tree_epoch === "number"
        ? Number((cert as any).note_tree_epoch)
        : undefined;
  if (targetEpoch === undefined || activeEpoch === undefined || targetEpoch === activeEpoch) {
    return { root: cert.roots.note_root, isHistorical: false };
  }
  const retained =
    (cert as any)?.retained_epoch_note_roots ?? (cert as any)?.roots?.retained_epoch_note_roots;
  if (Array.isArray(retained)) {
    // Support either array of `{ epoch, root }` / `[epoch, root]` or indexed by epoch
    for (const entry of retained) {
      if (entry && typeof entry === "object" && !Array.isArray(entry) && Number(entry.epoch) === targetEpoch) {
        const r = entry.note_root ?? entry.root;
        if (r) return { root: r, isHistorical: true };
      } else if (Array.isArray(entry) && entry.length === 2 && Number(entry[0]) === targetEpoch) {
        return { root: entry[1], isHistorical: true };
      }
    }
    if (retained[targetEpoch] && (typeof retained[targetEpoch] === "string" || Array.isArray(retained[targetEpoch]))) {
      return { root: retained[targetEpoch], isHistorical: true };
    }
  } else if (retained && typeof retained === "object") {
    const r = retained[String(targetEpoch)] ?? retained[targetEpoch];
    if (r) return { root: r, isHistorical: true };
  }
  return null;
}

/**
 * Computes consistent depth-20 KoalaBear Poseidon2 note Merkle paths locally from compact
 * `/notes?compact=1` commitments and authenticates the resulting `note_root` against a
 * quorum-verified `FinalityCertificate` (`[L-04]`, `[HP-05]`, `WALLET-015` M2):
 * - NEVER queries `/note-path/{leafIndex}`, preventing an untrusted RPC node from learning
 *   which leaf indices the wallet intends to spend.
 * - Forbids mixing notes from different note-tree epochs in a single transaction.
 * - Resolves prior-epoch notes against `retained_epoch_note_roots` and `/notes/epoch/<ep>`.
 */
export async function fetchFortConsistentMerklePaths(
  network: NetworkConfig,
  chosenNotes: Array<OwnedShieldedNote & { epoch?: number }>,
  verifiedFinality?: FinalityCertificateJson,
  preloadedCommitments?: Uint8Array[],
  preloadedCommitmentsByEpoch?: Record<number, Uint8Array[]>
): Promise<{
  anchorRoot: Uint8Array;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
}> {
  if (chosenNotes.length === 0) {
    throw new Error("At least one shielded note is required to build Merkle paths.");
  }
  // Reject mixed-epoch note spends explicitly (`WALLET-015` M2)
  const noteEpochs = new Set(chosenNotes.map((n) => n.epoch).filter((e): e is number => e !== undefined));
  if (noteEpochs.size > 1) {
    throw new Error(
      `Cannot mix shielded notes from different note-tree epochs (${Array.from(noteEpochs).join(", ")}) in a single L1 transaction.`
    );
  }
  const targetEpoch = noteEpochs.size === 1 ? Array.from(noteEpochs)[0] : undefined;

  await ensureFortZkReady();
  let latestCert = verifiedFinality ?? (await getFortitudeFinalityLatest(network));
  assertVerifiedFinalityCert(network, latestCert, "/finality/latest");

  const resolvedRootInfo = resolveCertifiedRootForEpoch(latestCert, targetEpoch);
  if (!resolvedRootInfo) {
    throw new Error(
      `Cannot prove historical note from epoch ${String(targetEpoch)}: epoch root is not present in quorum-verified retained_epoch_note_roots.`
    );
  }
  const isHistoricalEpoch = resolvedRootInfo.isHistorical;

  let commitments =
    targetEpoch !== undefined && preloadedCommitmentsByEpoch?.[targetEpoch]?.length
      ? preloadedCommitmentsByEpoch[targetEpoch].slice()
      : !isHistoricalEpoch && preloadedCommitments && preloadedCommitments.length > 0
        ? preloadedCommitments.slice()
        : await syncAllFortNoteCommitments(network, undefined, targetEpoch, isHistoricalEpoch);

  for (let attempt = 0; attempt < 3; attempt++) {
    const maxLeaf = chosenNotes.reduce((m, n) => Math.max(m, n.leaf_index), 0);
    if (commitments.length <= maxLeaf) {
      commitments = await syncAllFortNoteCommitments(network, commitments, targetEpoch, isHistoricalEpoch);
    }
    if (commitments.length <= maxLeaf) {
      throw new Error(
        `Local note tree has ${commitments.length} leaves; cannot prove leaf #${maxLeaf}.`
      );
    }

    const computed = chosenNotes.map((note) =>
      computeLocalNoteMerklePath(commitments, note.leaf_index)
    );
    const anchorRoot = computed[0].noteRoot;

    // Bind locally computed noteRoot to quorum-verified FinalityCertificate (`note_root` or `retained_epoch_note_roots`).
    const certRootInfo = resolveCertifiedRootForEpoch(latestCert, targetEpoch);
    let rootCertified = Boolean(certRootInfo && bytesEqual32(anchorRoot, certRootInfo.root));
    if (!rootCertified && attempt < 2) {
      // A block may have landed while scanning; refresh compact tail commitments and finality cert.
      commitments = await syncAllFortNoteCommitments(network, commitments, targetEpoch, isHistoricalEpoch);
      await new Promise((r) => setTimeout(r, 400));
      latestCert = await getFortitudeFinalityLatest(network);
      assertVerifiedFinalityCert(network, latestCert, "/finality/latest");
      const retriedRootInfo = resolveCertifiedRootForEpoch(latestCert, targetEpoch);
      const retriedFirst = computeLocalNoteMerklePath(commitments, chosenNotes[0].leaf_index);
      if (retriedRootInfo && bytesEqual32(retriedFirst.noteRoot, retriedRootInfo.root)) {
        const retried = chosenNotes.map((note) =>
          computeLocalNoteMerklePath(commitments, note.leaf_index)
        );
        for (let idx = 0; idx < chosenNotes.length; idx++) {
          if (!verifyNoteMerklePath(chosenNotes[idx].commitment, retried[idx].path, retriedFirst.noteRoot)) {
            throw new Error(
              `Local KoalaBear Poseidon2 Merkle path verification failed for leaf #${chosenNotes[idx].leaf_index}.`
            );
          }
        }
        return {
          anchorRoot: retriedFirst.noteRoot,
          spends: chosenNotes.map((note, idx) => ({
            note,
            merklePath: retried[idx].path,
          })),
        };
      }
      continue;
    }

    if (!rootCertified) {
      throw new Error(
        "Refusing to sign: locally computed note_root could not be authenticated against any verified FinalityCertificate."
      );
    }

    for (let idx = 0; idx < chosenNotes.length; idx++) {
      const note = chosenNotes[idx];
      const path = computed[idx].path;
      if (
        !path ||
        path.leaf_index !== note.leaf_index ||
        !verifyNoteMerklePath(note.commitment, path, anchorRoot)
      ) {
        throw new Error(
          `Local KoalaBear Poseidon2 Merkle path verification failed for leaf #${note.leaf_index}.`
        );
      }
    }
    return {
      anchorRoot,
      spends: chosenNotes.map((note, idx) => ({
        note,
        merklePath: computed[idx].path,
      })),
    };
  }
  throw new Error("Note commitment root advanced while syncing compact notes; please retry.");
}

/**
 * Returns the pinned per-network FRC-20 contract address.
 * Never overrides contract addresses from untrusted RPC `/faucet/info` responses (`[HP-05]`).
 */
export function resolvePinnedFortFrc20Contract(
  network: NetworkConfig,
  fallbackAddr: string
): string {
  if (network.key === "fortitude-testnet" && fallbackAddr.toLowerCase() === DEFAULT_FORT_TFRC20_ADDR.toLowerCase()) {
    return DEFAULT_FORT_TFRC20_ADDR;
  }
  return fallbackAddr;
}

export async function getFortitudeFrc20Balance(
  network: NetworkConfig,
  contractAddress: string,
  account: FortitudeAccount
): Promise<bigint> {
  const pinnedContract = resolvePinnedFortFrc20Contract(network, contractAddress);
  const callerTag = await getFortShieldedContractTag(account, pinnedContract);
  const tag40 = deriveTag40Bytes(callerTag, network.chainId, pinnedContract);
  // Primary v0.9.4 FRC-20 balanceOf(tag40) (0x900a5b6b)
  try {
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: pinnedContract,
        data_hex: bytesToHex(encodeFrc20BalanceOfTag40(tag40)),
      },
    });
    if (res?.output_hex) {
      return decodeU256Le(hexToBytes(res.output_hex));
    }
  } catch {
    // Fallback to legacy balanceOf(tag32) for pre-v0.9.4 custom tokens
  }
  try {
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: pinnedContract,
        data_hex: bytesToHex(encodeFrc20BalanceOf(callerTag)),
      },
    });
    if (res?.output_hex) {
      return decodeU256Le(hexToBytes(res.output_hex));
    }
  } catch {
    // non-fatal
  }
  return 0n;
}

const GRANTS_DAO_VOTING_POWER_TAG40_SELECTOR = "ee3cc61a"; // effectiveVotingPower(tag40) -> uint128 LE

export async function getFortitudeGrantsReputation(
  network: NetworkConfig,
  contractAddress: string,
  account: FortitudeAccount
): Promise<bigint> {
  try {
    const callerTag = await getFortShieldedContractTag(account, contractAddress);
    const tag40 = deriveTag40Bytes(callerTag, network.chainId, contractAddress);
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: contractAddress,
        data_hex: GRANTS_DAO_VOTING_POWER_TAG40_SELECTOR + bytesToHex(tag40),
      },
    });
    if (res?.output_hex) {
      const bytes = hexToBytes(res.output_hex);
      const len = Math.min(bytes.length, 16);
      let v = 0n;
      for (let i = 0; i < len; i++) {
        v |= BigInt(bytes[i]) << (8n * BigInt(i));
      }
      return v;
    }
  } catch {
    // non-fatal
  }
  return 0n;
}

const frc20IconCache = new Map<string, string | null>();

export async function getFortitudeFrc20IconUrl(
  network: NetworkConfig,
  contractAddress: string
): Promise<string | null> {
  const cacheKey = `${network.rpcUrl}:${contractAddress}`;
  if (frc20IconCache.has(cacheKey)) {
    return frc20IconCache.get(cacheKey) ?? null;
  }
  try {
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: contractAddress,
        data_hex: bytesToHex(encodeFrc20IconUrl()),
      },
    });
    if (res?.output_hex) {
      const decoded = decodeFip4String(hexToBytes(res.output_hex)).trim();
      const isSafeDataRaster = /^data:image\/(?:png|jpeg|jpg|webp|gif);base64,/i.test(decoded);
      if (decoded.startsWith("https://") || isSafeDataRaster) {
        frc20IconCache.set(cacheKey, decoded);
        return decoded;
      }
    }
  } catch {
    // ignore
  }
  frc20IconCache.set(cacheKey, null);
  return null;
}

export async function submitFortitudeTx(
  network: NetworkConfig,
  envelope: ShieldedTxEnvelope | FortTxEnvelope
): Promise<{ tx_hash: string }> {
  const shieldedNfs: string[] = [];
  const rawNfs = (envelope as any)?.body?.kind?.Shielded?.nullifiers;
  if (Array.isArray(rawNfs)) {
    for (const nf of rawNfs) {
      const hex = normalizeNullifierEntry(nf);
      if (hex) shieldedNfs.push(hex);
    }
  }
  try {
    const res = await fortitudeApi<{ tx_hash: string }>(network, "/tx", {
      method: "POST",
      rawBody: stringifyFortJson(envelope),
    });
    if (shieldedNfs.length > 0) {
      markSubmittedPublicNullifiers(network.chainId, network.genesisHash, shieldedNfs);
    }
    return res;
  } catch (err: any) {
    const msg = String(err?.message ?? err ?? "");
    console.error("[honeypot:rpc] submitFortitudeTx failed", {
      code: Number(err?.status ?? 0) || "TX_SUBMIT_ERROR",
      status: Number(err?.status ?? 0),
      reason: msg,
    });
    if (/double-spend|nullifier already spent/i.test(msg)) {
      await resetCachedPublicNullifiers(network.chainId, network.genesisHash).catch(() => {});
    }
    throw err;
  }
}

export async function getFortitudeStatus(
  network: NetworkConfig
): Promise<{
  chain_id: number;
  genesis_hash?: string;
  height?: number;
  version?: string;
  note_tree_epoch?: number;
}> {
  return fortitudeApi(network, "/status");
}

export async function getFortitudeFinalityLatest(
  network: NetworkConfig
): Promise<FinalityCertificateJson> {
  const cert = await fortitudeApi<FinalityCertificateJson>(network, "/finality/latest");
  assertVerifiedFinalityCert(network, cert, "/finality/latest");
  return cert;
}

export async function getFortitudeFaucetInfo(
  network: NetworkConfig
): Promise<{ chain_id: number; frc20_contract?: string; enabled?: boolean; verification?: string }> {
  return fortitudeApi(network, "/faucet/info");
}

export async function requestFortitudeFaucet(
  network: NetworkConfig,
  req: {
    asset: "FORT" | "FRC20" | "FORT_SHIELDED";
    address?: string;
    owner_tag_hex?: string;
    shielded_address?: ShieldedPaymentAddress;
  }
): Promise<{ ok: boolean; amount: string; tx_hash?: string; message: string }> {
  return fortitudeApi(network, "/faucet", {
    method: "POST",
    body: req,
  });
}

// --- Batch Token Balances & Spot USD Prices ---

export interface TokenBalanceEntry {
  token: TokenConfig;
  rawBalance: bigint;
  usdPrice: number;
}

export const FORTITUDE_BALANCE_JITTER_MIN_MS = 120;
export const FORTITUDE_BALANCE_JITTER_MAX_MS = 480;

export interface FetchAllTokenBalancesOptions {
  /**
   * When `false` on Fortitude networks, skips optional non-native contract queries
   * (FRC-20, FRC-34, and Grants DAO `reputation`) so passive/lazy refreshes only sync
   * native shielded FORT without broadcasting per-contract `callerTag` queries (`CAN-088`).
   * Defaults to `true`.
   */
  includeOptionalTokens?: boolean;
  /** Minimum CSPRNG inter-query jitter delay in ms (default: 120 ms). */
  minJitterMs?: number;
  /** Maximum CSPRNG inter-query jitter delay in ms (default: 480 ms). */
  maxJitterMs?: number;
  /** Optional sleep override (primarily for deterministic unit testing). */
  sleepFn?: (ms: number) => Promise<void>;
  /** Optional unsigned 32-bit RNG override (defaults to `crypto.getRandomValues`). */
  randomU32?: () => number;
}

function defaultRandomU32(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0];
}

function uniformRandomBelow(bound: number, nextU32: () => number): number {
  if (bound <= 1) return 0;
  const limit = Math.floor(0x1_0000_0000 / bound) * bound;
  for (let attempt = 0; attempt < 32; attempt++) {
    const r = nextU32() >>> 0;
    if (r < limit) return r % bound;
  }
  return (nextU32() >>> 0) % bound;
}

export async function fetchAllTokenBalances(
  network: NetworkConfig,
  tokens: TokenConfig[],
  evmAddress?: `0x${string}`,
  fortAccount?: FortitudeAccount,
  options?: FetchAllTokenBalancesOptions
): Promise<{ balances: Record<string, bigint>; errors: Record<string, string> }> {
  const balances: Record<string, bigint> = {};
  const errors: Record<string, string> = {};

  const fetchOne = async (tok: TokenConfig) => {
    try {
      if (network.kind === "fortitude") {
        if (!fortAccount) {
          balances[tok.address] = 0n;
          return;
        }
        if (tok.kind === "native") {
          const { totalBalance } = await getFortitudeUnspentNotes(network, fortAccount);
          balances[tok.address] = totalBalance;
        } else if (tok.kind === "frc34") {
          const { totalBalance } = await syncFrc34AccountState(network, tok.address, fortAccount);
          balances[tok.address] = totalBalance;
        } else if (tok.kind === "reputation") {
          balances[tok.address] = await getFortitudeGrantsReputation(
            network,
            tok.address,
            fortAccount
          );
        } else {
          balances[tok.address] = await getFortitudeFrc20Balance(network, tok.address, fortAccount);
        }
      } else {
        if (!evmAddress) {
          balances[tok.address] = 0n;
          return;
        }
        if (tok.kind === "native") {
          balances[tok.address] = await getEvmNativeBalance(network, evmAddress);
        } else {
          balances[tok.address] = await getErc20Balance(
            network,
            tok.address as `0x${string}`,
            evmAddress
          );
        }
      }
    } catch (err: any) {
      errors[tok.address] = err instanceof Error ? err.message : String(err || "RPC error");
    }
  };

  if (network.kind === "fortitude") {
    // `CAN-088` / `PRIVACY-001` / `WALLET-014`: eliminate coordinated concurrent `Promise.all`
    // bursts across native, FRC-34, FRC-20, and Grants DAO `callerTag` queries. Shuffle ALL
    // target tokens together via unbiased Fisher-Yates and execute strictly sequentially
    // (concurrency = 1) with wide randomized inter-query jitter (120-480 ms by default).
    const includeOptional = options?.includeOptionalTokens ?? true;
    const targetTokens = includeOptional
      ? [...tokens]
      : tokens.filter((t) => t.kind === "native");

    if (targetTokens.length === 0) {
      return { balances, errors };
    }
    if (targetTokens.length === 1) {
      await fetchOne(targetTokens[0]);
      return { balances, errors };
    }

    const nextU32 = options?.randomU32 ?? defaultRandomU32;
    const minJitter = Math.max(
      0,
      Math.floor(options?.minJitterMs ?? FORTITUDE_BALANCE_JITTER_MIN_MS)
    );
    const maxJitter = Math.max(
      minJitter,
      Math.floor(options?.maxJitterMs ?? FORTITUDE_BALANCE_JITTER_MAX_MS)
    );
    const jitterRange = maxJitter - minJitter + 1;
    const sleep =
      options?.sleepFn ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

    for (let i = targetTokens.length - 1; i > 0; i--) {
      const rand = uniformRandomBelow(i + 1, nextU32);
      [targetTokens[i], targetTokens[rand]] = [targetTokens[rand], targetTokens[i]];
    }
    for (let i = 0; i < targetTokens.length; i++) {
      if (i > 0) {
        const jitterMs = minJitter + uniformRandomBelow(jitterRange, nextU32);
        if (jitterMs > 0) {
          await sleep(jitterMs);
        }
      }
      await fetchOne(targetTokens[i]);
    }
  } else {
    await Promise.all(tokens.map(fetchOne));
  }
  return { balances, errors };
}

export interface FortitudeTxReceiptResult {
  txHash: string;
  blockHeight: number;
  success: boolean;
  status: string;
  fuelConsumed?: number;
  gasPaid?: string;
  deployedContract?: string | null;
  error?: string | null;
}

/**
 * Polls Fortitude RPC `/tx/<hash>` until the transaction is finalized/included with a receipt.
 * Throws if the on-chain receipt reports `success === false` (reverted) or times out.
 */
export async function waitForFortitudeTxReceipt(
  network: NetworkConfig,
  txHash: string,
  timeoutMs = 45_000,
  pollMs = 2_000
): Promise<FortitudeTxReceiptResult> {
  const cleanHash = txHash.trim().replace(/^0x/i, "").toLowerCase();
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const data = await fortitudeApi<{
        status?: string;
        block_height?: number;
        finalized?: boolean;
        receipt?: {
          success?: boolean;
          status?: string;
          block_height?: number;
          fuel_consumed?: number;
          gas_paid?: string | number;
          deployed_contract?: string | null;
          error?: string | null;
        } | null;
      }>(network, `/tx/${cleanHash}`);
      const rcpt = data?.receipt;
      if (rcpt && typeof rcpt.success === "boolean") {
        const result: FortitudeTxReceiptResult = {
          txHash: cleanHash,
          blockHeight: Number(rcpt.block_height ?? data.block_height ?? 0),
          success: rcpt.success,
          status: String(rcpt.status || data.status || (rcpt.success ? "finalized" : "failed")),
          fuelConsumed: rcpt.fuel_consumed,
          gasPaid: rcpt.gas_paid !== undefined ? String(rcpt.gas_paid) : undefined,
          deployedContract: rcpt.deployed_contract ?? null,
          error: rcpt.error ?? null,
        };
        if (!result.success) {
          throw new Error(
            result.error ||
              `On-chain transaction reverted (status: ${result.status}, block #${result.blockHeight}).`
          );
        }
        return result;
      }
      if (data?.status === "failed" || data?.status === "reverted") {
        throw new Error(`Transaction failed on-chain (status: ${data.status}).`);
      }
    } catch (err: any) {
      const msg = String(err?.message || "");
      const status = Number(err?.status ?? 0);
      // Fail fast on explicit on-chain revert failures AND deterministic 400/401/403/405 proxy errors (`WALLET-001`)!
      if (
        status === 400 ||
        status === 401 ||
        status === 403 ||
        status === 405 ||
        msg.toLowerCase().includes("disallowed") ||
        msg.includes("reverted") ||
        msg.includes("failed on-chain")
      ) {
        throw err;
      }
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  throw new Error(
    `Timed out waiting for on-chain receipt for tx 0x${cleanHash.slice(0, 12)}… (check Fortscan to confirm finality).`
  );
}

const PRICE_CACHE_TTL_MS = 60_000;
const spotPriceCache = new Map<string, { price: number; fetchedAt: number }>();

export function clearSpotUsdPriceCacheForTests(): void {
  spotPriceCache.clear();
}

export async function fetchSpotUsdPrices(priceKeys: string[]): Promise<Record<string, number>> {
  const unique = Array.from(new Set(priceKeys.filter(Boolean)));
  if (unique.length === 0) return {};
  const now = Date.now();
  const out: Record<string, number> = {};
  const stale: string[] = [];
  for (const k of unique) {
    const cached = spotPriceCache.get(k);
    if (cached && now - cached.fetchedAt < PRICE_CACHE_TTL_MS) {
      out[k] = cached.price;
    } else {
      stale.push(k);
    }
  }
  if (stale.length === 0) return out;
  try {
    const res = await fetch("/api/prices", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ coins: stale }),
    });
    if (!res.ok) return out;
    const data = await res.json();
    const fetchedAt = Date.now();
    for (const [k, v] of Object.entries<any>(data?.coins ?? {})) {
      if (typeof v?.price === "number") {
        out[k] = v.price;
        spotPriceCache.set(k, { price: v.price, fetchedAt });
      }
    }
    return out;
  } catch {
    return out;
  }
}
