/**
 * Honeypot — MetaMask-Style DEX Swap & Cross-Chain Bridge Aggregator Client
 *
 * Uses live LI.FI aggregation (same mechanics as MetaMask Swaps & MetaMask Bridge:
 * quotes best DEX/bridge route across Uniswap, 1inch, ParaSwap, Odos, Across, Stargate,
 * Hop, CCTP, Synapse; checks ERC-20 allowance; builds approval tx if needed; signs & broadcasts
 * locally using the user's self-custodial key).
 */

import { decodeFunctionData, isAddress, parseAbi } from "viem";
import { NATIVE_ZERO, type TokenConfig } from "./tokens";
import type { NetworkConfig } from "./networks";

export const MAX_BRIDGE_NATIVE_FEE_WEI = 20_000_000_000_000_000n; // 0.02 native token ceiling for bridge messaging fees (`INTERCHAIN-001`)
export const MAX_SWAP_GAS_LIMIT = 1_500_000n;
export const MAX_BRIDGE_GAS_LIMIT = 3_000_000n;

const LIFI_SWAP_AND_BRIDGE_ABI = parseAbi([
  // GenericSwapFacet
  "function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) payable",
  // GenericSwapFacetV3 (Single / Multiple V3 swaps)
  "function swapTokensSingleV3ERC20ToERC20(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit) _swapData) external",
  "function swapTokensSingleV3ERC20ToNative(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit) _swapData) external",
  "function swapTokensSingleV3NativeToERC20(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit) _swapData) payable",
  "function swapTokensMultipleV3ERC20ToERC20(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) external",
  "function swapTokensMultipleV3ERC20ToNative(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) external",
  "function swapTokensMultipleV3NativeToERC20(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmountOut, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) payable",
  // Standard LI.FI Bridge Facets (all share canonical BridgeData struct as arg 0!)
  "function startBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
  "function swapAndStartBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
  "function startBridgeTokensViaStargate((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes32 assetId, (uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) sendParams, (uint256 nativeFee, uint256 lzTokenFee) fee, address refundAddress) _stargateData) payable",
  "function swapAndStartBridgeTokensViaStargate((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (bytes32 assetId, (uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) sendParams, (uint256 nativeFee, uint256 lzTokenFee) fee, address refundAddress) _stargateData) payable",
  "function startBridgeTokensViaCBridge((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (uint32 maxSlippage, uint64 nonce) _cBridgeData) payable",
  "function swapAndStartBridgeTokensViaCBridge((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (uint32 maxSlippage, uint64 nonce) _cBridgeData) payable",
  "function startBridgeTokensViaRelay((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes32 requestId, address nonEVMReceiver, address receivingAssetId, bytes signature) _relayData) payable",
  "function swapAndStartBridgeTokensViaRelay((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (bytes32 requestId, address nonEVMReceiver, address receivingAssetId, bytes signature) _relayData) payable",
  "function startBridgeTokensViaHop((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (uint256 bonderFee, uint256 amountOutMin, uint256 deadline, uint256 destinationAmountOutMin, uint256 destinationDeadline, address hopBridge, address relayer, uint256 relayerFee, uint256 nativeFee) _hopData) payable",
  "function swapAndStartBridgeTokensViaHop((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (uint256 bonderFee, uint256 amountOutMin, uint256 deadline, uint256 destinationAmountOutMin, uint256 destinationDeadline, address hopBridge, address relayer, uint256 relayerFee, uint256 nativeFee) _hopData) payable",
  "function startBridgeTokensViaCctp((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (uint32 dstDomain, uint256 maxFee, uint32 minFinalityThreshold, bytes32 nonEVMReceiver) _cctpData) payable",
  "function swapAndStartBridgeTokensViaCctp((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (uint32 dstDomain, uint256 maxFee, uint32 minFinalityThreshold, bytes32 nonEVMReceiver) _cctpData) payable",
  "function startBridgeTokensViaDeBridgeDln((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes receivingAssetId, uint256 minAmountOut, bytes receiver) _deBridgeDlnData) payable",
  "function swapAndStartBridgeTokensViaDeBridgeDln((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (bytes receivingAssetId, uint256 minAmountOut, bytes receiver) _deBridgeDlnData) payable",
]);

const ZERO_BYTES32 = "0x" + "00".repeat(32);
const ONE_E18 = 1_000_000_000_000_000_000n;
const MIN_ACROSS_OUTPUT_PERCENT = 950_000_000_000_000_000n; // >= 95% floor for source-swap AcrossV3 quotes

/** Circle CCTP destination domain IDs keyed by EVM chainId (`INTERCHAIN-001` B1). */
const CCTP_DOMAIN_BY_CHAIN_ID: Readonly<Record<number, number>> = {
  1: 0,      // Ethereum
  43114: 1,  // Avalanche
  10: 2,     // Optimism
  42161: 3,  // Arbitrum
  8453: 6,   // Base
  137: 7,    // Polygon PoS
  130: 10,   // Unichain
  59144: 11, // Linea
  146: 13,   // Sonic
  480: 14,   // World Chain
};

/** Canonical native USDC contract addresses keyed by EVM chainId (`INTERCHAIN-001` B1). */
const CANONICAL_USDC_BY_CHAIN_ID: Readonly<Record<number, string>> = {
  1: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  43114: "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",
  10: "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
  42161: "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
  8453: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  137: "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
  130: "0x078d782b760474a361dda0af3839290b0ef57ad6",
  59144: "0x176211869ca2b568f2a7d4ee941e073a821ee1ff",
  146: "0x29219dd400f2bf60e5a23d13be72b486d4038894",
  480: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",
};

const ALL_CANONICAL_USDC_SET = new Set<string>(Object.values(CANONICAL_USDC_BY_CHAIN_ID));

/** LayerZero V2 Endpoint IDs keyed by EVM chainId (`INTERCHAIN-001` B1 Stargate verification). */
const LZ_V2_EID_BY_CHAIN_ID: Readonly<Record<number, number>> = {
  1: 30101,      // Ethereum
  56: 30102,     // BSC
  43114: 30106,  // Avalanche
  137: 30109,    // Polygon
  42161: 30110,  // Arbitrum
  10: 30111,     // Optimism
  5000: 30181,   // Mantle
  59144: 30183,  // Linea
  8453: 30184,   // Base
  534352: 30214, // Scroll
  130: 30320,    // Unichain
  146: 30332,    // Sonic
};

/**
 * Allowlisted canonical asset families & token decimals per chain for same-asset bridge facets
 * (`Stargate`, `Hop`, `CBridge`) whose calldata does not carry a destination `receivingAssetId`
 * address, and for accurate cross-decimal minimum output validation (e.g. BSC 18-dec USDC/USDT
 * <-> Ethereum/Base/Arbitrum/Optimism/Polygon/Avalanche 6-dec USDC/USDT — `INTERCHAIN-001` B1).
 */
interface CanonicalBridgeAssetInfo {
  family: string;
  decimals: number;
}

const CANONICAL_ASSET_FAMILY_BY_CHAIN: Readonly<
  Record<number, Readonly<Record<string, CanonicalBridgeAssetInfo>>>
> = {
  1: {
    [NATIVE_ZERO]: { family: "ETH", decimals: 18 },
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": { family: "ETH", decimals: 18 },
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": { family: "USDC", decimals: 6 },
    "0xdac17f958d2ee523a2206206994597c13d831ec7": { family: "USDT", decimals: 6 },
    "0x6b175474e89094c44da98b954eedeac495271d0f": { family: "DAI", decimals: 18 },
    "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": { family: "WBTC", decimals: 8 },
    "0x455e53cbb86018ac2b8092fdcd39d8444affc3f6": { family: "POL", decimals: 18 },
  },
  8453: {
    [NATIVE_ZERO]: { family: "ETH", decimals: 18 },
    "0x4200000000000000000000000000000000000006": { family: "ETH", decimals: 18 },
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": { family: "USDC", decimals: 6 },
    "0x50c5725949a6f0c72e6c4a641f24049a917db0cb": { family: "DAI", decimals: 18 },
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { family: "CBBTC", decimals: 8 },
  },
  42161: {
    [NATIVE_ZERO]: { family: "ETH", decimals: 18 },
    "0x82af49447d8a07e3bd95bd0d56f35241523fbab1": { family: "ETH", decimals: 18 },
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831": { family: "USDC", decimals: 6 },
    "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9": { family: "USDT", decimals: 6 },
    "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { family: "DAI", decimals: 18 },
    "0x2f2a2543b76a4166549f7aaab2e75bef0aefc5b0": { family: "WBTC", decimals: 8 },
  },
  10: {
    [NATIVE_ZERO]: { family: "ETH", decimals: 18 },
    "0x4200000000000000000000000000000000000006": { family: "ETH", decimals: 18 },
    "0x0b2c639c533813f4aa9d7837caf62653d097ff85": { family: "USDC", decimals: 6 },
    "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58": { family: "USDT", decimals: 6 },
    "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { family: "DAI", decimals: 18 },
    "0x68f180fcce6836688e9084f035309e29bf0a2095": { family: "WBTC", decimals: 8 },
  },
  137: {
    [NATIVE_ZERO]: { family: "POL", decimals: 18 },
    "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619": { family: "ETH", decimals: 18 },
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": { family: "USDC", decimals: 6 },
    "0xc2132d05d31c914a87c6611c10748aeb04b58e8f": { family: "USDT", decimals: 6 },
    "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063": { family: "DAI", decimals: 18 },
    "0x1bfd67037b42cf73acf2047067bd4f2c47d9bfd6": { family: "WBTC", decimals: 8 },
  },
  56: {
    [NATIVE_ZERO]: { family: "BNB", decimals: 18 },
    "0x2170ed0880ac9a755fd29b2688956bd959f933f8": { family: "ETH", decimals: 18 },
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": { family: "USDC", decimals: 18 },
    "0x55d398326f99059ff775485246999027b3197955": { family: "USDT", decimals: 18 },
  },
  43114: {
    [NATIVE_ZERO]: { family: "AVAX", decimals: 18 },
    "0x49d5c2bdffac6ce2bfdb6640f4f80f226bc10bab": { family: "ETH", decimals: 18 },
    "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": { family: "USDC", decimals: 6 },
    "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7": { family: "USDT", decimals: 6 },
  },
};

function resolveCanonicalAssetInfo(
  chainId: number | undefined,
  tokenAddr: string
): CanonicalBridgeAssetInfo | null {
  const addr = tokenAddr.trim().toLowerCase();
  if (chainId !== undefined) {
    return CANONICAL_ASSET_FAMILY_BY_CHAIN[chainId]?.[addr] ?? null;
  }
  if (addr === NATIVE_ZERO) return null;
  for (const chainMap of Object.values(CANONICAL_ASSET_FAMILY_BY_CHAIN)) {
    if (chainMap[addr]) return chainMap[addr];
  }
  return null;
}

/**
 * Scales `expectedToAmountMin` (denominated in destination token decimals `dstDec`) into
 * source token base units (`srcDec`), using exact multiplication when `srcDec > dstDec` and
 * ceiling division when `srcDec < dstDec` so minimum-output checks never round down.
 */
function scaleExpectedMinToSrcDecimals(
  expectedToAmountMin: bigint,
  srcDec: number,
  dstDec: number
): bigint {
  if (srcDec === dstDec) return expectedToAmountMin;
  if (srcDec > dstDec) {
    return expectedToAmountMin * 10n ** BigInt(srcDec - dstDec);
  }
  const scale = 10n ** BigInt(dstDec - srcDec);
  return (expectedToAmountMin + scale - 1n) / scale;
}

function isEmptyHexBytes(raw: unknown): boolean {
  if (raw === undefined || raw === null) return true;
  const s = String(raw).trim().toLowerCase();
  return s === "" || s === "0x";
}

function normalizeEvmAddressFromBytes(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().toLowerCase();
  if (/^0x[0-9a-f]{40}$/.test(clean)) return clean;
  if (/^0x0{24}[0-9a-f]{40}$/.test(clean)) return `0x${clean.slice(26)}`;
  return null;
}

/**
 * Decodes LI.FI Diamond calldata and cryptographically verifies recipient, sending/receiving tokens,
 * input amount, minimum output slippage floor, destination chain, and absence of destination calls
 * (`INTERCHAIN-001` — closes blind-signing of arbitrary LI.FI calldata).
 */
export function validateLifiDiamondCalldata(args: {
  data: `0x${string}`;
  isSwap: boolean;
  expectedFromAddress: string;
  expectedFromTokenAddr: string;
  expectedToTokenAddr: string;
  expectedFromAmount: bigint;
  expectedToAmountMin: bigint;
  expectedToChainId: number;
  expectedFromChainId?: number;
  expectedSlippagePct?: number;
}): { functionName: string; receiver: string; minAmount: bigint } {
  let decoded: { functionName: string; args: readonly unknown[] };
  try {
    decoded = decodeFunctionData({
      abi: LIFI_SWAP_AND_BRIDGE_ABI,
      data: args.data,
    }) as { functionName: string; args: readonly unknown[] };
  } catch {
    throw new Error(
      "Blocked unverified LI.FI Diamond calldata selector or malformed ABI encoding (blind-signing disallowed)."
    );
  }

  const expectedReceiver = args.expectedFromAddress.trim().toLowerCase();
  const expectedFromToken = args.expectedFromTokenAddr.trim().toLowerCase();
  const expectedToToken = args.expectedToTokenAddr.trim().toLowerCase();
  const fn = decoded.functionName;

  if (fn.startsWith("swapTokens")) {
    if (!args.isSwap) {
      throw new Error(`Received same-chain swap calldata (${fn}) for a cross-chain bridge quote.`);
    }
    const receiver = String(decoded.args[3] ?? "").trim().toLowerCase();
    const minAmount = BigInt(String(decoded.args[4] ?? "0"));
    const rawSwapData = decoded.args[5];
    const swapList: any[] = Array.isArray(rawSwapData) ? rawSwapData : [rawSwapData];
    if (receiver !== expectedReceiver) {
      throw new Error(
        `Security block: swap calldata receiver (${receiver}) does not match user address (${expectedReceiver}).`
      );
    }
    if (minAmount <= 0n || minAmount < args.expectedToAmountMin) {
      throw new Error(
        `Security block: swap calldata minAmount (${minAmount.toString()}) is below quoted minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    if (swapList.length === 0) {
      throw new Error("Swap calldata contains empty swapData.");
    }
    const firstLeg = swapList[0];
    const lastLeg = swapList[swapList.length - 1];
    const sendingAsset = String(firstLeg?.sendingAssetId ?? "").trim().toLowerCase();
    const receivingAsset = String(lastLeg?.receivingAssetId ?? "").trim().toLowerCase();
    let totalFromAmt = 0n;
    for (let i = 0; i < swapList.length; i++) {
      const s = swapList[i];
      const sa = String(s?.sendingAssetId ?? "").trim().toLowerCase();
      const prevRec =
        i > 0 ? String(swapList[i - 1]?.receivingAssetId ?? "").trim().toLowerCase() : expectedFromToken;
      if (Boolean(s?.requiresDeposit) && sa !== expectedFromToken) {
        throw new Error(
          `Security block: swap leg #${i} sets requiresDeposit=true for non-input asset (${sa}).`
        );
      }
      if (i > 0 && sa !== expectedFromToken && sa !== prevRec) {
        throw new Error(
          `Security block: swap leg #${i} sendingAssetId (${sa}) is not chained from previous leg receivingAssetId (${prevRec}).`
        );
      }
      if (sa === expectedFromToken) {
        totalFromAmt += BigInt(String(s?.fromAmount ?? "0"));
      }
    }
    if (sendingAsset !== expectedFromToken) {
      throw new Error(
        `Security block: swap calldata sendingAssetId (${sendingAsset}) does not match selected input token (${expectedFromToken}).`
      );
    }
    if (receivingAsset !== expectedToToken) {
      throw new Error(
        `Security block: swap calldata receivingAssetId (${receivingAsset}) does not match selected output token (${expectedToToken}).`
      );
    }
    if (totalFromAmt !== args.expectedFromAmount) {
      throw new Error(
        `Security block: swap calldata fromAmount (${totalFromAmt.toString()}) does not match requested input amount (${args.expectedFromAmount.toString()}).`
      );
    }
    return { functionName: fn, receiver, minAmount };
  }

  // Bridge facets (`startBridgeTokensVia*` / `swapAndStartBridgeTokensVia*`)
  if (args.isSwap) {
    throw new Error(`Received bridge calldata (${fn}) for a same-chain swap quote.`);
  }
  const bridgeData = decoded.args[0] as Record<string, unknown>;
  if (!bridgeData || typeof bridgeData !== "object") {
    throw new Error("Malformed LI.FI bridgeData struct.");
  }
  const receiver = String(bridgeData.receiver ?? "").trim().toLowerCase();
  const minAmount = BigInt(String(bridgeData.minAmount ?? "0"));
  const destChainId = BigInt(String(bridgeData.destinationChainId ?? "0"));
  const hasDestinationCall = Boolean(bridgeData.hasDestinationCall);
  const bridgeSendingAsset = String(bridgeData.sendingAssetId ?? "").trim().toLowerCase();

  if (receiver !== expectedReceiver) {
    throw new Error(
      `Security block: bridge calldata receiver (${receiver}) does not match user address (${expectedReceiver}).`
    );
  }
  if (destChainId !== BigInt(args.expectedToChainId)) {
    throw new Error(
      `Security block: bridge calldata destinationChainId (${destChainId.toString()}) does not match selected chain (${args.expectedToChainId}).`
    );
  }
  if (hasDestinationCall) {
    throw new Error("Security block: unexpected destination contract call (hasDestinationCall=true) in bridge calldata.");
  }
  const srcTokenInfo = resolveCanonicalAssetInfo(args.expectedFromChainId, bridgeSendingAsset);
  const dstTokenInfo = resolveCanonicalAssetInfo(args.expectedToChainId, expectedToToken);
  const isSameFamily = Boolean(
    srcTokenInfo && dstTokenInfo && srcTokenInfo.family === dstTokenInfo.family
  );
  if (
    !isSameFamily &&
    bridgeSendingAsset !== expectedToToken &&
    args.expectedFromChainId !== undefined &&
    !fn.endsWith("ViaDeBridgeDln") &&
    !fn.endsWith("ViaAcrossV3") &&
    !fn.endsWith("ViaStargate") &&
    !fn.endsWith("ViaHop") &&
    !fn.endsWith("ViaCBridge") &&
    !fn.endsWith("ViaCctp")
  ) {
    throw new Error(
      `Security block: cross-family bridge unit mismatch between ${bridgeSendingAsset} (${srcTokenInfo?.family ?? "unknown"}) and destination ${expectedToToken} (${dstTokenInfo?.family ?? "unknown"}).`
    );
  }
  const expectedMinInSrcUnits = isSameFamily
    ? scaleExpectedMinToSrcDecimals(
        args.expectedToAmountMin,
        srcTokenInfo!.decimals,
        dstTokenInfo!.decimals
      )
    : args.expectedToAmountMin;

  if (minAmount <= 0n) {
    throw new Error("Security block: bridge calldata minAmount must be positive.");
  }
  if ((isSameFamily || bridgeSendingAsset === expectedToToken || args.expectedFromChainId === undefined) && minAmount < expectedMinInSrcUnits) {
    throw new Error(
      `Security block: bridge calldata minAmount (${minAmount.toString()}) is below quoted minimum output in source units (${expectedMinInSrcUnits.toString()}).`
    );
  }
  const hasSourceSwap = fn.startsWith("swapAndStartBridge");
  if (hasSourceSwap) {
    const swapList = (decoded.args[1] as any[]) ?? [];
    if (!Array.isArray(swapList) || swapList.length === 0) {
      throw new Error("Bridge source-swap calldata contains empty swapData.");
    }
    const firstSending = String(swapList[0]?.sendingAssetId ?? "").trim().toLowerCase();
    const lastReceiving = String(swapList[swapList.length - 1]?.receivingAssetId ?? "").trim().toLowerCase();
    if (firstSending !== expectedFromToken) {
      throw new Error(
        `Security block: bridge source-swap sendingAssetId (${firstSending}) does not match input token (${expectedFromToken}).`
      );
    }
    if (lastReceiving !== bridgeSendingAsset) {
      throw new Error(
        `Security block: bridge source-swap receivingAssetId (${lastReceiving}) does not match bridgeData.sendingAssetId (${bridgeSendingAsset}).`
      );
    }
    let totalFromAmt = 0n;
    for (let i = 0; i < swapList.length; i++) {
      const s = swapList[i];
      const sa = String(s?.sendingAssetId ?? "").trim().toLowerCase();
      const prevRec =
        i > 0 ? String(swapList[i - 1]?.receivingAssetId ?? "").trim().toLowerCase() : expectedFromToken;
      if (Boolean(s?.requiresDeposit) && sa !== expectedFromToken) {
        throw new Error(
          `Security block: bridge source-swap leg #${i} sets requiresDeposit=true for non-input asset (${sa}).`
        );
      }
      if (i > 0 && sa !== expectedFromToken && sa !== prevRec) {
        throw new Error(
          `Security block: bridge source-swap leg #${i} sendingAssetId (${sa}) is not chained from previous leg receivingAssetId (${prevRec}).`
        );
      }
      if (sa === expectedFromToken) {
        totalFromAmt += BigInt(String(s?.fromAmount ?? "0"));
      }
    }
    if (totalFromAmt !== args.expectedFromAmount) {
      throw new Error(
        `Security block: bridge source-swap fromAmount (${totalFromAmt.toString()}) does not match requested input (${args.expectedFromAmount.toString()}).`
      );
    }
  } else {
    if (bridgeSendingAsset !== expectedFromToken) {
      throw new Error(
        `Security block: bridge sendingAssetId (${bridgeSendingAsset}) does not match input token (${expectedFromToken}).`
      );
    }
    if (minAmount < args.expectedFromAmount) {
      throw new Error(
        `Security block: direct bridge amount (${minAmount.toString()}) is below requested input (${args.expectedFromAmount.toString()}).`
      );
    }
  }

  // Strictly validate EVERY supported facet-specific struct (`INTERCHAIN-001` B1)!
  const facetData = (hasSourceSwap ? decoded.args[2] : decoded.args[1]) as Record<string, any>;
  if (!facetData || typeof facetData !== "object") {
    throw new Error(`Security block: missing facet-specific bridge struct for ${fn}.`);
  }
  const expectedReceiverB32 = `0x${"00".repeat(12)}${expectedReceiver.slice(2)}`;

  const assertSameAssetFamily = (facetLabel: string): bigint => {
    if (!srcTokenInfo || !dstTokenInfo || srcTokenInfo.family !== dstTokenInfo.family) {
      throw new Error(
        `Security block: ${facetLabel} bridged asset (${bridgeSendingAsset}, family=${srcTokenInfo?.family ?? "unlisted"}) does not match destination token (${expectedToToken}, family=${dstTokenInfo?.family ?? "unlisted"}).`
      );
    }
    return scaleExpectedMinToSrcDecimals(
      args.expectedToAmountMin,
      srcTokenInfo.decimals,
      dstTokenInfo.decimals
    );
  };

  if (fn.endsWith("ViaAcrossV3")) {
    const acrossReceiver = String(facetData.receiverAddress ?? "").trim().toLowerCase();
    const acrossRefund = String(facetData.refundAddress ?? "").trim().toLowerCase();
    const acrossReceivingAsset = String(facetData.receivingAssetId ?? "").trim().toLowerCase();
    const acrossOutput = BigInt(String(facetData.outputAmount ?? "0"));
    if (acrossReceiver !== expectedReceiver) {
      throw new Error(
        `Security block: AcrossV3 receiverAddress (${acrossReceiver}) does not match user address (${expectedReceiver}).`
      );
    }
    if (acrossRefund !== expectedReceiver) {
      throw new Error(
        `Security block: AcrossV3 refundAddress (${acrossRefund}) does not match user address (${expectedReceiver}).`
      );
    }
    if (acrossReceivingAsset !== expectedToToken) {
      throw new Error(
        `Security block: AcrossV3 receivingAssetId (${acrossReceivingAsset}) does not match selected output token (${expectedToToken}).`
      );
    }
    if (hasSourceSwap) {
      if (!isSameFamily && bridgeSendingAsset !== expectedToToken) {
        throw new Error(
          `Security block: AcrossV3 cross-family source-swap unit mismatch between ${bridgeSendingAsset} and ${expectedToToken}.`
        );
      }
      const outPct = BigInt(String(facetData.outputAmountPercent ?? "0"));
      if (outPct <= 0n || outPct > ONE_E18 || outPct < MIN_ACROSS_OUTPUT_PERCENT) {
        throw new Error(
          `Security block: AcrossV3 outputAmountPercent (${outPct.toString()}) is outside safe [0.95e18, 1e18] range.`
        );
      }
      const scaledMinOut = (minAmount * outPct) / ONE_E18;
      if (scaledMinOut < expectedMinInSrcUnits) {
        throw new Error(
          `Security block: AcrossV3 scaled minimum output (${scaledMinOut.toString()}) is below quoted minimum output (${expectedMinInSrcUnits.toString()}).`
        );
      }
    } else if (acrossOutput < args.expectedToAmountMin) {
      throw new Error(
        `Security block: AcrossV3 outputAmount (${acrossOutput.toString()}) is below quoted minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    if (!isEmptyHexBytes(facetData.message)) {
      throw new Error("Security block: unexpected non-empty AcrossV3 destination message.");
    }
  } else if (fn.endsWith("ViaStargate")) {
    const sendParams = facetData.sendParams as Record<string, any> | undefined;
    const refundAddr = String(facetData.refundAddress ?? "").trim().toLowerCase();
    const sgTo = String(sendParams?.to ?? "").trim().toLowerCase();
    const sgMinOut = BigInt(String(sendParams?.minAmountLD ?? "0"));
    const sgDstEid = Number(sendParams?.dstEid ?? 0);
    const expectedDstEid = LZ_V2_EID_BY_CHAIN_ID[args.expectedToChainId];
    if (expectedDstEid === undefined || sgDstEid !== expectedDstEid) {
      throw new Error(
        `Security block: Stargate sendParams.dstEid (${sgDstEid}) does not match destination chain ${args.expectedToChainId} (expected EID ${expectedDstEid ?? "unsupported"}).`
      );
    }
    const minInSrc = assertSameAssetFamily("Stargate");
    if (!sendParams || sgTo !== expectedReceiverB32) {
      throw new Error(
        `Security block: Stargate sendParams.to (${sgTo}) does not match user address (${expectedReceiverB32}).`
      );
    }
    if (refundAddr !== expectedReceiver) {
      throw new Error(
        `Security block: Stargate refundAddress (${refundAddr}) does not match user address (${expectedReceiver}).`
      );
    }
    if (sgMinOut < minInSrc) {
      throw new Error(
        `Security block: Stargate minAmountLD (${sgMinOut.toString()}) is below quoted minimum output (${minInSrc.toString()}).`
      );
    }
    if (!isEmptyHexBytes(sendParams.composeMsg)) {
      throw new Error("Security block: unexpected non-empty Stargate composeMsg.");
    }
  } else if (fn.endsWith("ViaDeBridgeDln")) {
    const dlnReceiver = normalizeEvmAddressFromBytes(facetData.receiver);
    const dlnAsset = normalizeEvmAddressFromBytes(facetData.receivingAssetId);
    const dlnMinOut = BigInt(String(facetData.minAmountOut ?? "0"));
    if (dlnReceiver !== expectedReceiver) {
      throw new Error(
        `Security block: deBridge DLN receiver (${String(facetData.receiver)}) does not match user address (${expectedReceiver}).`
      );
    }
    if (dlnAsset !== expectedToToken) {
      throw new Error(
        `Security block: deBridge DLN receivingAssetId (${String(facetData.receivingAssetId)}) does not match selected output token (${expectedToToken}).`
      );
    }
    if (dlnMinOut < args.expectedToAmountMin) {
      throw new Error(
        `Security block: deBridge DLN minAmountOut (${dlnMinOut.toString()}) is below quoted minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
  } else if (fn.endsWith("ViaHop")) {
    const minInSrc = assertSameAssetFamily("Hop");
    const hopDestMin = BigInt(String(facetData.destinationAmountOutMin ?? "0"));
    const hopAmtMin = BigInt(String(facetData.amountOutMin ?? "0"));
    const bonderFee = BigInt(String(facetData.bonderFee ?? "0"));
    const relayerFee = BigInt(String(facetData.relayerFee ?? "0"));
    if (hopDestMin < args.expectedToAmountMin) {
      throw new Error(
        `Security block: Hop destinationAmountOutMin (${hopDestMin.toString()}) is below quoted minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    if (hopAmtMin < minInSrc) {
      throw new Error(
        `Security block: Hop amountOutMin (${hopAmtMin.toString()}) is below quoted minimum output (${minInSrc.toString()}).`
      );
    }
    const maxFeeBudget = minAmount - minInSrc;
    if (bonderFee < 0n || relayerFee < 0n || bonderFee + relayerFee > maxFeeBudget) {
      throw new Error(
        `Security block: Hop fees (bonderFee=${bonderFee.toString()}, relayerFee=${relayerFee.toString()}) exceed allowed fee budget (${maxFeeBudget.toString()}).`
      );
    }
  } else if (fn.endsWith("ViaRelay")) {
    throw new Error(
      "Security block: ViaRelay bridge calldata cannot verify destination minimum output on-chain (unverified min-output rejected)."
    );
  } else if (fn.endsWith("ViaCctp")) {
    const expectedDstDomain = CCTP_DOMAIN_BY_CHAIN_ID[args.expectedToChainId];
    const cctpDstDomain = Number(facetData.dstDomain ?? -1);
    if (expectedDstDomain === undefined || cctpDstDomain !== expectedDstDomain) {
      throw new Error(
        `Security block: CCTP dstDomain (${cctpDstDomain}) does not match destination chain ${args.expectedToChainId} (expected domain ${expectedDstDomain ?? "unsupported"}).`
      );
    }
    const expectedDestUsdc = CANONICAL_USDC_BY_CHAIN_ID[args.expectedToChainId];
    if (!expectedDestUsdc || expectedToToken !== expectedDestUsdc) {
      throw new Error(
        `Security block: CCTP destination token (${expectedToToken}) is not canonical USDC on chain ${args.expectedToChainId}.`
      );
    }
    if (args.expectedFromChainId !== undefined) {
      const expectedSrcUsdc = CANONICAL_USDC_BY_CHAIN_ID[args.expectedFromChainId];
      if (!expectedSrcUsdc || bridgeSendingAsset !== expectedSrcUsdc) {
        throw new Error(
          `Security block: CCTP sendingAssetId (${bridgeSendingAsset}) is not canonical USDC on chain ${args.expectedFromChainId}.`
        );
      }
    } else if (!ALL_CANONICAL_USDC_SET.has(bridgeSendingAsset)) {
      throw new Error(
        `Security block: CCTP sendingAssetId (${bridgeSendingAsset}) is not a canonical USDC address.`
      );
    }
    const nonEvm = String(facetData.nonEVMReceiver ?? "").trim().toLowerCase();
    const maxFee = BigInt(String(facetData.maxFee ?? "0"));
    if (nonEvm !== ZERO_BYTES32) {
      throw new Error(`Security block: unexpected non-zero CCTP nonEVMReceiver (${nonEvm}).`);
    }
    if (maxFee >= minAmount || minAmount - maxFee < args.expectedToAmountMin) {
      throw new Error(
        `Security block: CCTP net output (${(minAmount - maxFee).toString()}) is below quoted minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
  } else if (fn.endsWith("ViaCBridge")) {
    assertSameAssetFamily("cBridge");
    const maxSlippage = Number(facetData.maxSlippage ?? 0);
    const maxAllowedSlippage =
      args.expectedSlippagePct !== undefined && Number.isFinite(args.expectedSlippagePct)
        ? Math.min(50_000, Math.max(100, Math.ceil(args.expectedSlippagePct * 10_000)))
        : 50_000;
    if (!Number.isSafeInteger(maxSlippage) || maxSlippage < 0 || maxSlippage > maxAllowedSlippage) {
      throw new Error(
        `Security block: cBridge maxSlippage (${maxSlippage}) exceeds user slippage ceiling (${maxAllowedSlippage}).`
      );
    }
  } else {
    throw new Error(`Security block: bridge facet ${fn} cannot be statically verified.`);
  }

  return { functionName: fn, receiver, minAmount };
}

/**
 * Per-chain allowlist of audited LI.FI Diamond router contracts (`[HP-06]`).
 * Both `transactionRequest.to` and `estimate.approvalAddress` MUST match a pinned router
 * for the source chain before Honeypot accepts or signs any swap/bridge transaction.
 */
export const LIFI_DIAMOND_ALLOWLIST: Readonly<Record<number, readonly string[]>> = {
  1: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  56: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  8453: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  137: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  42161: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  10: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  43114: ["0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
};

export function isAllowedLifiRouter(chainId: number, addr: string): boolean {
  const list = LIFI_DIAMOND_ALLOWLIST[chainId];
  if (!list || !isAddress(addr)) return false;
  const lower = addr.trim().toLowerCase();
  return list.includes(lower);
}

export interface SwapBridgeQuote {
  id: string;
  fetchedAt: number;
  tool: string;
  toolName: string;
  toolLogo?: string;
  type: "swap" | "bridge";
  fromAddress: `0x${string}`;
  fromChainId: number;
  toChainId: number;
  fromTokenAddress: string;
  toTokenAddress: string;
  fromTokenSymbol: string;
  fromTokenDecimals: number;
  toTokenSymbol: string;
  toTokenDecimals: number;
  fromAmount: string;
  toAmount: string;
  toAmountMin: string;
  estimatedDurationSec: number;
  approvalAddress?: `0x${string}`;
  gasUsd: string;
  feeUsd: string;
  priceImpactPct?: string;
  transactionRequest: {
    to: `0x${string}`;
    data: `0x${string}`;
    value: string;
    gasLimit?: string;
    chainId: number;
  };
}

export async function fetchSwapOrBridgeQuote(params: {
  fromNetwork: NetworkConfig;
  toNetwork: NetworkConfig;
  fromToken: TokenConfig;
  toToken: TokenConfig;
  fromAmountRaw: bigint;
  fromAddress: `0x${string}`;
  slippagePct: number; // e.g. 0.5 for 0.5%
}): Promise<SwapBridgeQuote> {
  const fromTokenAddr =
    params.fromToken.kind === "native" ? NATIVE_ZERO : params.fromToken.address;
  const toTokenAddr = params.toToken.kind === "native" ? NATIVE_ZERO : params.toToken.address;

  const res = await fetch("/api/swap/quote", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      fromChain: params.fromNetwork.chainId,
      toChain: params.toNetwork.chainId,
      fromToken: fromTokenAddr,
      toToken: toTokenAddr,
      fromAmount: params.fromAmountRaw.toString(),
      fromAddress: params.fromAddress,
      slippage: params.slippagePct / 100,
    }),
  });

  const raw = await res.text();
  let data: any;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error(`Swap/bridge aggregator temporarily unavailable (HTTP ${res.status}).`);
  }
  if (!res.ok || data?.error || !data?.transactionRequest) {
    throw new Error(
      data?.message || data?.error || "No liquidity route found for this pair and amount."
    );
  }

  const est = data.estimate ?? {};
  const txReq = data.transactionRequest;
  const returnedFromAmount = String(est.fromAmount ?? params.fromAmountRaw.toString());
  if (BigInt(returnedFromAmount) !== params.fromAmountRaw) {
    throw new Error("Aggregator quote fromAmount does not match requested input amount.");
  }
  const txChainId = Number(txReq.chainId ?? params.fromNetwork.chainId);
  if (txChainId !== params.fromNetwork.chainId) {
    throw new Error(
      `Aggregator quote chainId (${txChainId}) does not match selected network (${params.fromNetwork.chainId}).`
    );
  }
  const routerTo = typeof txReq.to === "string" ? txReq.to.trim() : "";
  if (!isAddress(routerTo) || routerTo.toLowerCase() === NATIVE_ZERO) {
    throw new Error("Aggregator returned an invalid or zero router address.");
  }
  if (!isAllowedLifiRouter(params.fromNetwork.chainId, routerTo)) {
    throw new Error(
      `Blocked unverified aggregator router ${routerTo} on chain ${params.fromNetwork.chainId}.`
    );
  }
  if (
    params.fromToken.kind === "erc20" &&
    routerTo.toLowerCase() === params.fromToken.address.trim().toLowerCase()
  ) {
    throw new Error("Aggregator router address cannot equal the source ERC-20 token contract.");
  }
  const rawApproval = typeof est.approvalAddress === "string" ? est.approvalAddress.trim() : undefined;
  if (rawApproval !== undefined) {
    if (!isAddress(rawApproval) || rawApproval.toLowerCase() === NATIVE_ZERO) {
      throw new Error("Aggregator returned an invalid or zero ERC-20 approval spender address.");
    }
    if (!isAllowedLifiRouter(params.fromNetwork.chainId, rawApproval)) {
      throw new Error(
        `Blocked unverified ERC-20 approval spender ${rawApproval} on chain ${params.fromNetwork.chainId}.`
      );
    }
  }
  const toAmountMinStr = String(est.toAmountMin ?? est.toAmount ?? "0");
  if (!/^\d+$/.test(toAmountMinStr) || BigInt(toAmountMinStr) <= 0n) {
    throw new Error("Aggregator quote returned zero or invalid minimum output (toAmountMin).");
  }
  const toAmountStr = String(est.toAmount ?? "0");
  if (!/^\d+$/.test(toAmountStr) || BigInt(toAmountStr) <= 0n) {
    throw new Error("Aggregator quote returned zero or invalid output amount (toAmount).");
  }
  const actionTo = typeof data.action?.toAddress === "string" ? data.action.toAddress.trim().toLowerCase() : "";
  if (!actionTo || actionTo !== params.fromAddress.trim().toLowerCase()) {
    throw new Error(
      `Security block: aggregator quote action.toAddress (${actionTo || "missing"}) does not match user address (${params.fromAddress.toLowerCase()}).`
    );
  }
  const txValue = BigInt(txReq.value ?? "0x0");
  const isSwap = params.fromNetwork.chainId === params.toNetwork.chainId;
  if (params.fromToken.kind === "erc20") {
    if (isSwap && txValue > 0n) {
      throw new Error("Unexpected non-zero native value on an ERC-20 swap transaction.");
    }
    if (!isSwap && txValue > MAX_BRIDGE_NATIVE_FEE_WEI) {
      throw new Error("Bridge transaction native fee exceeds safety bound (0.02 native).");
    }
  } else {
    if (isSwap && txValue !== params.fromAmountRaw) {
      throw new Error("Native swap transaction value does not match requested input amount.");
    }
    if (!isSwap && (txValue < params.fromAmountRaw || txValue > params.fromAmountRaw + MAX_BRIDGE_NATIVE_FEE_WEI)) {
      throw new Error("Native bridge transaction value is outside expected bounds.");
    }
  }

  const gasUsd = (est.gasCosts ?? [])
    .reduce((acc: number, g: any) => acc + Number(g.amountUSD || 0), 0)
    .toFixed(2);
  const feeUsd = (est.feeCosts ?? [])
    .reduce((acc: number, f: any) => acc + Number(f.amountUSD || 0), 0)
    .toFixed(2);

  const txData = typeof txReq.data === "string" ? txReq.data.trim() : "";
  if (!/^0x(?:[0-9a-fA-F]{2})+$/.test(txData)) {
    throw new Error("Aggregator quote returned invalid or empty transaction calldata.");
  }
  // Decode and verify LI.FI Diamond calldata (`INTERCHAIN-001`) — refuse blind signing!
  validateLifiDiamondCalldata({
    data: txData as `0x${string}`,
    isSwap,
    expectedFromAddress: params.fromAddress,
    expectedFromTokenAddr: fromTokenAddr,
    expectedToTokenAddr: toTokenAddr,
    expectedFromAmount: params.fromAmountRaw,
    expectedToAmountMin: BigInt(toAmountMinStr),
    expectedToChainId: params.toNetwork.chainId,
    expectedFromChainId: params.fromNetwork.chainId,
    expectedSlippagePct: params.slippagePct,
  });

  const maxGas = isSwap ? MAX_SWAP_GAS_LIMIT : MAX_BRIDGE_GAS_LIMIT;
  let validatedGasLimit: string | undefined;
  if (txReq.gasLimit !== undefined && txReq.gasLimit !== null && txReq.gasLimit !== "") {
    let gl: bigint;
    try {
      gl = BigInt(txReq.gasLimit);
    } catch {
      throw new Error("Aggregator quote returned an invalid gasLimit.");
    }
    if (gl <= 0n || gl > maxGas) {
      throw new Error(
        `Aggregator quote gasLimit (${gl.toString()}) exceeds safe ceiling (${maxGas.toString()}).`
      );
    }
    validatedGasLimit = gl.toString();
  }

  return {
    id: data.id ?? `${Date.now()}`,
    fetchedAt: Date.now(),
    tool: data.tool ?? "aggregator",
    toolName: data.toolDetails?.name ?? data.tool ?? "DEX Aggregator",
    toolLogo: data.toolDetails?.logoURI,
    type: isSwap ? "swap" : "bridge",
    fromAddress: params.fromAddress,
    fromChainId: params.fromNetwork.chainId,
    toChainId: params.toNetwork.chainId,
    fromTokenAddress: fromTokenAddr.toLowerCase(),
    toTokenAddress: toTokenAddr.toLowerCase(),
    fromTokenSymbol: params.fromToken.symbol,
    fromTokenDecimals: params.fromToken.decimals,
    toTokenSymbol: params.toToken.symbol,
    toTokenDecimals: params.toToken.decimals,
    fromAmount: returnedFromAmount,
    toAmount: toAmountStr,
    toAmountMin: toAmountMinStr,
    estimatedDurationSec: Number(est.executionDuration ?? 30),
    approvalAddress: rawApproval as `0x${string}` | undefined,
    gasUsd,
    feeUsd,
    priceImpactPct:
      est.fromAmountUSD && est.toAmountUSD && Number(est.fromAmountUSD) > 0
        ? (
            ((Number(est.fromAmountUSD) - Number(est.toAmountUSD)) /
              Number(est.fromAmountUSD)) *
            100
          ).toFixed(2)
        : undefined,
    transactionRequest: {
      to: routerTo as `0x${string}`,
      data: txData as `0x${string}`,
      value: txReq.value ?? "0x0",
      gasLimit: validatedGasLimit,
      chainId: txChainId,
    },
  };
}

export async function fetchBridgeStatus(params: {
  txHash: string;
  fromChainId: number;
  toChainId: number;
  bridge?: string;
}): Promise<{ status: string; substatus?: string; receivingTxHash?: string }> {
  const res = await fetch("/api/bridge/status", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      txHash: params.txHash,
      fromChain: params.fromChainId,
      toChain: params.toChainId,
      bridge: params.bridge,
    }),
  });
  const data = await res.json();
  return {
    status: data?.status ?? "PENDING",
    substatus: data?.substatus,
    receivingTxHash: data?.receiving?.txHash,
  };
}
