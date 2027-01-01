/**
 * Honeypot — Hardened DEX Swap & Cross-Chain Bridge Aggregator Client (`H1` / `P1-4` + `P2-8`)
 *
 * Security guarantees:
 * - Independent minimum output enforcement (`H1` / `P1-4`): NEVER trusts LI.FI `toAmount`,
 *   `toAmountMin`, `fromAmountUSD`, or `toAmountUSD` as a reference floor. Computes an independent
 *   reference via Chainlink + DefiLlama (+ Uniswap V3 QuoterV2 fallback) and requires decoded
 *   calldata net minimum output (`decodedMinOutBaseUnits`) >= `requiredFloor`.
 * - Calldata verification & router/spender allowlist (`P2-8`): decodes all 14 LI.FI Diamond
 *   swap/bridge functions, pins `s.callTo` to `ALLOWED_SWAP_ROUTERS[chainId]`, binds `s.approveTo`,
 *   requires non-empty `s.callData` (>= 4 bytes), and enforces Hop / AcrossV3 / Stargate / CCTP /
 *   deBridge DLN / cBridge facet invariants.
 * - Pre-sign revalidation: re-runs calldata decoding, independent floor check, 60s TTL check, and
 *   deterministic `txFingerprint` acknowledgement binding immediately before ERC-20 approval AND
 *   again immediately before swap/bridge signing.
 */

import { sha256 } from "@noble/hashes/sha256";
import { decodeFunctionData, isAddress, parseAbi } from "viem";
import { bytesToHex } from "../crypto/bip";
import { formatTokenBalance } from "../crypto/evm";
import {
  computeIndependentPriceImpactPct,
  computeRequiredMinOutput,
  computeSlippageFloor,
  fetchIndependentReferenceQuote,
  WRAPPED_NATIVE_BY_CHAIN,
  type IndependentQuoteResult,
} from "./independentQuote";
import type { NetworkConfig } from "./networks";
import type { EvmTxParamsResult } from "./rpc";
import { NATIVE_ZERO, type TokenConfig } from "./tokens";

export const MAX_BRIDGE_NATIVE_FEE_WEI = 20_000_000_000_000_000n; // 0.02 native token ceiling for bridge messaging fees (`INTERCHAIN-001`)
export const MAX_SWAP_GAS_LIMIT = 1_500_000n;
export const MAX_BRIDGE_GAS_LIMIT = 3_000_000n;

export const SWAP_QUOTE_TTL_MS = 60_000;
export const SWAP_SLIPPAGE_MIN_PCT = 0.1;
export const SWAP_SLIPPAGE_DEFAULT_PCT = 0.5;
export const SWAP_SLIPPAGE_NORMAL_MAX_PCT = 5;
export const SWAP_SLIPPAGE_HARD_MAX_PCT = 10;
export const SWAP_IMPACT_WARN_PCT = 3;
export const SWAP_IMPACT_HARD_BLOCK_PCT = 10;

export const CANONICAL_PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const ZEROX_ALLOWANCE_HOLDER = "0x0000000000001ff3684f28c67538d4d072c22734";
const PARASWAP_TOKEN_TRANSFER_PROXY = "0x216b4b4ba9f3e719726886d34a177484278bfdd1";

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
const MIN_ACROSS_OUTPUT_PERCENT = 900_000_000_000_000_000n; // >= 90% floor (independent floor enforces exact slippage!)
const ACROSS_MAX_FILL_DEADLINE_SEC = 7 * 86_400; // 7 days
const ACROSS_MAX_EXCLUSIVITY_SEC = 3_600; // 1 hour
const HOP_MAX_DEADLINE_SEC = 7 * 86_400; // 7 days
const WETH_DEPOSIT_SELECTOR = "0xd0e30db0"; // deposit()
const WETH_WITHDRAW_SELECTOR = "0x2e1a7d4d"; // withdraw(uint256)

/**
 * Consistent swap/bridge gas selection shared between UI fee preview and execution (`F5`).
 * `getEvmTxParams` already applies a single +25% safety margin on `eth_estimateGas`, so this
 * MUST NEVER re-inflate `txParams.gas` by another multiplier.
 */
export function selectSwapBridgeGasLimit(args: {
  txParams: Pick<EvmTxParamsResult, "gas" | "gasEstimated">;
  quotedGas?: bigint;
  maxGas: bigint;
}): bigint {
  const { txParams, quotedGas, maxGas } = args;
  const gas = txParams.gasEstimated
    ? txParams.gas
    : quotedGas && quotedGas > 0n
      ? quotedGas
      : txParams.gas;
  if (gas <= 0n || gas > maxGas) {
    throw new Error(
      `Swap/bridge gas limit (${gas.toString()}) exceeds safe ceiling (${maxGas.toString()}).`
    );
  }
  return gas;
}

/**
 * Curated per-chain allowlist of canonical DEX swap routers and wrapped native tokens (`P2-8`).
 * Every `SwapData.callTo` leg in both same-chain swaps AND cross-chain `hasSourceSwaps` bridges
 * MUST appear in `ALLOWED_SWAP_ROUTERS[sourceChainId]`.
 */
export const ALLOWED_SWAP_ROUTERS: Readonly<Record<number, readonly string[]>> = {
  // Ethereum Mainnet (1)
  1: [
    "0x7a250d5630b4cf539739df2c5dacb4c659f2488d", // Uniswap V2 Router02
    "0xe592427a0aece92de3edee1f18e0157c05861564", // Uniswap V3 SwapRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0x66a9893cc07d91d95644aedd05d03f95e1dba8af", // Uniswap UniversalRouter v2
    "0x23617e59a5925b2a4bf75d73ff6711cd0b29de85", // Uniswap UniversalRouter v2.1
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0xcf5540fffcdc3d510b18bfca6d2b9987b0772559", // Odos Router V2
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0xd9e1ce17f2641f24ae83637ab66a2cca9c378b9f", // SushiSwap V2 Router
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG v1
    "0x16c6521dff6bab339122a0fe25a91166932653fe", // Curve Router NG v1.1
    "0x45312ea0eff7e09c83cbe24901d7ace10aa9f13c", // Curve Router NG v1.2
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14", // PancakeSwap SmartRouter
    "0x13f4ea83d0bd40e75c8222d548643674974568dd", // PancakeSwap SmartRouter V3
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", // Canonical WETH (wrap/unwrap)
  ],
  // Base (8453)
  8453: [
    "0x2626664c2603336e57b271c5c0b26f421741e481", // Uniswap SwapRouter02 (Base)
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0x6ff5693b99212da76ad316178a184ab56d299b43", // Uniswap UniversalRouter v2 (Base)
    "0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40", // Uniswap UniversalRouter v2.1 (Base)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0x19ceead7105607cd444f5ad10dd51356436095a1", // Odos Router V2 (Base)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14", // PancakeSwap SmartRouter
    "0x678aa4bf4e210cf2166753e054d5b7c31cc7fa86", // PancakeSwap SmartRouter V3 (Base)
    "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43", // Aerodrome Router
    "0xbe6d8f0d05cc4be24d5167a3ef062215be6d18a5", // Aerodrome Slipstream SwapRouter
    "0x4200000000000000000000000000000000000006", // Canonical WETH (wrap/unwrap)
  ],
  // BNB Smart Chain (56)
  56: [
    "0x10ed43c718714eb63d5aa57b78b54704e256024e", // PancakeSwap V2 Router
    "0x13f4ea83d0bd40e75c8222d548643674974568dd", // PancakeSwap SmartRouter V3
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14", // PancakeSwap V3 SwapRouter
    "0xb971ef87ede563556b2ed4b1c0b0019111dd85d2", // Uniswap SwapRouter02 (BSC)
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0xdc264714f68d84cf29bc605589405e78bdbe7c9f", // Uniswap UniversalRouter v2 (BSC)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0x89b8aa89fdd0507a99d334cbe3c808fafc7d850e", // Odos Router V2 (BSC)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", // Canonical WBNB (wrap/unwrap)
  ],
  // Polygon PoS (137)
  137: [
    "0xe592427a0aece92de3edee1f18e0157c05861564", // Uniswap V3 SwapRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0x1095692a6237d83c6a72f3f5efedb9a670c49223", // Uniswap UniversalRouter v2 (Polygon)
    "0xdc264714f68d84cf29bc605589405e78bdbe7c9f", // Uniswap UniversalRouter v2.1 (Polygon)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0x4e3288c9ca110bcc82bf38f09a7b425c095d92bf", // Odos Router V2 (Polygon)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0x1b02da8cb0d097eb8d57a175b88c7d8b47997506", // SushiSwap V2 Router
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xa5e0829caced8ffdd4de3c43696c57f7d7a678ff", // QuickSwap V2 Router
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270", // Canonical WPOL (wrap/unwrap)
  ],
  // Arbitrum One (42161)
  42161: [
    "0xe592427a0aece92de3edee1f18e0157c05861564", // Uniswap V3 SwapRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0xa51afafe0263b40edaef0df8781ea9aa03e381a3", // Uniswap UniversalRouter v2 (Arbitrum)
    "0x2d01411773c8c24805306e89a41f7855c3c4fe65", // Uniswap UniversalRouter v2.1 (Arbitrum)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0xa669e7a0d4b3e4fa48af2de86bd4cd7126be4e13", // Odos Router V2 (Arbitrum)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0x1b02da8cb0d097eb8d57a175b88c7d8b47997506", // SushiSwap V2 Router
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14", // PancakeSwap SmartRouter
    "0xc873fecbd354f5a56e00e710b90ef4201db2448d", // Camelot V2 Router
    "0x82af49447d8a07e3bd95bd0d56f35241523fbab1", // Canonical WETH (wrap/unwrap)
  ],
  // OP Mainnet (10)
  10: [
    "0xe592427a0aece92de3edee1f18e0157c05861564", // Uniswap V3 SwapRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x3fc91a3befa4db2b7fad6930eafed4a609d50453", // Uniswap UniversalRouter v1.2
    "0x851116d9223fabed8e56c0e6b8ad0c31d98b3507", // Uniswap UniversalRouter v2 (OP)
    "0xc09255d86db563cbc11c2fcf4a0c512e160111b4", // Uniswap UniversalRouter v2.1 (OP)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0xca423977156bb05b13a2ba3b76bc5419e2fe9680", // Odos Router V2 (OP)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0xa062da014b14a0887192518e32c8e3fcc178d384", // Velodrome V2 Router
    "0xf132bdb9573867cd72f2585c338b923f973eb817", // Velodrome Universal Router
    "0x4200000000000000000000000000000000000006", // Canonical WETH (wrap/unwrap)
  ],
  // Avalanche C-Chain (43114)
  43114: [
    "0xbb00ff08d01d300023c629e8ffcb425c095d92bf", // Uniswap SwapRouter02 (Avax)
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    "0x4d1e2145012d0ab3ed530c6b38967bfd762a0bab", // Uniswap UniversalRouter (Avax)
    "0x94b75331ae8d42c1b61065089b7d48fe14aa73b7", // Uniswap UniversalRouter v2 (Avax)
    "0x1111111254fb6c44bac0bed2854e76f90643097d", // 1inch AggregationRouterV5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch AggregationRouterV6
    "0xdef171fe48cf0115b1d80b88dc8eab59176fee57", // ParaSwap AugustusV5
    "0x6a000f20005980200259b80c5102003040001068", // ParaSwap AugustusV6
    "0x853e8798da3b06c05ebf44fc24cc005714ea988a", // Odos Router V2 (Avax)
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x ExchangeProxy
    ZEROX_ALLOWANCE_HOLDER, // 0x AllowanceHolder
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5", // KyberSwap MetaAggregationRouterV2
    "0x1b02da8cb0d097eb8d57a175b88c7d8b47997506", // SushiSwap V2 Router
    "0xac4c6e212a361c968f1725b4d055b47e63f80b75", // SushiSwap RouteProcessor4
    "0xf0d4c12a5768d806021f80a262b4d39d26c58b8d", // Curve Router NG
    "0x18556da1a980757d76a58abcf85d450fac273220", // TraderJoe LBRouter v2.2
    "0xb4315e873dbcf96fcd0acd844b0ea64a9bf53e3d", // TraderJoe LBRouter v2.1
    "0x60ae616a2155ee3d9a68541ba4544862310933d4", // TraderJoe V1 Router
    "0xe54ca86531e17ef3616d22ca28b0d458b6c89106", // Pangolin Router
    "0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7", // Canonical WAVAX (wrap/unwrap)
  ],
};

/** Canonical token approval spenders that a router leg may legitimately approve besides `s.callTo`. */
export const ALLOWED_SWAP_SPENDERS: readonly string[] = [
  CANONICAL_PERMIT2_ADDRESS,
  ZEROX_ALLOWANCE_HOLDER,
  PARASWAP_TOKEN_TRANSFER_PROXY,
];

/** Curated per-chain canonical Hop Protocol L1 Bridge & L2 AMM Wrapper contracts (`P2-8`). */
export const ALLOWED_HOP_BRIDGES: Readonly<Record<number, readonly string[]>> = {
  // Ethereum L1 Bridges
  1: [
    "0x3666f603cc164936c1b87e207f36beba4ac5f18a", // Hop L1 USDC Bridge
    "0xb8901acb165ed027e32754e0ffe830802919727f", // Hop L1 ETH Bridge
    "0x3e4a3a4796d16c0cd582c382691998f7c06420b6", // Hop L1 USDT Bridge
    "0x3d4cc8a61c7528fd86c55cfe061a78dcba48edd1", // Hop L1 DAI Bridge
    "0x22b1cbb8d98a01a3b71d034bb899775a76eb1cc2", // Hop L1 MATIC/POL Bridge
  ],
  // Base L2 AMM Wrappers / Bridges
  8453: [
    "0x7ac115536fe3a185100b2c4de4cb328bf3a58ba6", // Hop Base ETH AMM Wrapper
    "0xe22d2bedb3eca35e6397e0c6d62857094aa26f52", // Hop Base USDC Bridge
    "0x76b22b8c1079a44f1211d867d68b1eda76a635a7", // Hop Base USDT Wrapper
  ],
  // Arbitrum L2 AMM Wrappers / Bridges
  42161: [
    "0xe22d2bedb3eca35e6397e0c6d62857094aa26f52", // Hop Arbitrum USDC AMM Wrapper
    "0xa28cebab47f9d76ecdab7622956e2978bfadbc7a", // Hop Arbitrum USDC.e AMM Wrapper
    "0x33ceb27b39d2bb7d2e61f7564d3df29344020417", // Hop Arbitrum ETH AMM Wrapper
    "0xb5beaf3bc45fa237a5a03856799015bc2696e85c", // Hop Arbitrum ETH Bridge
    "0x76b22b8c1079a44f1211d867d68b1eda76a635a7", // Hop Arbitrum USDT AMM Wrapper
    "0x7d269d3e0d61a05a0ba976b7dbf8805bf844af3f", // Hop Arbitrum DAI AMM Wrapper
  ],
  // Optimism L2 AMM Wrappers / Bridges
  10: [
    "0x3c0ffa22f27f603f8a3be87a5828a944a75e29e2", // Hop Optimism USDC AMM Wrapper
    "0x86ca30bef97fb651b8d866d45503684b90cb3312", // Hop Optimism ETH AMM Wrapper
    "0xd36a4e30c82daeb9a47c3275d7b0f193d9d81b67", // Hop Optimism ETH Bridge
    "0x76b22b8c1079a44f1211d867d68b1eda76a635a7", // Hop Optimism USDT AMM Wrapper
    "0xf181ed90d6cfafa84bc134144cb7dae523312134", // Hop Optimism DAI AMM Wrapper
  ],
  // Polygon L2 AMM Wrappers / Bridges
  137: [
    "0x76b22b8c1079a44f1211d867d68b1eda76a635a7", // Hop Polygon USDC/USDT AMM Wrapper
    "0xc315239cfb05f1e130e7e28e603cea4c014c57f0", // Hop Polygon ETH AMM Wrapper
    "0x28529fec439cff6d7d1d5917e956dee62cd3be5c", // Hop Polygon DAI AMM Wrapper
    "0x884d1aa15f9957e1aeaa86a82a72e49bc2bfcbe3", // Hop Polygon MATIC/POL AMM Wrapper
  ],
};

export function isAllowedSwapRouter(chainId: number, addr: string): boolean {
  const list = ALLOWED_SWAP_ROUTERS[chainId];
  if (!list || !isAddress(addr)) return false;
  const lower = addr.trim().toLowerCase();
  if (lower === NATIVE_ZERO) return false;
  return list.includes(lower);
}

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

/** Scales `expectedToAmountMin` (dstDec) into srcDec using ceiling division on downscale. */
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

/** Scales a source-unit minimum amount into destination-token base units using floor division on downscale (never overstates guaranteed output). */
function scaleSrcMinToDstDecimalsFloor(
  srcAmount: bigint,
  srcDec: number,
  dstDec: number
): bigint {
  if (srcAmount <= 0n) return 0n;
  if (srcDec === dstDec) return srcAmount;
  if (dstDec > srcDec) {
    return srcAmount * 10n ** BigInt(dstDec - srcDec);
  }
  return srcAmount / 10n ** BigInt(srcDec - dstDec);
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
 * Formats a positive minimum-received base-unit amount so a non-zero value is NEVER truncated to
 * `"0"` (e.g., `1n` wei on an 18-decimal token renders as `<0.000001 WETH (1 raw)`).
 */
export function formatMinReceivedNonZero(
  raw: bigint,
  decimals: number,
  symbol: string,
  maxFrac = 6
): string {
  if (raw <= 0n) return `0 ${symbol}`;
  const formatted = formatTokenBalance(raw, decimals, maxFrac).trim();
  if (/^0(?:\.0*)?$/.test(formatted)) {
    const threshold =
      maxFrac > 0 ? `0.${"0".repeat(Math.max(0, maxFrac - 1))}1` : "1";
    return `<${threshold} ${symbol} (${raw.toString()} raw)`;
  }
  return `${formatted} ${symbol}`;
}

/**
 * Validates every `SwapData` leg for both same-chain swaps and bridge `hasSourceSwaps` (`P2-8`):
 * - `s.callTo` MUST be in `ALLOWED_SWAP_ROUTERS[sourceChainId]`
 * - `s.approveTo` MUST be `NATIVE_ZERO` (native-input legs only), `s.callTo`, or in `ALLOWED_SWAP_SPENDERS`
 * - `s.fromAmount > 0n`, first leg `<= expectedFromAmount`, sum of input legs === `expectedFromAmount`
 * - `s.callData` MUST be non-empty (`>= 4` bytes)
 * - `requiresDeposit` allowed ONLY for the user's input asset, and multi-leg paths MUST chain sequentially
 */
function validateSwapDataLegs(args: {
  swapList: any[];
  sourceChainId: number | undefined;
  expectedFromToken: string;
  expectedFinalReceivingAsset: string;
  expectedFromAmount: bigint;
  contextLabel: string;
}): void {
  const {
    swapList,
    sourceChainId,
    expectedFromToken,
    expectedFinalReceivingAsset,
    expectedFromAmount,
    contextLabel,
  } = args;

  if (!Array.isArray(swapList) || swapList.length === 0) {
    throw new Error(`${contextLabel} calldata contains empty swapData.`);
  }
  if (sourceChainId === undefined || !ALLOWED_SWAP_ROUTERS[sourceChainId]) {
    throw new Error(
      `Security block: unsupported or unknown source chainId (${String(sourceChainId)}) for ${contextLabel} router allowlist verification.`
    );
  }

  const firstSending = String(swapList[0]?.sendingAssetId ?? "").trim().toLowerCase();
  const lastReceiving = String(swapList[swapList.length - 1]?.receivingAssetId ?? "")
    .trim()
    .toLowerCase();

  if (firstSending !== expectedFromToken) {
    throw new Error(
      `Security block: ${contextLabel} sendingAssetId (${firstSending}) does not match selected input token (${expectedFromToken}).`
    );
  }
  if (lastReceiving !== expectedFinalReceivingAsset) {
    throw new Error(
      `Security block: ${contextLabel} receivingAssetId (${lastReceiving}) does not match expected output asset (${expectedFinalReceivingAsset}).`
    );
  }

  let totalFromAmt = 0n;
  for (let i = 0; i < swapList.length; i++) {
    const s = swapList[i];
    const callTo = String(s?.callTo ?? "").trim().toLowerCase();
    const approveTo = String(s?.approveTo ?? "").trim().toLowerCase();
    const sa = String(s?.sendingAssetId ?? "").trim().toLowerCase();
    const legAmt = BigInt(String(s?.fromAmount ?? "0"));
    const callData = typeof s?.callData === "string" ? s.callData.trim() : "";
    const prevRec =
      i > 0
        ? String(swapList[i - 1]?.receivingAssetId ?? "").trim().toLowerCase()
        : expectedFromToken;

    if (Boolean(s?.requiresDeposit) && sa !== expectedFromToken) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} sets requiresDeposit=true for non-input asset (${sa}).`
      );
    }
    if (i > 0 && sa !== expectedFromToken && sa !== prevRec) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} sendingAssetId (${sa}) is not chained from previous leg receivingAssetId (${prevRec}).`
      );
    }
    if (!isAllowedSwapRouter(sourceChainId, callTo)) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} callTo (${callTo || "missing"}) is not an allowlisted DEX router on chain ${sourceChainId}.`
      );
    }
    const approveAllowed =
      (approveTo === NATIVE_ZERO && sa === NATIVE_ZERO) ||
      approveTo === callTo ||
      ALLOWED_SWAP_SPENDERS.includes(approveTo);
    if (!approveAllowed) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} approveTo (${approveTo || "missing"}) is not allowed for sendingAssetId (${sa}) and callTo (${callTo}).`
      );
    }
    if (legAmt <= 0n) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} fromAmount must be positive.`
      );
    }
    if (i === 0 && legAmt > expectedFromAmount) {
      throw new Error(
        `Security block: ${contextLabel} first leg fromAmount (${legAmt.toString()}) exceeds requested input (${expectedFromAmount.toString()}).`
      );
    }
    if (!/^0x(?:[0-9a-fA-F]{2}){4,}$/.test(callData)) {
      throw new Error(
        `Security block: ${contextLabel} leg #${i} callData must be valid non-empty calldata (>= 4 bytes).`
      );
    }
    // F4: Restrict canonical wrapped-native `callTo` legs strictly to `deposit()` or `withdraw(uint256)`!
    const wrappedNative = WRAPPED_NATIVE_BY_CHAIN[sourceChainId]?.toLowerCase();
    if (wrappedNative && callTo === wrappedNative) {
      const sel = callData.slice(0, 10).toLowerCase();
      const rec = String(s?.receivingAssetId ?? "").trim().toLowerCase();
      const validWrap =
        sel === WETH_DEPOSIT_SELECTOR &&
        callData.length === 10 &&
        sa === NATIVE_ZERO &&
        rec === wrappedNative;
      const validUnwrap =
        sel === WETH_WITHDRAW_SELECTOR &&
        callData.length === 74 &&
        sa === wrappedNative &&
        rec === NATIVE_ZERO;
      if (!validWrap && !validUnwrap) {
        throw new Error(
          `Security block: ${contextLabel} leg #${i} targets wrapped native contract (${callTo}) with disallowed selector (${sel}) or asset pair.`
        );
      }
    }
    if (sa === expectedFromToken) {
      totalFromAmt += legAmt;
    }
  }

  if (totalFromAmt !== expectedFromAmount) {
    throw new Error(
      `Security block: ${contextLabel} fromAmount (${totalFromAmt.toString()}) does not match requested input amount (${expectedFromAmount.toString()}).`
    );
  }
}

/**
 * Decodes LI.FI Diamond calldata and cryptographically verifies recipient, sending/receiving tokens,
 * input amount, real net minimum output floor (`decodedMinOutBaseUnits`), destination chain,
 * allowlisted swap routers/spenders (`P2-8`), bridge facet invariants, and absence of destination calls.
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
  nowSec?: number;
}): {
  functionName: string;
  receiver: string;
  minAmount: bigint;
  decodedMinOutBaseUnits: bigint;
} {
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
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const sourceChainId = args.isSwap
    ? args.expectedFromChainId ?? args.expectedToChainId
    : args.expectedFromChainId;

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
        `Security block: swap calldata minAmount (${minAmount.toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    validateSwapDataLegs({
      swapList,
      sourceChainId,
      expectedFromToken,
      expectedFinalReceivingAsset: expectedToToken,
      expectedFromAmount: args.expectedFromAmount,
      contextLabel: "swap",
    });
    return { functionName: fn, receiver, minAmount, decodedMinOutBaseUnits: minAmount };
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
  const hasSourceSwap = fn.startsWith("swapAndStartBridge");
  // F2: bridgeData.hasSourceSwaps MUST strictly match the called facet selector!
  const bridgeHasSourceSwaps = Boolean(bridgeData.hasSourceSwaps);
  if (bridgeHasSourceSwaps !== hasSourceSwap) {
    throw new Error(
      `Security block: bridgeData.hasSourceSwaps (${String(bridgeHasSourceSwaps)}) does not match selector ${fn} (expected ${String(hasSourceSwap)}).`
    );
  }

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
    throw new Error(
      "Security block: unexpected destination contract call (hasDestinationCall=true) in bridge calldata."
    );
  }
  const srcTokenInfo = resolveCanonicalAssetInfo(sourceChainId, bridgeSendingAsset);
  const dstTokenInfo = resolveCanonicalAssetInfo(args.expectedToChainId, expectedToToken);
  const isSameFamily = Boolean(
    srcTokenInfo && dstTokenInfo && srcTokenInfo.family === dstTokenInfo.family
  );
  if (
    !isSameFamily &&
    sourceChainId !== undefined &&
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
  // F2: NEVER treat `bridgeSendingAsset === expectedToToken` as same-unit when `!isSameFamily`
  // or `NATIVE_ZERO` (e.g., Polygon POL `0x000...0` vs Ethereum ETH `0x000...0`)!
  if (isSameFamily && minAmount < expectedMinInSrcUnits) {
    throw new Error(
      `Security block: bridge calldata minAmount (${minAmount.toString()}) is below quoted minimum output in source units (${expectedMinInSrcUnits.toString()}).`
    );
  }
  if (hasSourceSwap) {
    const swapList = (decoded.args[1] as any[]) ?? [];
    validateSwapDataLegs({
      swapList,
      sourceChainId,
      expectedFromToken,
      expectedFinalReceivingAsset: bridgeSendingAsset,
      expectedFromAmount: args.expectedFromAmount,
      contextLabel: "bridge source-swap",
    });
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

  // Strictly validate EVERY supported facet-specific struct (`INTERCHAIN-001` B1 + `P2-8`)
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

  let decodedMinOutBaseUnits = 0n;

  if (fn.endsWith("ViaAcrossV3")) {
    const acrossReceiver = String(facetData.receiverAddress ?? "").trim().toLowerCase();
    const acrossRefund = String(facetData.refundAddress ?? "").trim().toLowerCase();
    const acrossReceivingAsset = String(facetData.receivingAssetId ?? "").trim().toLowerCase();
    const acrossOutput = BigInt(String(facetData.outputAmount ?? "0"));
    const exclusiveRelayer = String(facetData.exclusiveRelayer ?? NATIVE_ZERO).trim().toLowerCase();
    const fillDeadline = Number(facetData.fillDeadline ?? 0);
    const exclusivityDeadline = Number(facetData.exclusivityDeadline ?? 0);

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
    // P2-8: bound AcrossV3 fillDeadline (must be in the future and <= now + 7d) & exclusivityDeadline
    if (
      !Number.isSafeInteger(fillDeadline) ||
      fillDeadline <= nowSec ||
      fillDeadline > nowSec + ACROSS_MAX_FILL_DEADLINE_SEC
    ) {
      throw new Error(
        `Security block: AcrossV3 fillDeadline (${fillDeadline}) is expired or exceeds safe +7d window.`
      );
    }
    if (exclusiveRelayer !== NATIVE_ZERO) {
      if (!isAddress(exclusiveRelayer)) {
        throw new Error(`Security block: AcrossV3 invalid exclusiveRelayer (${exclusiveRelayer}).`);
      }
      if (
        !Number.isSafeInteger(exclusivityDeadline) ||
        exclusivityDeadline < 0 ||
        exclusivityDeadline > nowSec + ACROSS_MAX_EXCLUSIVITY_SEC ||
        exclusivityDeadline > fillDeadline
      ) {
        throw new Error(
          `Security block: AcrossV3 exclusivityDeadline (${exclusivityDeadline}) exceeds safe +1h window.`
        );
      }
    }
    if (hasSourceSwap) {
      // F2: Require canonical same-asset-family AND identical decimals for AcrossV3 source-swap!
      // On-chain AcrossFacetV3 computes `outputAmount = receivedAmount * outputAmountPercent / 1e18`
      // with NO decimal conversion, and `NATIVE_ZERO` differs in asset across chains (POL vs ETH)!
      const minInSrc = assertSameAssetFamily("AcrossV3");
      if (srcTokenInfo!.decimals !== dstTokenInfo!.decimals) {
        throw new Error(
          `Security block: AcrossV3 source-swap does not support cross-decimal bridged assets (source ${srcTokenInfo!.decimals} decimals vs destination ${dstTokenInfo!.decimals} decimals).`
        );
      }
      if (minAmount < minInSrc) {
        throw new Error(
          `Security block: AcrossV3 source-swap bridgeData.minAmount (${minAmount.toString()}) is below required minimum output (${minInSrc.toString()}).`
        );
      }
      const outPct = BigInt(String(facetData.outputAmountPercent ?? "0"));
      if (outPct <= 0n || outPct > ONE_E18 || outPct < MIN_ACROSS_OUTPUT_PERCENT) {
        throw new Error(
          `Security block: AcrossV3 outputAmountPercent (${outPct.toString()}) is outside safe [0.90e18, 1e18] range.`
        );
      }
      const scaledMinSrc = (minAmount * outPct) / ONE_E18;
      if (scaledMinSrc < minInSrc) {
        throw new Error(
          `Security block: AcrossV3 scaled minimum output (${scaledMinSrc.toString()}) is below required minimum output (${minInSrc.toString()}).`
        );
      }
      decodedMinOutBaseUnits = scaledMinSrc;
    } else {
      if (acrossOutput < args.expectedToAmountMin) {
        throw new Error(
          `Security block: AcrossV3 outputAmount (${acrossOutput.toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
        );
      }
      decodedMinOutBaseUnits = acrossOutput;
    }
    if (!isEmptyHexBytes(facetData.message)) {
      throw new Error("Security block: unexpected non-empty AcrossV3 destination message.");
    }
  } else if (fn.endsWith("ViaStargate")) {
    const sendParams = facetData.sendParams as Record<string, any> | undefined;
    const feeObj = facetData.fee as Record<string, any> | undefined;
    const refundAddr = String(facetData.refundAddress ?? "").trim().toLowerCase();
    const sgTo = String(sendParams?.to ?? "").trim().toLowerCase();
    const sgAmtLD = BigInt(String(sendParams?.amountLD ?? "0"));
    const sgMinOut = BigInt(String(sendParams?.minAmountLD ?? "0"));
    const sgDstEid = Number(sendParams?.dstEid ?? 0);
    const nativeFee = BigInt(String(feeObj?.nativeFee ?? "0"));
    const lzTokenFee = BigInt(String(feeObj?.lzTokenFee ?? "0"));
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
    if (sgAmtLD <= 0n) {
      throw new Error("Security block: Stargate sendParams.amountLD must be positive.");
    }
    if (sgAmtLD < sgMinOut) {
      throw new Error(
        `Security block: Stargate sendParams.amountLD (${sgAmtLD.toString()}) is below minAmountLD (${sgMinOut.toString()}).`
      );
    }
    if (nativeFee < 0n || nativeFee > MAX_BRIDGE_NATIVE_FEE_WEI) {
      throw new Error(
        `Security block: Stargate fee.nativeFee (${nativeFee.toString()}) exceeds safe ceiling (${MAX_BRIDGE_NATIVE_FEE_WEI.toString()}).`
      );
    }
    if (lzTokenFee !== 0n) {
      throw new Error(
        `Security block: unexpected non-zero Stargate fee.lzTokenFee (${lzTokenFee.toString()}).`
      );
    }
    if (sgMinOut < minInSrc) {
      throw new Error(
        `Security block: Stargate minAmountLD (${sgMinOut.toString()}) is below required minimum output (${minInSrc.toString()}).`
      );
    }
    if (!isEmptyHexBytes(sendParams.composeMsg)) {
      throw new Error("Security block: unexpected non-empty Stargate composeMsg.");
    }
    decodedMinOutBaseUnits = scaleSrcMinToDstDecimalsFloor(
      sgMinOut,
      srcTokenInfo!.decimals,
      dstTokenInfo!.decimals
    );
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
        `Security block: deBridge DLN minAmountOut (${dlnMinOut.toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    if (hasSourceSwap) {
      // F1: NEVER allow `swapAndStartBridgeTokensViaDeBridgeDln` with an unchecked `bridgeData.minAmount`!
      // Require same asset family so `bridgeData.minAmount >= expectedMinInSrcUnits` is strictly enforced.
      const minInSrc = assertSameAssetFamily("deBridge DLN");
      if (minAmount < minInSrc) {
        throw new Error(
          `Security block: deBridge DLN source-swap bridgeData.minAmount (${minAmount.toString()}) is below required minimum output in source units (${minInSrc.toString()}).`
        );
      }
      const srcMinDst = scaleSrcMinToDstDecimalsFloor(
        minAmount,
        srcTokenInfo!.decimals,
        dstTokenInfo!.decimals
      );
      decodedMinOutBaseUnits = dlnMinOut < srcMinDst ? dlnMinOut : srcMinDst;
    } else {
      decodedMinOutBaseUnits = dlnMinOut;
    }
  } else if (fn.endsWith("ViaHop")) {
    const minInSrc = assertSameAssetFamily("Hop");
    const hopBridge = String(facetData.hopBridge ?? "").trim().toLowerCase();
    const relayer = String(facetData.relayer ?? NATIVE_ZERO).trim().toLowerCase();
    const hopDestMin = BigInt(String(facetData.destinationAmountOutMin ?? "0"));
    const hopAmtMin = BigInt(String(facetData.amountOutMin ?? "0"));
    const hopDeadline = BigInt(String(facetData.deadline ?? "0"));
    const hopDestDeadline = BigInt(String(facetData.destinationDeadline ?? "0"));
    const bonderFee = BigInt(String(facetData.bonderFee ?? "0"));
    const relayerFee = BigInt(String(facetData.relayerFee ?? "0"));
    const hopNativeFee = BigInt(String(facetData.nativeFee ?? "0"));

    // F4: Bound Hop `deadline` and `destinationDeadline` (must be future and <= now + 7d when required/set)
    const nowBi = BigInt(nowSec);
    const maxHopDeadline = nowBi + BigInt(HOP_MAX_DEADLINE_SEC);
    if (hopDeadline === 0n && hopDestDeadline === 0n) {
      throw new Error("Security block: Hop deadline and destinationDeadline cannot both be zero.");
    }
    if (
      (sourceChainId !== undefined && sourceChainId !== 1 && hopDeadline === 0n) ||
      (hopDeadline !== 0n && (hopDeadline <= nowBi || hopDeadline > maxHopDeadline))
    ) {
      throw new Error(
        `Security block: Hop deadline (${hopDeadline.toString()}) is expired, missing on L2, or exceeds safe +7d window.`
      );
    }
    if (
      (args.expectedToChainId !== 1 && hopDestDeadline === 0n) ||
      (hopDestDeadline !== 0n && (hopDestDeadline <= nowBi || hopDestDeadline > maxHopDeadline))
    ) {
      throw new Error(
        `Security block: Hop destinationDeadline (${hopDestDeadline.toString()}) is expired, missing on L2 destination, or exceeds safe +7d window.`
      );
    }

    // P2-8: validate hopBridge against per-chain canonical Hop bridge allowlist & relayer address
    const allowedHops = sourceChainId !== undefined ? ALLOWED_HOP_BRIDGES[sourceChainId] : undefined;
    if (!allowedHops || !isAddress(hopBridge) || !allowedHops.includes(hopBridge)) {
      throw new Error(
        `Security block: Hop hopBridge (${hopBridge || "missing"}) is not an allowlisted Hop bridge contract on chain ${String(sourceChainId)}.`
      );
    }
    if (relayer === NATIVE_ZERO) {
      if (relayerFee !== 0n) {
        throw new Error("Security block: Hop relayerFee must be 0 when relayer is zero address.");
      }
    } else if (!isAddress(relayer)) {
      throw new Error(`Security block: Hop invalid relayer address (${relayer}).`);
    }
    if (hopNativeFee < 0n || hopNativeFee > MAX_BRIDGE_NATIVE_FEE_WEI) {
      throw new Error(
        `Security block: Hop nativeFee (${hopNativeFee.toString()}) exceeds safe ceiling.`
      );
    }
    if (hopDestMin < args.expectedToAmountMin) {
      throw new Error(
        `Security block: Hop destinationAmountOutMin (${hopDestMin.toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    if (hopAmtMin < minInSrc) {
      throw new Error(
        `Security block: Hop amountOutMin (${hopAmtMin.toString()}) is below required minimum output (${minInSrc.toString()}).`
      );
    }
    const maxFeeBudget = minAmount - minInSrc;
    if (bonderFee < 0n || relayerFee < 0n || bonderFee + relayerFee > maxFeeBudget) {
      throw new Error(
        `Security block: Hop fees (bonderFee=${bonderFee.toString()}, relayerFee=${relayerFee.toString()}) exceed allowed fee budget (${maxFeeBudget.toString()}).`
      );
    }
    const netAfterFeesDst = scaleSrcMinToDstDecimalsFloor(
      minAmount - bonderFee - relayerFee,
      srcTokenInfo!.decimals,
      dstTokenInfo!.decimals
    );
    const amtMinDst = scaleSrcMinToDstDecimalsFloor(
      hopAmtMin,
      srcTokenInfo!.decimals,
      dstTokenInfo!.decimals
    );
    decodedMinOutBaseUnits =
      hopDestMin < amtMinDst
        ? hopDestMin < netAfterFeesDst
          ? hopDestMin
          : netAfterFeesDst
        : amtMinDst < netAfterFeesDst
          ? amtMinDst
          : netAfterFeesDst;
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
    if (sourceChainId !== undefined) {
      const expectedSrcUsdc = CANONICAL_USDC_BY_CHAIN_ID[sourceChainId];
      if (!expectedSrcUsdc || bridgeSendingAsset !== expectedSrcUsdc) {
        throw new Error(
          `Security block: CCTP sendingAssetId (${bridgeSendingAsset}) is not canonical USDC on chain ${sourceChainId}.`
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
    if (maxFee < 0n || maxFee >= minAmount || minAmount - maxFee < args.expectedToAmountMin) {
      throw new Error(
        `Security block: CCTP net output (${(minAmount - maxFee).toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
      );
    }
    decodedMinOutBaseUnits = minAmount - maxFee;
  } else if (fn.endsWith("ViaCBridge")) {
    assertSameAssetFamily("cBridge");
    const maxSlippage = Number(facetData.maxSlippage ?? 0);
    const maxAllowedSlippage =
      args.expectedSlippagePct !== undefined && Number.isFinite(args.expectedSlippagePct)
        ? Math.min(100_000, Math.max(100, Math.ceil(args.expectedSlippagePct * 10_000)))
        : 50_000;
    if (!Number.isSafeInteger(maxSlippage) || maxSlippage < 0 || maxSlippage > maxAllowedSlippage) {
      throw new Error(
        `Security block: cBridge maxSlippage (${maxSlippage}) exceeds user slippage ceiling (${maxAllowedSlippage}).`
      );
    }
    const netSrc = (minAmount * BigInt(1_000_000 - maxSlippage)) / 1_000_000n;
    decodedMinOutBaseUnits = scaleSrcMinToDstDecimalsFloor(
      netSrc,
      srcTokenInfo!.decimals,
      dstTokenInfo!.decimals
    );
  } else {
    throw new Error(`Security block: bridge facet ${fn} cannot be statically verified.`);
  }

  if (decodedMinOutBaseUnits <= 0n || decodedMinOutBaseUnits < args.expectedToAmountMin) {
    throw new Error(
      `Security block: decoded calldata minimum output (${decodedMinOutBaseUnits.toString()}) is below required minimum output (${args.expectedToAmountMin.toString()}).`
    );
  }

  return { functionName: fn, receiver, minAmount, decodedMinOutBaseUnits };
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
  fetchedAtMs: number;
  /** Alias preserved for legacy callers. */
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
  /** Real net minimum output decoded directly from transaction calldata (destination token base units). */
  decodedMinOutBaseUnits: bigint;
  /** Independent oracle reference quote (NEVER derived from LI.FI). */
  independentQuote: IndependentQuoteResult;
  /** Computed required minimum output floor in destination token base units (`max(manualMin, slippageFloor)`). */
  requiredFloorBaseUnits: bigint | null;
  /** Slippage percentage bound to this quote (`0.1`..`10`). */
  slippagePct: number;
  slippageBps: number;
  /** User-supplied manual absolute minimum output in destination token base units (if any). */
  manualMinBaseUnits?: bigint;
  /** Price impact computed STRICTLY from independent reference vs quote (NEVER LI.FI USD fields). */
  independentPriceImpactPct?: number;
  requiresHighSlippageAck: boolean;
  requiresHighImpactAck: boolean;
  requiresNoOracleAck: boolean;
  /** Hard block reason when execution is disallowed (e.g. >10% impact or missing oracle without manual min). */
  hardBlockReason?: string;
  /** Deterministic SHA-256 digest binding all quote, calldata, floor, and account fields for acknowledgement integrity. */
  txFingerprint: string;
  estimatedDurationSec: number;
  approvalAddress?: `0x${string}`;
  gasUsd: string;
  feeUsd: string;
  /** Deprecated alias mirroring `independentPriceImpactPct` (never LI.FI USD). */
  priceImpactPct?: string;
  transactionRequest: {
    to: `0x${string}`;
    data: `0x${string}`;
    value: string;
    gasLimit?: string;
    chainId: number;
  };
}

export function computeQuoteTxFingerprint(params: {
  fromAddress: string;
  fromChainId: number;
  toChainId: number;
  fromTokenAddress: string;
  toTokenAddress: string;
  fromAmount: string;
  decodedMinOutBaseUnits: bigint;
  slippageBps: number;
  manualMinBaseUnits?: bigint;
  to: string;
  approvalAddress?: string;
  value: string;
  data: string;
}): string {
  const canonical = [
    "honeypot:swap-quote:v2",
    params.fromAddress.trim().toLowerCase(),
    String(params.fromChainId),
    String(params.toChainId),
    params.fromTokenAddress.trim().toLowerCase(),
    params.toTokenAddress.trim().toLowerCase(),
    params.fromAmount,
    params.decodedMinOutBaseUnits.toString(),
    String(params.slippageBps),
    (params.manualMinBaseUnits ?? 0n).toString(),
    params.to.trim().toLowerCase(),
    (params.approvalAddress ?? "").trim().toLowerCase(),
    params.value,
    params.data.trim().toLowerCase(),
  ].join("|");
  return bytesToHex(sha256(new TextEncoder().encode(canonical)));
}

export async function fetchSwapOrBridgeQuote(params: {
  fromNetwork: NetworkConfig;
  toNetwork: NetworkConfig;
  fromToken: TokenConfig;
  toToken: TokenConfig;
  fromAmountRaw: bigint;
  fromAddress: `0x${string}`;
  slippagePct: number; // 0.1..10 (default 0.5)
  manualMinBaseUnits?: bigint;
  /** Optional pre-fetched independent quote (primarily for deterministic testing). */
  independentQuoteOverride?: IndependentQuoteResult;
  /**
   * When `true` and independent reference is unavailable without a manual minimum, returns a
   * hard-blocked preview quote (`hardBlockReason` set) so UI can prompt for manual minimum instead
   * of throwing on quote fetch. Signing remains strictly hard-blocked until resolved!
   */
  allowUnavailablePreview?: boolean;
  nowMs?: number;
}): Promise<SwapBridgeQuote> {
  if (
    !Number.isFinite(params.slippagePct) ||
    params.slippagePct < SWAP_SLIPPAGE_MIN_PCT ||
    params.slippagePct > SWAP_SLIPPAGE_HARD_MAX_PCT
  ) {
    throw new Error(
      `Slippage must be between ${SWAP_SLIPPAGE_MIN_PCT}% and ${SWAP_SLIPPAGE_HARD_MAX_PCT}%.`
    );
  }
  const slippageBps = Math.round(params.slippagePct * 100);
  const manualMin =
    typeof params.manualMinBaseUnits === "bigint" && params.manualMinBaseUnits > 0n
      ? params.manualMinBaseUnits
      : undefined;

  const fromTokenAddr =
    params.fromToken.kind === "native" ? NATIVE_ZERO : params.fromToken.address;
  const toTokenAddr = params.toToken.kind === "native" ? NATIVE_ZERO : params.toToken.address;

  const [res, independentQuote] = await Promise.all([
    fetch("/api/swap/quote", {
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
    }),
    params.independentQuoteOverride
      ? Promise.resolve(params.independentQuoteOverride)
      : fetchIndependentReferenceQuote({
          fromNetwork: params.fromNetwork,
          toNetwork: params.toNetwork,
          fromToken: params.fromToken,
          toToken: params.toToken,
          fromAmountRaw: params.fromAmountRaw,
          nowMs: params.nowMs,
        }),
  ]);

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
  if (!/^\d+$/.test(returnedFromAmount) || BigInt(returnedFromAmount) !== params.fromAmountRaw) {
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
  const rawApproval =
    typeof est.approvalAddress === "string" ? est.approvalAddress.trim() : undefined;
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

  // H1 / P1-4: NEVER fall back from missing `estimate.toAmountMin` to `est.toAmount`!
  if (
    est.toAmountMin === undefined ||
    est.toAmountMin === null ||
    String(est.toAmountMin).trim() === ""
  ) {
    throw new Error(
      "Security block: aggregator quote is missing required estimate.toAmountMin (fallback to toAmount disallowed)."
    );
  }
  const toAmountMinStr = String(est.toAmountMin).trim();
  if (!/^\d+$/.test(toAmountMinStr) || BigInt(toAmountMinStr) <= 0n) {
    throw new Error("Aggregator quote returned zero or invalid minimum output (toAmountMin).");
  }
  const toAmountStr = String(est.toAmount ?? "0").trim();
  if (!/^\d+$/.test(toAmountStr) || BigInt(toAmountStr) <= 0n) {
    throw new Error("Aggregator quote returned zero or invalid output amount (toAmount).");
  }
  const actionTo =
    typeof data.action?.toAddress === "string" ? data.action.toAddress.trim().toLowerCase() : "";
  if (!actionTo || actionTo !== params.fromAddress.trim().toLowerCase()) {
    throw new Error(
      `Security block: aggregator quote action.toAddress (${actionTo || "missing"}) does not match user address (${params.fromAddress.toLowerCase()}).`
    );
  }

  let txValue: bigint;
  try {
    const rawVal = txReq.value === undefined || txReq.value === null || txReq.value === "" || txReq.value === "0x"
      ? "0x0"
      : String(txReq.value);
    txValue = BigInt(rawVal);
  } catch {
    throw new Error("Aggregator quote returned malformed transaction value.");
  }
  if (txValue < 0n) {
    throw new Error("Security block: transaction value cannot be negative.");
  }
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
    if (
      !isSwap &&
      (txValue < params.fromAmountRaw || txValue > params.fromAmountRaw + MAX_BRIDGE_NATIVE_FEE_WEI)
    ) {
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

  // H1 / P1-4: Compute independent required minimum output floor (NEVER using LI.FI toAmount!)
  const requiredFloor = computeRequiredMinOutput({
    independentExpectedOut: independentQuote.available ? independentQuote.expectedOutBaseUnits : null,
    userSlippageBps: slippageBps,
    manualMinBaseUnits: manualMin,
  });

  if (requiredFloor === null && !params.allowUnavailablePreview) {
    throw new Error(
      "Security block: no independent reference price is available for this token pair. Enter a positive Manual Minimum Output and acknowledge the risk to proceed."
    );
  }

  // Decode & verify LI.FI Diamond calldata against `requiredFloor` (or `1n` strictly for blocked preview)
  const fetchedAtMs = params.nowMs ?? Date.now();
  const decodedCall = validateLifiDiamondCalldata({
    data: txData as `0x${string}`,
    isSwap,
    expectedFromAddress: params.fromAddress,
    expectedFromTokenAddr: fromTokenAddr,
    expectedToTokenAddr: toTokenAddr,
    expectedFromAmount: params.fromAmountRaw,
    expectedToAmountMin: requiredFloor ?? 1n,
    expectedToChainId: params.toNetwork.chainId,
    expectedFromChainId: params.fromNetwork.chainId,
    expectedSlippagePct: params.slippagePct,
    nowSec: Math.floor(fetchedAtMs / 1000),
  });

  if (decodedCall.decodedMinOutBaseUnits <= 0n) {
    throw new Error(
      "Security block: decoded calldata minimum output is zero (refusing zero-minimum swap/bridge)."
    );
  }

  let independentPriceImpactPct: number | undefined;
  let hardBlockReason: string | undefined;

  if (independentQuote.available && independentQuote.expectedOutBaseUnits !== null) {
    const slippageFloor = computeSlippageFloor(
      independentQuote.expectedOutBaseUnits,
      slippageBps
    );
    if (decodedCall.decodedMinOutBaseUnits < requiredFloor!) {
      throw new Error(
        `Security block (H1): calldata minimum output (${decodedCall.decodedMinOutBaseUnits.toString()} raw) is below independent slippage floor (${slippageFloor.toString()} raw).`
      );
    }
    const quoteImpact = computeIndependentPriceImpactPct(
      independentQuote.expectedOutBaseUnits,
      BigInt(toAmountStr)
    );
    independentPriceImpactPct = quoteImpact;
    if (quoteImpact > SWAP_IMPACT_HARD_BLOCK_PCT) {
      throw new Error(
        `Security block (H1): independent price impact is ${quoteImpact.toFixed(2)}% (exceeds hard maximum ${SWAP_IMPACT_HARD_BLOCK_PCT}%). Refusing quote.`
      );
    }
  } else {
    if (!manualMin || manualMin <= 0n) {
      hardBlockReason =
        independentQuote.unavailableReason ||
        "Independent reference quote is unavailable. Enter a positive Manual Minimum Output and acknowledge the risk to continue.";
    } else if (decodedCall.decodedMinOutBaseUnits < manualMin) {
      throw new Error(
        `Security block (H1): calldata minimum output (${decodedCall.decodedMinOutBaseUnits.toString()} raw) is below your manual minimum (${manualMin.toString()} raw).`
      );
    }
  }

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

  const txValueStr = txReq.value ?? "0x0";
  const txFingerprint = computeQuoteTxFingerprint({
    fromAddress: params.fromAddress,
    fromChainId: params.fromNetwork.chainId,
    toChainId: params.toNetwork.chainId,
    fromTokenAddress: fromTokenAddr,
    toTokenAddress: toTokenAddr,
    fromAmount: returnedFromAmount,
    decodedMinOutBaseUnits: decodedCall.decodedMinOutBaseUnits,
    slippageBps,
    manualMinBaseUnits: manualMin,
    to: routerTo,
    approvalAddress: rawApproval,
    value: txValueStr,
    data: txData,
  });

  const requiresHighSlippageAck = params.slippagePct > SWAP_SLIPPAGE_NORMAL_MAX_PCT;
  const requiresHighImpactAck =
    independentPriceImpactPct !== undefined && independentPriceImpactPct > SWAP_IMPACT_WARN_PCT;
  const requiresNoOracleAck = !independentQuote.available;

  return {
    id: data.id ?? `${fetchedAtMs}`,
    fetchedAtMs,
    fetchedAt: fetchedAtMs,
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
    decodedMinOutBaseUnits: decodedCall.decodedMinOutBaseUnits,
    independentQuote,
    requiredFloorBaseUnits: requiredFloor,
    slippagePct: params.slippagePct,
    slippageBps,
    manualMinBaseUnits: manualMin,
    independentPriceImpactPct,
    requiresHighSlippageAck,
    requiresHighImpactAck,
    requiresNoOracleAck,
    hardBlockReason,
    txFingerprint,
    estimatedDurationSec: Number(est.executionDuration ?? 30),
    approvalAddress: rawApproval as `0x${string}` | undefined,
    gasUsd,
    feeUsd,
    priceImpactPct:
      independentPriceImpactPct !== undefined ? independentPriceImpactPct.toFixed(2) : undefined,
    transactionRequest: {
      to: routerTo as `0x${string}`,
      data: txData as `0x${string}`,
      value: txValueStr,
      gasLimit: validatedGasLimit,
      chainId: txChainId,
    },
  };
}

/**
 * Full pre-sign revalidation invoked immediately BEFORE ERC-20 approval AND AGAIN immediately
 * BEFORE swap/bridge signing (`H1` / `P1-4` + `P2-8`). Throws on any expired TTL, parameter drift,
 * fingerprint mismatch, unacknowledged risk, calldata mismatch, or floor breach.
 */
export function revalidateQuoteBeforeSigning(args: {
  quote: SwapBridgeQuote;
  activeEvmAddress: string;
  fromChainId: number;
  toChainId: number;
  fromTokenAddr: string;
  toTokenAddr: string;
  fromAmountRaw: bigint;
  slippagePct: number;
  manualMinBaseUnits?: bigint;
  acknowledgedFingerprint?: string | null;
  highSlippageAck?: boolean;
  highImpactAck?: boolean;
  noOracleAck?: boolean;
  nowMs?: number;
}): { decodedMinOutBaseUnits: bigint; requiredFloorBaseUnits: bigint } {
  const { quote } = args;
  const nowMs = args.nowMs ?? Date.now();
  const ageMs = nowMs - quote.fetchedAtMs;
  if (ageMs > SWAP_QUOTE_TTL_MS || ageMs < -30_000) {
    throw new Error("Quote expired (>60s old). Refresh the quote before signing.");
  }

  if (quote.fromAddress.toLowerCase() !== args.activeEvmAddress.trim().toLowerCase()) {
    throw new Error("Active account changed since quote was fetched. Please refresh quote.");
  }
  if (quote.fromChainId !== args.fromChainId || quote.toChainId !== args.toChainId) {
    throw new Error(
      "Selected source/destination network changed since quote was fetched. Please refresh quote."
    );
  }
  if (
    quote.fromTokenAddress !== args.fromTokenAddr.trim().toLowerCase() ||
    quote.toTokenAddress !== args.toTokenAddr.trim().toLowerCase()
  ) {
    throw new Error("Selected token pair changed since quote was fetched. Please refresh quote.");
  }
  if (BigInt(quote.fromAmount) !== args.fromAmountRaw) {
    throw new Error("Quote input amount no longer matches form amount. Please refresh quote.");
  }
  const slippageBps = Math.round(args.slippagePct * 100);
  if (quote.slippageBps !== slippageBps) {
    throw new Error("Slippage tolerance changed since quote was fetched. Please refresh quote.");
  }
  if (
    !Number.isFinite(args.slippagePct) ||
    args.slippagePct < SWAP_SLIPPAGE_MIN_PCT ||
    args.slippagePct > SWAP_SLIPPAGE_HARD_MAX_PCT
  ) {
    throw new Error(
      `Slippage (${args.slippagePct}%) is outside allowed [${SWAP_SLIPPAGE_MIN_PCT}%, ${SWAP_SLIPPAGE_HARD_MAX_PCT}%] bounds.`
    );
  }

  const manualMin =
    typeof args.manualMinBaseUnits === "bigint" && args.manualMinBaseUnits > 0n
      ? args.manualMinBaseUnits
      : undefined;

  // F4: Ensure manualMinBaseUnits has not changed since the quote/fingerprint was fetched
  if ((quote.manualMinBaseUnits ?? 0n) !== (manualMin ?? 0n)) {
    throw new Error(
      "Manual Minimum Output changed since quote was fetched. Please refresh quote."
    );
  }

  if (quote.transactionRequest.chainId !== args.fromChainId) {
    throw new Error("Quote chainId does not match the selected source network.");
  }
  if (!isAllowedLifiRouter(args.fromChainId, quote.transactionRequest.to)) {
    throw new Error("Quote router address is not in Honeypot's audited LI.FI router allowlist.");
  }
  if (quote.approvalAddress && !isAllowedLifiRouter(args.fromChainId, quote.approvalAddress)) {
    throw new Error("Quote approval spender is not in Honeypot's audited LI.FI router allowlist.");
  }

  // Recompute required floor strictly from independent reference + manualMin
  const requiredFloor = computeRequiredMinOutput({
    independentExpectedOut: quote.independentQuote.available
      ? quote.independentQuote.expectedOutBaseUnits
      : null,
    userSlippageBps: slippageBps,
    manualMinBaseUnits: manualMin,
  });

  if (requiredFloor === null || requiredFloor <= 0n) {
    throw new Error(
      "Security block: no independent reference quote is available and no positive Manual Minimum Output was entered."
    );
  }

  // Re-run full calldata verification & floor enforcement!
  const isSwap = args.fromChainId === args.toChainId;
  const decoded = validateLifiDiamondCalldata({
    data: quote.transactionRequest.data,
    isSwap,
    expectedFromAddress: args.activeEvmAddress,
    expectedFromTokenAddr: args.fromTokenAddr,
    expectedToTokenAddr: args.toTokenAddr,
    expectedFromAmount: args.fromAmountRaw,
    expectedToAmountMin: requiredFloor,
    expectedToChainId: args.toChainId,
    expectedFromChainId: args.fromChainId,
    expectedSlippagePct: args.slippagePct,
    nowSec: Math.floor(nowMs / 1000),
  });

  if (decoded.decodedMinOutBaseUnits <= 0n || decoded.decodedMinOutBaseUnits < requiredFloor) {
    throw new Error(
      `Security block (H1): decoded calldata minimum (${decoded.decodedMinOutBaseUnits.toString()}) is below required floor (${requiredFloor.toString()}).`
    );
  }

  // Re-check independent price impact ceiling
  if (quote.independentQuote.available && quote.independentQuote.expectedOutBaseUnits !== null) {
    const impact = computeIndependentPriceImpactPct(
      quote.independentQuote.expectedOutBaseUnits,
      BigInt(quote.toAmount)
    );
    if (impact > SWAP_IMPACT_HARD_BLOCK_PCT) {
      throw new Error(
        `Security block (H1): independent price impact (${impact.toFixed(2)}%) exceeds hard maximum (${SWAP_IMPACT_HARD_BLOCK_PCT}%).`
      );
    }
    if (impact > SWAP_IMPACT_WARN_PCT && !args.highImpactAck) {
      throw new Error(
        `High independent price impact (${impact.toFixed(2)}% > ${SWAP_IMPACT_WARN_PCT}%). Check the risk acknowledgement box before signing.`
      );
    }
  } else {
    if (!manualMin || manualMin <= 0n) {
      throw new Error(
        "Security block: independent quote unavailable — enter a positive Manual Minimum Output."
      );
    }
    if (!args.noOracleAck) {
      throw new Error(
        "Independent quote unavailable — check the unverified-price risk acknowledgement box before signing."
      );
    }
  }

  if (args.slippagePct > SWAP_SLIPPAGE_NORMAL_MAX_PCT && !args.highSlippageAck) {
    throw new Error(
      `High slippage (${args.slippagePct}% > ${SWAP_SLIPPAGE_NORMAL_MAX_PCT}%). Check the separate high-slippage acknowledgement box before signing.`
    );
  }

  // Verify deterministic transaction digest matches acknowledged fingerprint (when any ack was needed)
  const expectedFp = computeQuoteTxFingerprint({
    fromAddress: args.activeEvmAddress,
    fromChainId: args.fromChainId,
    toChainId: args.toChainId,
    fromTokenAddress: args.fromTokenAddr,
    toTokenAddress: args.toTokenAddr,
    fromAmount: quote.fromAmount,
    decodedMinOutBaseUnits: decoded.decodedMinOutBaseUnits,
    slippageBps,
    manualMinBaseUnits: manualMin,
    to: quote.transactionRequest.to,
    approvalAddress: quote.approvalAddress,
    value: quote.transactionRequest.value,
    data: quote.transactionRequest.data,
  });
  if (expectedFp !== quote.txFingerprint) {
    throw new Error("Security block: quote calldata or parameters changed unexpectedly. Refresh quote.");
  }
  const anyAckRequired =
    args.slippagePct > SWAP_SLIPPAGE_NORMAL_MAX_PCT ||
    quote.requiresHighImpactAck ||
    !quote.independentQuote.available;
  if (anyAckRequired && args.acknowledgedFingerprint !== expectedFp) {
    throw new Error(
      "Risk acknowledgement is not bound to this exact transaction digest. Please re-check the confirmation box."
    );
  }

  return {
    decodedMinOutBaseUnits: decoded.decodedMinOutBaseUnits,
    requiredFloorBaseUnits: requiredFloor,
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
