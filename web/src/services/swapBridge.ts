/**
 * Honeypot — MetaMask-Style DEX Swap & Cross-Chain Bridge Aggregator Client
 *
 * Uses live LI.FI aggregation (same mechanics as MetaMask Swaps & MetaMask Bridge:
 * quotes best DEX/bridge route across Uniswap, 1inch, ParaSwap, Odos, Across, Stargate,
 * Hop, CCTP, Synapse; checks ERC-20 allowance; builds approval tx if needed; signs & broadcasts
 * locally using the user's self-custodial key).
 */

import { NATIVE_ZERO, type TokenConfig } from "./tokens";
import type { NetworkConfig } from "./networks";

export interface SwapBridgeQuote {
  id: string;
  tool: string;
  toolName: string;
  toolLogo?: string;
  type: "swap" | "bridge";
  fromChainId: number;
  toChainId: number;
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
  const gasUsd = (est.gasCosts ?? [])
    .reduce((acc: number, g: any) => acc + Number(g.amountUSD || 0), 0)
    .toFixed(2);
  const feeUsd = (est.feeCosts ?? [])
    .reduce((acc: number, f: any) => acc + Number(f.amountUSD || 0), 0)
    .toFixed(2);

  return {
    id: data.id ?? `${Date.now()}`,
    tool: data.tool ?? "aggregator",
    toolName: data.toolDetails?.name ?? data.tool ?? "DEX Aggregator",
    toolLogo: data.toolDetails?.logoURI,
    type: params.fromNetwork.chainId === params.toNetwork.chainId ? "swap" : "bridge",
    fromChainId: params.fromNetwork.chainId,
    toChainId: params.toNetwork.chainId,
    fromTokenSymbol: params.fromToken.symbol,
    fromTokenDecimals: params.fromToken.decimals,
    toTokenSymbol: params.toToken.symbol,
    toTokenDecimals: params.toToken.decimals,
    fromAmount: est.fromAmount ?? params.fromAmountRaw.toString(),
    toAmount: est.toAmount ?? "0",
    toAmountMin: est.toAmountMin ?? est.toAmount ?? "0",
    estimatedDurationSec: Number(est.executionDuration ?? 30),
    approvalAddress: est.approvalAddress as `0x${string}` | undefined,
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
      to: data.transactionRequest.to,
      data: data.transactionRequest.data,
      value: data.transactionRequest.value ?? "0x0",
      gasLimit: data.transactionRequest.gasLimit,
      chainId: Number(data.transactionRequest.chainId ?? params.fromNetwork.chainId),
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
