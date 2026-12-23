/**
 * Honeypot — MetaMask-Style DEX Swap & Cross-Chain Bridge Aggregator Client
 *
 * Uses live LI.FI aggregation (same mechanics as MetaMask Swaps & MetaMask Bridge:
 * quotes best DEX/bridge route across Uniswap, 1inch, ParaSwap, Odos, Across, Stargate,
 * Hop, CCTP, Synapse; checks ERC-20 allowance; builds approval tx if needed; signs & broadcasts
 * locally using the user's self-custodial key).
 */

import { isAddress } from "viem";
import { NATIVE_ZERO, type TokenConfig } from "./tokens";
import type { NetworkConfig } from "./networks";

const MAX_BRIDGE_NATIVE_FEE_WEI = 100_000_000_000_000_000n; // 0.1 native token ceiling for ERC-20 bridge messaging fees

export interface SwapBridgeQuote {
  id: string;
  fetchedAt: number;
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
  const rawApproval = typeof est.approvalAddress === "string" ? est.approvalAddress.trim() : undefined;
  if (rawApproval !== undefined) {
    if (!isAddress(rawApproval) || rawApproval.toLowerCase() === NATIVE_ZERO) {
      throw new Error("Aggregator returned an invalid or zero ERC-20 approval spender address.");
    }
  }
  const txValue = BigInt(txReq.value ?? "0x0");
  const isSwap = params.fromNetwork.chainId === params.toNetwork.chainId;
  if (params.fromToken.kind === "erc20") {
    if (isSwap && txValue > 0n) {
      throw new Error("Unexpected non-zero native value on an ERC-20 swap transaction.");
    }
    if (!isSwap && txValue > MAX_BRIDGE_NATIVE_FEE_WEI) {
      throw new Error("Bridge transaction native fee exceeds safety bound (0.1 native).");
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

  return {
    id: data.id ?? `${Date.now()}`,
    fetchedAt: Date.now(),
    tool: data.tool ?? "aggregator",
    toolName: data.toolDetails?.name ?? data.tool ?? "DEX Aggregator",
    toolLogo: data.toolDetails?.logoURI,
    type: isSwap ? "swap" : "bridge",
    fromChainId: params.fromNetwork.chainId,
    toChainId: params.toNetwork.chainId,
    fromTokenSymbol: params.fromToken.symbol,
    fromTokenDecimals: params.fromToken.decimals,
    toTokenSymbol: params.toToken.symbol,
    toTokenDecimals: params.toToken.decimals,
    fromAmount: returnedFromAmount,
    toAmount: est.toAmount ?? "0",
    toAmountMin: est.toAmountMin ?? est.toAmount ?? "0",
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
      data: txReq.data,
      value: txReq.value ?? "0x0",
      gasLimit: txReq.gasLimit,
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
