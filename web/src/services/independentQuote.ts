/**
 * Honeypot — Independent Reference Quote Engine for Swaps & Cross-Chain Bridges (`H1` / `P1-4`)
 *
 * Computes an independent expected output and exact integer minimum output floor WITHOUT EVER
 * trusting LI.FI's `toAmount`, `toAmountMin`, `fromAmountUSD`, or `toAmountUSD` fields!
 *
 * Oracle hierarchy:
 * 1. On-chain Chainlink `AggregatorV3.latestRoundData()` via `/api/rpc` batch `eth_call`
 *    (validates `answer > 0`, fresh `updatedAt`, and `answeredInRound >= roundId`).
 * 2. DefiLlama spot prices via `/api/prices` (`coingecko:<id>` and `<chain>:0x<addr>` fallback).
 * 3. Optional on-chain Uniswap V3 `QuoterV2` fallback for same-chain custom ERC-20 pairs when
 *    both Chainlink and DefiLlama lack coverage.
 */

import { encodeFunctionData, parseAbi } from "viem";
import type { NetworkConfig } from "./networks";
import { evmRpcBatchCall, fetchSpotUsdPrices } from "./rpc";
import { NATIVE_ZERO, type TokenConfig } from "./tokens";

const ONE_E18 = 1_000_000_000_000_000_000n;
const LATEST_ROUND_DATA_SELECTOR = "0xfeaf968c" as const;

export interface ChainlinkFeedConfig {
  feed: `0x${string}`;
  decimals: number;
  maxStalenessSec: number;
  label: string;
}

/**
 * Pinned on-chain Chainlink `AggregatorV3` USD price feeds across all 7 swap mainnets.
 * Keys: chainId -> lowercase token address (`NATIVE_ZERO` for native coin).
 */
export const CHAINLINK_USD_FEEDS: Readonly<
  Record<number, Readonly<Record<string, ChainlinkFeedConfig>>>
> = {
  // Ethereum Mainnet (1)
  1: {
    [NATIVE_ZERO]: { feed: "0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": { feed: "0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": { feed: "0x8fffffd4afb6115b954bd326cbe7b4ba576818f6", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0xdac17f958d2ee523a2206206994597c13d831ec7": { feed: "0x3e7d1eab13ad0104d2750b8863b489d65364e32d", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
    "0x6b175474e89094c44da98b954eedeac495271d0f": { feed: "0xaed0c38402a5d19df6e4c03f4e2dced6e29c1ee9", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
    "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": { feed: "0xf4030086522a5beea4988f8ca5b36dbc97bee88c", decimals: 8, maxStalenessSec: 7_200, label: "BTC/USD" },
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { feed: "0xf4030086522a5beea4988f8ca5b36dbc97bee88c", decimals: 8, maxStalenessSec: 7_200, label: "BTC/USD" },
    "0x455e53cbb86018ac2b8092fdcd39d8444affc3f6": { feed: "0x7bac85a8a13a4bcd8abb3eb7d6b4d632c5a57676", decimals: 8, maxStalenessSec: 90_000, label: "POL/USD" },
  },
  // Base Mainnet (8453)
  8453: {
    [NATIVE_ZERO]: { feed: "0x71041dddad3595f9ced3dccfbe3d1f4b0a16bb70", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x4200000000000000000000000000000000000006": { feed: "0x71041dddad3595f9ced3dccfbe3d1f4b0a16bb70", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": { feed: "0x7e860098f58bbfc8648a4311b374b1d669a2bc6b", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0x50c5725949a6f0c72e6c4a641f24049a917db0cb": { feed: "0x591e79239a7d679378ec8c847e5038150364c78f", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": { feed: "0x07da0e54543a844a80abe69c8a12f22b3aa59f9d", decimals: 8, maxStalenessSec: 7_200, label: "cbBTC/USD" },
  },
  // BNB Smart Chain (56)
  56: {
    [NATIVE_ZERO]: { feed: "0x0567f2323251f0aab15c8dfb1967e4e8a7d42aee", decimals: 8, maxStalenessSec: 7_200, label: "BNB/USD" },
    "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c": { feed: "0x0567f2323251f0aab15c8dfb1967e4e8a7d42aee", decimals: 8, maxStalenessSec: 7_200, label: "BNB/USD" },
    "0x2170ed0880ac9a755fd29b2688956bd959f933f8": { feed: "0x9ef1b8c0e4f7dc8bf5719ea496883dc6401d5b2e", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": { feed: "0x51597f405303c4377e36123cbc172b13269ea163", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0x55d398326f99059ff775485246999027b3197955": { feed: "0xb97ad0e74fa7d920791e90258a6e2085088b4320", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
    "0x1af3f329e8be154074d8769d1ffa4ee058b1dbc3": { feed: "0x132d3c0b1d2cea0bc552588063bd4210fdfdf917", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
  },
  // Polygon PoS (137)
  137: {
    [NATIVE_ZERO]: { feed: "0xab594600376ec9fd91f8e885dadf0ce036862de0", decimals: 8, maxStalenessSec: 7_200, label: "POL/USD" },
    "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270": { feed: "0xab594600376ec9fd91f8e885dadf0ce036862de0", decimals: 8, maxStalenessSec: 7_200, label: "POL/USD" },
    "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619": { feed: "0xf9680d99d6c9589e2a93a78a04a279e509205945", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": { feed: "0xfe4a8cc5b5b2366c1b58bea3858e81843581b2f7", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0xc2132d05d31c914a87c6611c10748aeb04b58e8f": { feed: "0x0a6513e40db6eb1b165753ad52e80663aea50545", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
    "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063": { feed: "0x4746dec9e833a82ec7c2c1356372ccf2cfcd2f3d", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
    "0x1bfd67037b42cf73acf2047067bd4f2c47d9bfd6": { feed: "0xc907e116054ad103354f2d350fd2514433d57f6f", decimals: 8, maxStalenessSec: 7_200, label: "BTC/USD" },
  },
  // Arbitrum One (42161)
  42161: {
    [NATIVE_ZERO]: { feed: "0x639fe6ab55c921f74e7fac1ee960c0b6293ba612", decimals: 8, maxStalenessSec: 90_000, label: "ETH/USD" },
    "0x82af49447d8a07e3bd95bd0d56f35241523fbab1": { feed: "0x639fe6ab55c921f74e7fac1ee960c0b6293ba612", decimals: 8, maxStalenessSec: 90_000, label: "ETH/USD" },
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831": { feed: "0x50834f3163758fcc1df9973b6e91f0f0f0434ad3", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9": { feed: "0x3f3f5df88dc9f13eac63df89ec16ef6e7e25dde7", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
    "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { feed: "0xc5c8e77b397e531b8ec06bfb0048328b30e9ecfb", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
    "0x2f2a2543b76a4166549f7aaab2e75bef0aefc5b0": { feed: "0xd0c7101eacbb49f3decccc166d238410d6d46d57", decimals: 8, maxStalenessSec: 90_000, label: "WBTC/USD" },
    "0x912ce59144191c1204e64559fe8253a0e49e6548": { feed: "0xb2a824043730fe05f3da2efafa1cbbe83fa548d6", decimals: 8, maxStalenessSec: 90_000, label: "ARB/USD" },
  },
  // OP Mainnet (10)
  10: {
    [NATIVE_ZERO]: { feed: "0x13e3ee699d1909e989722e753853ae30317c08c5", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x4200000000000000000000000000000000000006": { feed: "0x13e3ee699d1909e989722e753853ae30317c08c5", decimals: 8, maxStalenessSec: 7_200, label: "ETH/USD" },
    "0x0b2c639c533813f4aa9d7837caf62653d097ff85": { feed: "0x16a9fa2fda030272ce99b29cf780dfa30361e0f3", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58": { feed: "0xecef79e109e997caea21eb32f5807780f685a229", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
    "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": { feed: "0x8dba75e83073cc4f6a455937dbda482cf0230990", decimals: 8, maxStalenessSec: 90_000, label: "DAI/USD" },
    "0x4200000000000000000000000000000000000042": { feed: "0x0d276fc14719f9292d5c1ea2198673d1f4269246", decimals: 8, maxStalenessSec: 7_200, label: "OP/USD" },
    "0x68f180fcce6836688e9084f035309e29bf0a2095": { feed: "0xd702dd976fb76fffc2d3963d037dfdae5b04e593", decimals: 8, maxStalenessSec: 7_200, label: "BTC/USD" },
  },
  // Avalanche C-Chain (43114)
  43114: {
    [NATIVE_ZERO]: { feed: "0x0a77230d17318075983913bc2145db16c7366156", decimals: 8, maxStalenessSec: 90_000, label: "AVAX/USD" },
    "0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7": { feed: "0x0a77230d17318075983913bc2145db16c7366156", decimals: 8, maxStalenessSec: 90_000, label: "AVAX/USD" },
    "0x49d5c2bdffac6ce2bfdb6640f4f80f226bc10bab": { feed: "0x976b3d034e162d8bd72d6b9c989d545b839003b0", decimals: 8, maxStalenessSec: 90_000, label: "ETH/USD" },
    "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": { feed: "0xf096872672f44d6eba71458d74fe67f9a77a23b9", decimals: 8, maxStalenessSec: 90_000, label: "USDC/USD" },
    "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7": { feed: "0xebe676ee90fe1112671f19b6b7459bc678b67e8a", decimals: 8, maxStalenessSec: 90_000, label: "USDT/USD" },
  },
};

export const DEFILLAMA_CHAIN_SLUG_BY_ID: Readonly<Record<number, string>> = {
  1: "ethereum",
  8453: "base",
  56: "bsc",
  137: "polygon",
  42161: "arbitrum",
  10: "optimism",
  43114: "avax",
};

export const UNISWAP_V3_QUOTER_V2_BY_CHAIN: Readonly<Record<number, `0x${string}`>> = {
  1: "0x61ffe014ba17989e743c5f6cb21bf9697530b21e",
  8453: "0x3d4e44eb1374240ce5f1b871ab261cd16335b76a",
  56: "0x78d78e420da98ad378d7799be8f4af69033eb077",
  137: "0x61ffe014ba17989e743c5f6cb21bf9697530b21e",
  42161: "0x61ffe014ba17989e743c5f6cb21bf9697530b21e",
  10: "0x61ffe014ba17989e743c5f6cb21bf9697530b21e",
  43114: "0xbe0f5544ec67e9b3b2d979aaa43f18fd87e6257f",
};

export const WRAPPED_NATIVE_BY_CHAIN: Readonly<Record<number, `0x${string}`>> = {
  1: "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", // WETH
  8453: "0x4200000000000000000000000000000000000006", // WETH
  56: "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", // WBNB
  137: "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270", // WPOL
  42161: "0x82af49447d8a07e3bd95bd0d56f35241523fbab1", // WETH
  10: "0x4200000000000000000000000000000000000006", // WETH
  43114: "0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7", // WAVAX
};

const QUOTER_V2_ABI = parseAbi([
  "function quoteExactInputSingle((address tokenIn, address tokenOut, uint256 amountIn, uint24 fee, uint160 sqrtPriceLimitX96) params) returns (uint256 amountOut, uint160 sqrtPriceX96After, uint32 initializedTicksCrossed, uint256 gasEstimate)",
]);

export interface DecodedChainlinkRound {
  roundId: bigint;
  answer: bigint;
  startedAt: bigint;
  updatedAt: bigint;
  answeredInRound: bigint;
}

/**
 * Decodes ABI-encoded `AggregatorV3.latestRoundData()` return bytes (5 x 32-byte words) and
 * validates `answer > 0`, non-stale `updatedAt`, and `answeredInRound >= roundId`.
 */
export function decodeChainlinkRoundData(
  hex: unknown,
  nowSec: number,
  maxStalenessSec: number
): DecodedChainlinkRound | null {
  if (typeof hex !== "string") return null;
  const clean = hex.trim().toLowerCase();
  if (!clean.startsWith("0x")) return null;
  const body = clean.slice(2);
  if (body.length < 320 || !/^[0-9a-f]+$/.test(body)) return null;

  const roundId = BigInt(`0x${body.slice(0, 64)}`);
  const rawAnswer = BigInt(`0x${body.slice(64, 128)}`);
  // Decode two's-complement int256
  const answer = rawAnswer >= 1n << 255n ? rawAnswer - (1n << 256n) : rawAnswer;
  const startedAt = BigInt(`0x${body.slice(128, 192)}`);
  const updatedAt = BigInt(`0x${body.slice(192, 256)}`);
  const answeredInRound = BigInt(`0x${body.slice(256, 320)}`);

  if (answer <= 0n) return null;
  if (updatedAt <= 0n) return null;
  if (answeredInRound < roundId) return null;
  const nowBi = BigInt(Math.floor(nowSec));
  // Reject bogus future timestamps (> 5 min ahead) and stale feeds beyond maxStalenessSec
  if (updatedAt > nowBi + 300n) return null;
  if (nowBi > updatedAt && nowBi - updatedAt > BigInt(maxStalenessSec)) return null;

  return { roundId, answer, startedAt, updatedAt, answeredInRound };
}

export function chainlinkAnswerToPriceE18(answer: bigint, feedDecimals: number): bigint {
  if (answer <= 0n) throw new Error("Chainlink price must be positive.");
  if (feedDecimals <= 18) {
    return answer * 10n ** BigInt(18 - feedDecimals);
  }
  return answer / 10n ** BigInt(feedDecimals - 18);
}

/** Converts a positive finite USD floating price into an exact 18-decimal `BigInt`. */
export function usdNumberToPriceE18(price: number): bigint | null {
  if (typeof price !== "number" || !Number.isFinite(price) || price <= 0) return null;
  // Use fixed decimal expansion (18 fractional digits, avoiding scientific notation).
  const fixed = price.toFixed(18);
  const [whole, frac = ""] = fixed.split(".");
  if (!/^\d+$/.test(whole) || !/^\d+$/.test(frac)) return null;
  const paddedFrac = frac.slice(0, 18).padEnd(18, "0");
  const out = BigInt(whole) * ONE_E18 + BigInt(paddedFrac);
  return out > 0n ? out : null;
}

/**
 * Pure `BigInt` reference output calculation handling arbitrary differing source/destination
 * token decimals (`fromDecimals` != `toDecimals`, e.g. 6-dec USDC <-> 18-dec ETH or 8-dec WBTC).
 */
export function computeIndependentExpectedOut(args: {
  fromAmountRaw: bigint;
  fromDecimals: number;
  toDecimals: number;
  fromPriceE18: bigint;
  toPriceE18: bigint;
}): bigint {
  const { fromAmountRaw, fromDecimals, toDecimals, fromPriceE18, toPriceE18 } = args;
  if (fromAmountRaw <= 0n || fromPriceE18 <= 0n || toPriceE18 <= 0n) return 0n;
  if (
    !Number.isInteger(fromDecimals) ||
    fromDecimals < 0 ||
    fromDecimals > 36 ||
    !Number.isInteger(toDecimals) ||
    toDecimals < 0 ||
    toDecimals > 36
  ) {
    throw new Error(`Invalid token decimals (from=${fromDecimals}, to=${toDecimals}).`);
  }
  const num = fromAmountRaw * fromPriceE18 * 10n ** BigInt(toDecimals);
  const den = toPriceE18 * 10n ** BigInt(fromDecimals);
  return num / den;
}

/**
 * Computes the exact integer slippage floor in destination token base units:
 * `ceil(independentExpectedOut * (10_000n - BigInt(userSlippageBps)) / 10_000n)`
 * using pure `BigInt` arithmetic.
 */
export function computeSlippageFloor(
  independentExpectedOut: bigint,
  userSlippageBps: number
): bigint {
  if (independentExpectedOut <= 0n) return 0n;
  if (!Number.isInteger(userSlippageBps) || userSlippageBps < 0 || userSlippageBps >= 10_000) {
    throw new Error(`Invalid userSlippageBps (${userSlippageBps}).`);
  }
  const numer = independentExpectedOut * (10_000n - BigInt(userSlippageBps));
  if (numer <= 0n) return 0n;
  return (numer + 9_999n) / 10_000n;
}

/**
 * Computes required minimum output floor combining independent reference floor and any user-entered
 * manual minimum (`max(manualMinBaseUnits, slippageFloor)`).
 */
export function computeRequiredMinOutput(args: {
  independentExpectedOut: bigint | null;
  userSlippageBps: number;
  manualMinBaseUnits?: bigint | null;
}): bigint | null {
  const manual =
    typeof args.manualMinBaseUnits === "bigint" && args.manualMinBaseUnits > 0n
      ? args.manualMinBaseUnits
      : 0n;
  if (args.independentExpectedOut !== null && args.independentExpectedOut > 0n) {
    const floor = computeSlippageFloor(args.independentExpectedOut, args.userSlippageBps);
    const req = manual > floor ? manual : floor;
    return req > 0n ? req : 1n;
  }
  return manual > 0n ? manual : null;
}

/**
 * Computes independent price impact percentage from `independentExpectedOut` vs `actualOutBaseUnits`.
 * Positive value = user receives LESS than independent reference (loss %).
 * Negative/zero value = user receives >= independent reference.
 */
export function computeIndependentPriceImpactPct(
  independentExpectedOut: bigint,
  actualOutBaseUnits: bigint
): number {
  if (independentExpectedOut <= 0n) return 100;
  const diffBps = ((independentExpectedOut - actualOutBaseUnits) * 10_000n) / independentExpectedOut;
  return Number(diffBps) / 100;
}

export type IndependentQuoteSource = "chainlink" | "defillama";

export interface IndependentQuoteResult {
  available: boolean;
  expectedOutBaseUnits: bigint | null;
  sources: IndependentQuoteSource[];
  chainlinkExpectedOut?: bigint;
  defillamaExpectedOut?: bigint;
  /**
   * Unverified informational hint from on-chain Uniswap V3 QuoterV2 when both Chainlink and
   * DefiLlama lack coverage. NEVER sets `available = true` or `expectedOutBaseUnits` because
   * Uniswap V3 pools can be permissionlessly created or flash-manipulated (`F3`).
   */
  uniswapQuoterHintBaseUnits?: bigint;
  fromPriceUsd?: number;
  toPriceUsd?: number;
  oracleDivergencePct?: number;
  oracleDivergenceWarning?: string;
  unavailableReason?: string;
  fetchedAtMs: number;
}

async function fetchChainlinkPricesForPair(params: {
  fromNetwork: NetworkConfig;
  toNetwork: NetworkConfig;
  fromTokenAddr: string;
  toTokenAddr: string;
  nowSec: number;
}): Promise<{ fromPriceE18: bigint | null; toPriceE18: bigint | null }> {
  const fromFeed = CHAINLINK_USD_FEEDS[params.fromNetwork.chainId]?.[params.fromTokenAddr.toLowerCase()];
  const toFeed = CHAINLINK_USD_FEEDS[params.toNetwork.chainId]?.[params.toTokenAddr.toLowerCase()];
  if (!fromFeed || !toFeed) {
    return { fromPriceE18: null, toPriceE18: null };
  }

  let fromPriceE18: bigint | null = null;
  let toPriceE18: bigint | null = null;

  try {
    if (params.fromNetwork.chainId === params.toNetwork.chainId) {
      if (fromFeed.feed.toLowerCase() === toFeed.feed.toLowerCase()) {
        const [res] = await evmRpcBatchCall<string>(params.fromNetwork, [
          { method: "eth_call", params: [{ to: fromFeed.feed, data: LATEST_ROUND_DATA_SELECTOR }, "latest"] },
        ]);
        const dec = decodeChainlinkRoundData(res, params.nowSec, Math.min(fromFeed.maxStalenessSec, toFeed.maxStalenessSec));
        if (dec) {
          const p = chainlinkAnswerToPriceE18(dec.answer, fromFeed.decimals);
          fromPriceE18 = p;
          toPriceE18 = p;
        }
      } else {
        const [resFrom, resTo] = await evmRpcBatchCall<string>(params.fromNetwork, [
          { method: "eth_call", params: [{ to: fromFeed.feed, data: LATEST_ROUND_DATA_SELECTOR }, "latest"] },
          { method: "eth_call", params: [{ to: toFeed.feed, data: LATEST_ROUND_DATA_SELECTOR }, "latest"] },
        ]);
        const decFrom = decodeChainlinkRoundData(resFrom, params.nowSec, fromFeed.maxStalenessSec);
        const decTo = decodeChainlinkRoundData(resTo, params.nowSec, toFeed.maxStalenessSec);
        if (decFrom) fromPriceE18 = chainlinkAnswerToPriceE18(decFrom.answer, fromFeed.decimals);
        if (decTo) toPriceE18 = chainlinkAnswerToPriceE18(decTo.answer, toFeed.decimals);
      }
    } else {
      const [fromBatch, toBatch] = await Promise.all([
        evmRpcBatchCall<string>(params.fromNetwork, [
          { method: "eth_call", params: [{ to: fromFeed.feed, data: LATEST_ROUND_DATA_SELECTOR }, "latest"] },
        ]).catch(() => [null]),
        evmRpcBatchCall<string>(params.toNetwork, [
          { method: "eth_call", params: [{ to: toFeed.feed, data: LATEST_ROUND_DATA_SELECTOR }, "latest"] },
        ]).catch(() => [null]),
      ]);
      const decFrom = decodeChainlinkRoundData(fromBatch[0], params.nowSec, fromFeed.maxStalenessSec);
      const decTo = decodeChainlinkRoundData(toBatch[0], params.nowSec, toFeed.maxStalenessSec);
      if (decFrom) fromPriceE18 = chainlinkAnswerToPriceE18(decFrom.answer, fromFeed.decimals);
      if (decTo) toPriceE18 = chainlinkAnswerToPriceE18(decTo.answer, toFeed.decimals);
    }
  } catch {
    // Non-fatal — DefiLlama and/or Uniswap V3 QuoterV2 may still provide independent reference
  }

  return { fromPriceE18, toPriceE18 };
}

function buildDefiLlamaCoinKeys(
  network: NetworkConfig,
  token: TokenConfig,
  tokenAddr: string
): string[] {
  const keys: string[] = [];
  if (token.llamaPriceKey) keys.push(token.llamaPriceKey);
  else if (token.kind === "native" && network.llamaPriceKey) keys.push(network.llamaPriceKey);

  const slug = DEFILLAMA_CHAIN_SLUG_BY_ID[network.chainId];
  const lowerAddr = tokenAddr.toLowerCase();
  if (slug) {
    if (lowerAddr === NATIVE_ZERO) {
      const wrapped = WRAPPED_NATIVE_BY_CHAIN[network.chainId];
      if (wrapped) keys.push(`${slug}:${wrapped}`);
    } else {
      keys.push(`${slug}:${lowerAddr}`);
    }
  }
  return Array.from(new Set(keys));
}

async function fetchDefiLlamaPricesForPair(params: {
  fromNetwork: NetworkConfig;
  toNetwork: NetworkConfig;
  fromToken: TokenConfig;
  toToken: TokenConfig;
  fromTokenAddr: string;
  toTokenAddr: string;
}): Promise<{ fromPriceUsd: number | null; toPriceUsd: number | null; fromPriceE18: bigint | null; toPriceE18: bigint | null }> {
  const fromKeys = buildDefiLlamaCoinKeys(params.fromNetwork, params.fromToken, params.fromTokenAddr);
  const toKeys = buildDefiLlamaCoinKeys(params.toNetwork, params.toToken, params.toTokenAddr);
  const allKeys = Array.from(new Set([...fromKeys, ...toKeys]));
  if (allKeys.length === 0) {
    return { fromPriceUsd: null, toPriceUsd: null, fromPriceE18: null, toPriceE18: null };
  }
  try {
    const prices = await fetchSpotUsdPrices(allKeys);
    let fromPriceUsd: number | null = null;
    for (const k of fromKeys) {
      if (typeof prices[k] === "number" && Number.isFinite(prices[k]) && prices[k] > 0) {
        fromPriceUsd = prices[k];
        break;
      }
    }
    let toPriceUsd: number | null = null;
    for (const k of toKeys) {
      if (typeof prices[k] === "number" && Number.isFinite(prices[k]) && prices[k] > 0) {
        toPriceUsd = prices[k];
        break;
      }
    }
    return {
      fromPriceUsd,
      toPriceUsd,
      fromPriceE18: fromPriceUsd !== null ? usdNumberToPriceE18(fromPriceUsd) : null,
      toPriceE18: toPriceUsd !== null ? usdNumberToPriceE18(toPriceUsd) : null,
    };
  } catch {
    return { fromPriceUsd: null, toPriceUsd: null, fromPriceE18: null, toPriceE18: null };
  }
}

async function fetchUniswapV3QuoterFallback(params: {
  network: NetworkConfig;
  fromTokenAddr: string;
  toTokenAddr: string;
  fromAmountRaw: bigint;
}): Promise<bigint | null> {
  const quoter = UNISWAP_V3_QUOTER_V2_BY_CHAIN[params.network.chainId];
  const wrapped = WRAPPED_NATIVE_BY_CHAIN[params.network.chainId];
  if (!quoter) return null;

  const tokenIn = (
    params.fromTokenAddr.toLowerCase() === NATIVE_ZERO ? wrapped : params.fromTokenAddr
  ) as `0x${string}` | undefined;
  const tokenOut = (
    params.toTokenAddr.toLowerCase() === NATIVE_ZERO ? wrapped : params.toTokenAddr
  ) as `0x${string}` | undefined;
  if (!tokenIn || !tokenOut) return null;
  if (tokenIn.toLowerCase() === tokenOut.toLowerCase()) {
    // Same wrapped/native asset (pure wrap/unwrap): 1:1 exact reference
    return params.fromAmountRaw;
  }

  const feeTiers = [100, 500, 3_000, 10_000];
  try {
    const calls = feeTiers.map((fee) => ({
      method: "eth_call",
      params: [
        {
          to: quoter,
          data: encodeFunctionData({
            abi: QUOTER_V2_ABI,
            functionName: "quoteExactInputSingle",
            args: [
              {
                tokenIn,
                tokenOut,
                amountIn: params.fromAmountRaw,
                fee,
                sqrtPriceLimitX96: 0n,
              },
            ],
          }),
        },
        "latest",
      ],
    }));
    const results = await evmRpcBatchCall<string | null>(params.network, calls);
    let bestOut = 0n;
    for (const raw of results) {
      if (typeof raw !== "string" || !raw.startsWith("0x") || raw.length < 66) continue;
      const word0 = raw.slice(2, 66);
      if (!/^[0-9a-fA-F]{64}$/.test(word0)) continue;
      const amtOut = BigInt(`0x${word0}`);
      if (amtOut > bestOut) bestOut = amtOut;
    }
    return bestOut > 0n ? bestOut : null;
  } catch {
    return null;
  }
}

/**
 * Fetches an independent reference expected output in destination token base units for a swap or
 * cross-chain bridge. NEVER reads or depends on any LI.FI response fields.
 */
export async function fetchIndependentReferenceQuote(params: {
  fromNetwork: NetworkConfig;
  toNetwork: NetworkConfig;
  fromToken: TokenConfig;
  toToken: TokenConfig;
  fromAmountRaw: bigint;
  nowMs?: number;
}): Promise<IndependentQuoteResult> {
  const fetchedAtMs = params.nowMs ?? Date.now();
  const nowSec = Math.floor(fetchedAtMs / 1000);
  const fromTokenAddr = (
    params.fromToken.kind === "native" ? NATIVE_ZERO : params.fromToken.address
  ).toLowerCase();
  const toTokenAddr = (
    params.toToken.kind === "native" ? NATIVE_ZERO : params.toToken.address
  ).toLowerCase();

  // Pure native <-> wrapped-native on the same chain (1:1 exact)
  const wrappedSameChain = WRAPPED_NATIVE_BY_CHAIN[params.fromNetwork.chainId]?.toLowerCase();
  if (
    params.fromNetwork.chainId === params.toNetwork.chainId &&
    wrappedSameChain &&
    ((fromTokenAddr === NATIVE_ZERO && toTokenAddr === wrappedSameChain) ||
      (fromTokenAddr === wrappedSameChain && toTokenAddr === NATIVE_ZERO)) &&
    params.fromToken.decimals === params.toToken.decimals
  ) {
    return {
      available: true,
      expectedOutBaseUnits: params.fromAmountRaw,
      sources: ["chainlink"],
      fetchedAtMs,
    };
  }

  const [cl, dl] = await Promise.all([
    fetchChainlinkPricesForPair({
      fromNetwork: params.fromNetwork,
      toNetwork: params.toNetwork,
      fromTokenAddr,
      toTokenAddr,
      nowSec,
    }),
    fetchDefiLlamaPricesForPair({
      fromNetwork: params.fromNetwork,
      toNetwork: params.toNetwork,
      fromToken: params.fromToken,
      toToken: params.toToken,
      fromTokenAddr,
      toTokenAddr,
    }),
  ]);

  const sources: IndependentQuoteSource[] = [];
  let chainlinkExpectedOut: bigint | undefined;
  let defillamaExpectedOut: bigint | undefined;

  if (cl.fromPriceE18 !== null && cl.toPriceE18 !== null) {
    const out = computeIndependentExpectedOut({
      fromAmountRaw: params.fromAmountRaw,
      fromDecimals: params.fromToken.decimals,
      toDecimals: params.toToken.decimals,
      fromPriceE18: cl.fromPriceE18,
      toPriceE18: cl.toPriceE18,
    });
    if (out > 0n) {
      chainlinkExpectedOut = out;
      sources.push("chainlink");
    }
  }

  if (dl.fromPriceE18 !== null && dl.toPriceE18 !== null) {
    const out = computeIndependentExpectedOut({
      fromAmountRaw: params.fromAmountRaw,
      fromDecimals: params.fromToken.decimals,
      toDecimals: params.toToken.decimals,
      fromPriceE18: dl.fromPriceE18,
      toPriceE18: dl.toPriceE18,
    });
    if (out > 0n) {
      defillamaExpectedOut = out;
      sources.push("defillama");
    }
  }

  let expectedOutBaseUnits: bigint | null = null;
  let oracleDivergencePct: number | undefined;
  let oracleDivergenceWarning: string | undefined;

  if (chainlinkExpectedOut !== undefined && defillamaExpectedOut !== undefined) {
    const hi = chainlinkExpectedOut > defillamaExpectedOut ? chainlinkExpectedOut : defillamaExpectedOut;
    const lo = chainlinkExpectedOut < defillamaExpectedOut ? chainlinkExpectedOut : defillamaExpectedOut;
    const divBps = hi > 0n ? ((hi - lo) * 10_000n) / hi : 0n;
    oracleDivergencePct = Number(divBps) / 100;
    if (oracleDivergencePct > 5) {
      // Large oracle divergence: prefer trust-minimized on-chain Chainlink and warn prominently
      expectedOutBaseUnits = chainlinkExpectedOut;
      oracleDivergenceWarning = `Chainlink and DefiLlama prices diverge by ${oracleDivergencePct.toFixed(2)}% — using on-chain Chainlink reference.`;
    } else {
      // Within normal tolerance: conservative lower bound prevents false rejections during minor ticks
      expectedOutBaseUnits = lo;
    }
  } else if (chainlinkExpectedOut !== undefined) {
    expectedOutBaseUnits = chainlinkExpectedOut;
  } else if (defillamaExpectedOut !== undefined) {
    expectedOutBaseUnits = defillamaExpectedOut;
  }

  // Informational hint ONLY (F3): Uniswap V3 QuoterV2 can reflect permissionless/manipulated pools,
  // so it MUST NEVER satisfy `available: true` or bypass the manual-min + risk-ack hard block!
  let uniswapQuoterHintBaseUnits: bigint | undefined;
  if (expectedOutBaseUnits === null && params.fromNetwork.chainId === params.toNetwork.chainId) {
    const quoterOut = await fetchUniswapV3QuoterFallback({
      network: params.fromNetwork,
      fromTokenAddr,
      toTokenAddr,
      fromAmountRaw: params.fromAmountRaw,
    });
    if (quoterOut !== null && quoterOut > 0n) {
      uniswapQuoterHintBaseUnits = quoterOut;
    }
  }

  const fromPriceUsd =
    cl.fromPriceE18 !== null
      ? Number(cl.fromPriceE18 / 10n ** 12n) / 1e6
      : dl.fromPriceUsd ?? undefined;
  const toPriceUsd =
    cl.toPriceE18 !== null
      ? Number(cl.toPriceE18 / 10n ** 12n) / 1e6
      : dl.toPriceUsd ?? undefined;

  if (expectedOutBaseUnits === null || expectedOutBaseUnits <= 0n) {
    return {
      available: false,
      expectedOutBaseUnits: null,
      sources,
      uniswapQuoterHintBaseUnits,
      fromPriceUsd,
      toPriceUsd,
      unavailableReason:
        "No independent Chainlink or DefiLlama price feed is available for this token pair. Enter a positive Manual Minimum Output and acknowledge the risk to continue.",
      fetchedAtMs,
    };
  }

  return {
    available: true,
    expectedOutBaseUnits,
    sources,
    chainlinkExpectedOut,
    defillamaExpectedOut,
    uniswapQuoterHintBaseUnits,
    fromPriceUsd,
    toPriceUsd,
    oracleDivergencePct,
    oracleDivergenceWarning,
    fetchedAtMs,
  };
}
