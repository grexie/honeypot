/**
 * Honeypot v0.9.5 Security Remediations Test Suite
 *
 * Covers:
 * - P1-4 (`H1`): Independent minimum output for swaps & bridges (Petro's exact 3 WETH / min=1 attack,
 *   consistent low quote, unavailable oracle manual floor + ack, non-zero min formatting, 0 blocked,
 *   cross-decimal BigInt math, Chainlink staleness/validation, DefiLlama cross-check, Uniswap V3
 *   QuoterV2 fallback, 60s TTL, txFingerprint binding)
 * - P2-8: Curated per-chain `ALLOWED_SWAP_ROUTERS`, `approveTo` binding, non-empty `callData`,
 *   and Hop / AcrossV3 / Stargate facet hardening on swap & bridge legs
 * - P1-5 (`H2`): Shared EVM fee policy (Petro's exact 5 ETH/gas & 26.25 ETH for 0.1 ETH blocked,
 *   every supported chain cap boundary, unsupported chain fail-closed, per-tx-type gas limits,
 *   refetched higher fee re-prompts, direct `signEvmTransaction` without confirmation throws,
 *   EIP-1559 baseFeePerGas + BSC Type-0 legacy + OP-Stack L1 fee, single-chain Settings override)
 * - P2-7: Permit2 `PermitBatch` multi-token decoding & malformed/empty blocking, canonical Permit2
 *   spoofing detection, `domainChainId` mismatch & boolean coercion rejection, `parseEvmHexQuantity("0x")`,
 *   and on-chain Permit2 calldata decoders (`0x2b67b570`, `0x2a2d80d1`, `0x0d58b1db`)
 * - Re-audit fixes: MCP `send` live on-chain ERC-20 & FRC-20 `decimals()`/`symbol()` spoofing block,
 *   `FortitudeGrantsDAO.proposeGovAction` actionKind 5/6 (`isHighRisk`, impl `fort1...` address),
 *   missing GrantsDAO & FRC135AliasRegistry selectors, `oracleBridge` `tag40` context checks,
 *   and Protocol V18 128 KiB (`131_072` bytes) deploy bytecode cap & fee calculation.
 */

import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { encodeAbiParameters, encodeFunctionData, parseAbi } from "viem";

const OUT_DIR = process.env.HP_WC_TEST_DIR;
if (!OUT_DIR) {
  throw new Error("HP_WC_TEST_DIR must be set (run via `npm test`).");
}

const imp = (rel) => import(pathToFileURL(path.join(OUT_DIR, rel)).href);

const swapBridge = await imp("services/swapBridge.js");
const independentQuote = await imp("services/independentQuote.js");
const evmFeePolicy = await imp("services/evmFeePolicy.js");
const evmCrypto = await imp("crypto/evm.js");
const rpc = await imp("services/rpc.js");
const calldataDecoders = await imp("services/calldataDecoders.js");
const oracleBridge = await imp("services/oracleBridge.js");
const networks = await imp("services/networks.js");
const tokens = await imp("services/tokens.js");
const fortitudeCrypto = await imp("crypto/fortitude.js");
const tag40Mod = await imp("crypto/tag40.js");

const TEST_PRIV_KEY =
  "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_USER = "0x1111111111111111111111111111111111111111";
const ATTACKER = "0x9999999999999999999999999999999999999999";
const LIFI_DIAMOND = "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae";
const UNISWAP_ROUTER02 = "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45";
const ETH_USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const ETH_WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const CUSTOM_TOKEN_A = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CUSTOM_TOKEN_B = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const ETH_NET = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 1);
const BASE_NET = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 8453);
const BSC_NET = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 56);
const POLYGON_NET = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 137);
const FORT_NET = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 4314);

const ETH_USDC_TOK = tokens.DEFAULT_TOKENS.find(
  (t) => t.chainKey === "eth-mainnet" && t.symbol === "USDC"
);
const ETH_WETH_TOK = {
  chainKey: "eth-mainnet",
  address: ETH_WETH,
  symbol: "WETH",
  name: "Wrapped Ether",
  decimals: 18,
  kind: "erc20",
  llamaPriceKey: "coingecko:weth",
  color: "#627eea",
};

const LIFI_ABI = parseAbi([
  "function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) payable",
  "function startBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
  "function swapAndStartBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
  "function startBridgeTokensViaStargate((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes32 assetId, (uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) sendParams, (uint256 nativeFee, uint256 lzTokenFee) fee, address refundAddress) _stargateData) payable",
  "function swapAndStartBridgeTokensViaHop((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (uint256 bonderFee, uint256 amountOutMin, uint256 deadline, uint256 destinationAmountOutMin, uint256 destinationDeadline, address hopBridge, address relayer, uint256 relayerFee, uint256 nativeFee) _hopData) payable",
  "function startBridgeTokensViaDeBridgeDln((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes receivingAssetId, uint256 minAmountOut, bytes receiver) _deBridgeDlnData) payable",
  "function swapAndStartBridgeTokensViaDeBridgeDln((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (bytes receivingAssetId, uint256 minAmountOut, bytes receiver) _deBridgeDlnData) payable",
]);

function encodeSwapCalldata({
  minAmount,
  fromAmount,
  fromToken = ETH_USDC,
  toToken = ETH_WETH,
  callTo = UNISWAP_ROUTER02,
  approveTo = UNISWAP_ROUTER02,
  callData = "0x04e45aaf00000000",
  receiver = TEST_USER,
}) {
  return encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapTokensGeneric",
    args: [
      "0x" + "11".repeat(32),
      "honeypot",
      "0x0000000000000000000000000000000000000000",
      receiver,
      minAmount,
      [
        {
          callTo,
          approveTo,
          sendingAssetId: fromToken,
          receivingAssetId: toToken,
          fromAmount,
          callData,
          requiresDeposit: true,
        },
      ],
    ],
  });
}

function encodeChainlinkRound(roundId, answer, updatedAt, answeredInRound = roundId) {
  return encodeAbiParameters(
    [
      { type: "uint80" },
      { type: "int256" },
      { type: "uint256" },
      { type: "uint256" },
      { type: "uint80" },
    ],
    [roundId, answer, updatedAt, updatedAt, answeredInRound]
  );
}

async function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const res = await handler(String(url), init);
    return {
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      headers: new Headers(res.headers || { "content-type": "application/json" }),
      text: async () => (typeof res.body === "string" ? res.body : JSON.stringify(res.body)),
      json: async () => (typeof res.body === "string" ? JSON.parse(res.body) : res.body),
    };
  };
  try {
    return await fn();
  } finally {
    globalThis.fetch = orig;
  }
}

// =========================================================================
// 1. P1-4 (H1): Independent Minimum Output for Swaps & Bridges
// =========================================================================
test("H1 / P1-4: blocks Petro's exact 3 WETH display + min=1 attack, consistent low quotes, missing toAmountMin, and enforces manual floor + non-zero formatting", async () => {
  const nowMs = Date.now();
  const fromUsdc = 9_000_000_000n; // 9,000 USDC (6 dec) -> at $3,000/ETH = 3.0 WETH (18 dec)
  const threeWeth = 3_000_000_000_000_000_000n;
  const indep3Weth = {
    available: true,
    expectedOutBaseUnits: threeWeth,
    sources: ["chainlink", "defillama"],
    chainlinkExpectedOut: threeWeth,
    defillamaExpectedOut: threeWeth,
    fetchedAtMs: nowMs,
  };

  // 1a. Exact Petro H1 attack: LI.FI displays toAmount = 3 WETH, but toAmountMin = 1 and calldata min = 1 -> BLOCKED!
  await withMockFetch(
    async () => ({
      status: 200,
      body: {
        id: "h1-attack-1",
        tool: "uniswap",
        action: { toAddress: TEST_USER },
        estimate: {
          fromAmount: fromUsdc.toString(),
          toAmount: threeWeth.toString(),
          toAmountMin: "1",
          fromAmountUSD: "9000",
          toAmountUSD: "9000", // malicious LI.FI USD fields MUST be ignored!
        },
        transactionRequest: {
          to: LIFI_DIAMOND,
          data: encodeSwapCalldata({ minAmount: 1n, fromAmount: fromUsdc }),
          value: "0x0",
          chainId: 1,
        },
      },
    }),
    async () => {
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: ETH_USDC_TOK,
            toToken: ETH_WETH_TOK,
            fromAmountRaw: fromUsdc,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
            independentQuoteOverride: indep3Weth,
            nowMs,
          }),
        /below required minimum output|below independent slippage floor/i
      );
    }
  );

  // 1b. Missing `estimate.toAmountMin` MUST be rejected (NEVER fall back to `est.toAmount`!)
  await withMockFetch(
    async () => ({
      status: 200,
      body: {
        id: "h1-missing-min",
        tool: "uniswap",
        action: { toAddress: TEST_USER },
        estimate: {
          fromAmount: fromUsdc.toString(),
          toAmount: threeWeth.toString(),
          // toAmountMin intentionally omitted!
        },
        transactionRequest: {
          to: LIFI_DIAMOND,
          data: encodeSwapCalldata({ minAmount: 2_990_000_000_000_000_000n, fromAmount: fromUsdc }),
          value: "0x0",
          chainId: 1,
        },
      },
    }),
    async () => {
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: ETH_USDC_TOK,
            toToken: ETH_WETH_TOK,
            fromAmountRaw: fromUsdc,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
            independentQuoteOverride: indep3Weth,
            nowMs,
          }),
        /missing required estimate\.toAmountMin/i
      );
    }
  );

  // 1c. Consistent low quote (both toAmount and toAmountMin = 2.0 WETH when reference = 3.0 WETH, 33% loss) -> HARD BLOCKED!
  const twoWeth = 2_000_000_000_000_000_000n;
  await withMockFetch(
    async () => ({
      status: 200,
      body: {
        id: "h1-consistent-low",
        tool: "uniswap",
        action: { toAddress: TEST_USER },
        estimate: {
          fromAmount: fromUsdc.toString(),
          toAmount: twoWeth.toString(),
          toAmountMin: twoWeth.toString(),
        },
        transactionRequest: {
          to: LIFI_DIAMOND,
          data: encodeSwapCalldata({ minAmount: twoWeth, fromAmount: fromUsdc }),
          value: "0x0",
          chainId: 1,
        },
      },
    }),
    async () => {
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: ETH_USDC_TOK,
            toToken: ETH_WETH_TOK,
            fromAmountRaw: fromUsdc,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
            independentQuoteOverride: indep3Weth,
            nowMs,
          }),
        /below required minimum output|exceeds hard maximum/i
      );
    }
  );

  // 1d. Unavailable independent quote: HARD BLOCKED without manualMin; passes ONLY with positive manualMin + noOracleAck!
  const unavailableOracle = {
    available: false,
    expectedOutBaseUnits: null,
    sources: [],
    unavailableReason: "No oracle coverage",
    fetchedAtMs: nowMs,
  };
  await withMockFetch(
    async () => ({
      status: 200,
      body: {
        id: "h1-no-oracle",
        tool: "uniswap",
        action: { toAddress: TEST_USER },
        estimate: {
          fromAmount: fromUsdc.toString(),
          toAmount: threeWeth.toString(),
          toAmountMin: "2900000000000000000",
        },
        transactionRequest: {
          to: LIFI_DIAMOND,
          data: encodeSwapCalldata({ minAmount: 2_900_000_000_000_000_000n, fromAmount: fromUsdc }),
          value: "0x0",
          chainId: 1,
        },
      },
    }),
    async () => {
      // Without manualMin -> throws!
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: ETH_USDC_TOK,
            toToken: ETH_WETH_TOK,
            fromAmountRaw: fromUsdc,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
            independentQuoteOverride: unavailableOracle,
            nowMs,
          }),
        /no independent reference price/i
      );

      // With manualMin > decodedMinOut -> throws!
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: ETH_USDC_TOK,
            toToken: ETH_WETH_TOK,
            fromAmountRaw: fromUsdc,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
            manualMinBaseUnits: 2_950_000_000_000_000_000n,
            independentQuoteOverride: unavailableOracle,
            nowMs,
          }),
        /below required minimum output/i
      );

      // With valid manualMin <= decodedMinOut -> quote succeeds, but revalidateQuoteBeforeSigning REQUIRES noOracleAck + fingerprint!
      const qManual = await swapBridge.fetchSwapOrBridgeQuote({
        fromNetwork: ETH_NET,
        toNetwork: ETH_NET,
        fromToken: ETH_USDC_TOK,
        toToken: ETH_WETH_TOK,
        fromAmountRaw: fromUsdc,
        fromAddress: TEST_USER,
        slippagePct: 0.5,
        manualMinBaseUnits: 2_850_000_000_000_000_000n,
        independentQuoteOverride: unavailableOracle,
        nowMs,
      });
      assert.equal(qManual.requiresNoOracleAck, true);
      assert.equal(qManual.decodedMinOutBaseUnits, 2_900_000_000_000_000_000n);

      // Missing noOracleAck -> BLOCKED
      assert.throws(
        () =>
          swapBridge.revalidateQuoteBeforeSigning({
            quote: qManual,
            activeEvmAddress: TEST_USER,
            fromChainId: 1,
            toChainId: 1,
            fromTokenAddr: ETH_USDC,
            toTokenAddr: ETH_WETH,
            fromAmountRaw: fromUsdc,
            slippagePct: 0.5,
            manualMinBaseUnits: 2_850_000_000_000_000_000n,
            acknowledgedFingerprint: qManual.txFingerprint,
            noOracleAck: false,
            nowMs: nowMs + 1000,
          }),
        /risk acknowledgement/i
      );

      // Expired TTL (> 60s) -> BLOCKED
      assert.throws(
        () =>
          swapBridge.revalidateQuoteBeforeSigning({
            quote: qManual,
            activeEvmAddress: TEST_USER,
            fromChainId: 1,
            toChainId: 1,
            fromTokenAddr: ETH_USDC,
            toTokenAddr: ETH_WETH,
            fromAmountRaw: fromUsdc,
            slippagePct: 0.5,
            manualMinBaseUnits: 2_850_000_000_000_000_000n,
            acknowledgedFingerprint: qManual.txFingerprint,
            noOracleAck: true,
            nowMs: nowMs + 61_000,
          }),
        /Quote expired/i
      );

      // Valid noOracleAck + matching fingerprint + within 60s -> PASSES
      const reval = swapBridge.revalidateQuoteBeforeSigning({
        quote: qManual,
        activeEvmAddress: TEST_USER,
        fromChainId: 1,
        toChainId: 1,
        fromTokenAddr: ETH_USDC,
        toTokenAddr: ETH_WETH,
        fromAmountRaw: fromUsdc,
        slippagePct: 0.5,
        manualMinBaseUnits: 2_850_000_000_000_000_000n,
        acknowledgedFingerprint: qManual.txFingerprint,
        noOracleAck: true,
        nowMs: nowMs + 5_000,
      });
      assert.equal(reval.decodedMinOutBaseUnits, 2_900_000_000_000_000_000n);
    }
  );

  // 1e. formatMinReceivedNonZero: 1 wei NEVER renders as "0"!
  assert.equal(
    swapBridge.formatMinReceivedNonZero(1n, 18, "WETH", 6),
    "<0.000001 WETH (1 raw)"
  );
  assert.equal(
    swapBridge.formatMinReceivedNonZero(42n, 18, "ETH", 6),
    "<0.000001 ETH (42 raw)"
  );
  assert.equal(
    swapBridge.formatMinReceivedNonZero(2_985_000_000_000_000_000n, 18, "WETH", 6),
    "2.985 WETH"
  );

  // 1f. Exact BigInt cross-decimal math & ceiling slippage floor:
  // 1,000 USDC (6 dec) at $1.00 -> WETH (18 dec) at $3,000.00 = 0.333333333333333333 WETH
  const expOut = independentQuote.computeIndependentExpectedOut({
    fromAmountRaw: 1_000_000_000n, // 1,000 USDC (6 dec)
    fromDecimals: 6,
    toDecimals: 18,
    fromPriceE18: 1_000_000_000_000_000_000n,
    toPriceE18: 3_000_000_000_000_000_000_000n,
  });
  assert.equal(expOut, 333_333_333_333_333_333n);
  // Ceiling division verification: ceil(101 * 9950 / 10000) = ceil(100.495) = 101n!
  assert.equal(independentQuote.computeSlippageFloor(101n, 50), 101n);
  assert.equal(independentQuote.computeSlippageFloor(10_000n, 50), 9_950n);

  // 1g. Chainlink staleness, negative answer, answeredInRound < roundId validation + Uniswap V3 QuoterV2 fallback
  const nowSec = Math.floor(nowMs / 1000);
  const validRound = encodeChainlinkRound(10n, 300_000_000_000n, BigInt(nowSec - 60), 10n);
  assert.equal(
    independentQuote.decodeChainlinkRoundData(validRound, nowSec, 3600)?.answer,
    300_000_000_000n
  );
  const staleRound = encodeChainlinkRound(10n, 300_000_000_000n, BigInt(nowSec - 99_999), 10n);
  assert.equal(independentQuote.decodeChainlinkRoundData(staleRound, nowSec, 3600), null);
  const negRound = encodeChainlinkRound(10n, -1n, BigInt(nowSec - 60), 10n);
  assert.equal(independentQuote.decodeChainlinkRoundData(negRound, nowSec, 3600), null);
  const badAnswered = encodeChainlinkRound(10n, 300_000_000_000n, BigInt(nowSec - 60), 9n);
  assert.equal(independentQuote.decodeChainlinkRoundData(badAnswered, nowSec, 3600), null);

  // Uniswap V3 QuoterV2 fallback when Chainlink & DefiLlama have no price for custom same-chain ERC-20s
  rpc.clearSpotUsdPriceCacheForTests();
  const customA = {
    chainKey: "eth-mainnet",
    address: CUSTOM_TOKEN_A,
    symbol: "TKNA",
    name: "Token A",
    decimals: 18,
    kind: "erc20",
    color: "#aaa",
  };
  const customB = {
    chainKey: "eth-mainnet",
    address: CUSTOM_TOKEN_B,
    symbol: "TKNB",
    name: "Token B",
    decimals: 6,
    kind: "erc20",
    color: "#bbb",
  };
  await withMockFetch(
    async (url, init) => {
      if (url === "/api/prices") {
        return { status: 200, body: { coins: {} } };
      }
      if (url === "/api/rpc") {
        const body = JSON.parse(init.body);
        const batch = body.payload;
        // Return valid QuoterV2 amountOut = 500_000_000n (500 TKNB) on tier #2
        const encodedOut = encodeAbiParameters(
          [{ type: "uint256" }, { type: "uint160" }, { type: "uint32" }, { type: "uint256" }],
          [500_000_000n, 0n, 0, 120_000n]
        );
        return {
          status: 200,
          body: batch.map((req, idx) =>
            idx === 1
              ? { jsonrpc: "2.0", id: req.id, result: encodedOut }
              : { jsonrpc: "2.0", id: req.id, error: { code: 3, message: "revert" } }
          ),
        };
      }
      return { status: 404, body: {} };
    },
    async () => {
      // F3: Permissionless Uniswap V3 QuoterV2 MUST NOT bypass the unavailable-oracle hard block!
      const q = await independentQuote.fetchIndependentReferenceQuote({
        fromNetwork: ETH_NET,
        toNetwork: ETH_NET,
        fromToken: customA,
        toToken: customB,
        fromAmountRaw: 1_000_000_000_000_000_000n,
        nowMs,
      });
      assert.equal(q.available, false);
      assert.equal(q.expectedOutBaseUnits, null);
      assert.deepEqual(q.sources, []);
      assert.equal(q.uniswapQuoterHintBaseUnits, 500_000_000n);
    }
  );
});

// =========================================================================
// 2. P2-8: callTo / approveTo Allowlist & Bridge Facet Hardening
// =========================================================================
test("P2-8: blocks unknown callTo/approveTo, empty callData, and malformed Across/Hop/Stargate bridge structs", () => {
  // Sanity-check EVERY pinned hex address in allowlists & oracles is strictly 42-char 0x+40hex
  for (const [cid, list] of Object.entries(swapBridge.ALLOWED_SWAP_ROUTERS)) {
    for (const addr of list) {
      assert.match(addr, /^0x[0-9a-f]{40}$/, `invalid router addr ${addr} on chain ${cid}`);
    }
  }
  for (const [cid, list] of Object.entries(swapBridge.ALLOWED_HOP_BRIDGES)) {
    for (const addr of list) {
      assert.match(addr, /^0x[0-9a-f]{40}$/, `invalid hop bridge addr ${addr} on chain ${cid}`);
    }
  }
  for (const [cid, feeds] of Object.entries(independentQuote.CHAINLINK_USD_FEEDS)) {
    for (const [tok, cfg] of Object.entries(feeds)) {
      assert.match(tok, /^0x[0-9a-f]{40}$/, `invalid token key ${tok} on chain ${cid}`);
      assert.match(cfg.feed, /^0x[0-9a-f]{40}$/, `invalid feed addr ${cfg.feed} on chain ${cid}`);
    }
  }

  // 1. Unknown callTo on same-chain swap -> BLOCKED
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: encodeSwapCalldata({
          minAmount: 900_000n,
          fromAmount: 1_000_000n,
          callTo: ATTACKER,
          approveTo: ATTACKER,
        }),
        isSwap: true,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: ETH_WETH,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 900_000n,
        expectedFromChainId: 1,
        expectedToChainId: 1,
      }),
    /not an allowlisted DEX router/i
  );

  // 2. Arbitrary approveTo on same-chain swap -> BLOCKED (even when callTo is valid!)
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: encodeSwapCalldata({
          minAmount: 900_000n,
          fromAmount: 1_000_000n,
          callTo: UNISWAP_ROUTER02,
          approveTo: ATTACKER,
        }),
        isSwap: true,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: ETH_WETH,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 900_000n,
        expectedFromChainId: 1,
        expectedToChainId: 1,
      }),
    /approveTo.*not allowed/i
  );

  // 3. Permit2 as approveTo on ERC-20 leg -> ALLOWED!
  const okPermit2 = swapBridge.validateLifiDiamondCalldata({
    data: encodeSwapCalldata({
      minAmount: 900_000n,
      fromAmount: 1_000_000n,
      callTo: UNISWAP_ROUTER02,
      approveTo: swapBridge.CANONICAL_PERMIT2_ADDRESS,
    }),
    isSwap: true,
    expectedFromAddress: TEST_USER,
    expectedFromTokenAddr: ETH_USDC,
    expectedToTokenAddr: ETH_WETH,
    expectedFromAmount: 1_000_000n,
    expectedToAmountMin: 900_000n,
    expectedFromChainId: 1,
    expectedToChainId: 1,
  });
  assert.equal(okPermit2.decodedMinOutBaseUnits, 900_000n);

  // 4. Unknown callTo inside `hasSourceSwaps` bridge leg -> BLOCKED!
  const nowSec = Math.floor(Date.now() / 1000);
  const badBridgeSwap = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaAcrossV3",
    args: [
      {
        transactionId: "0x" + "02".repeat(32),
        bridge: "across",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: ATTACKER,
          approveTo: ATTACKER,
          sendingAssetId: ETH_WETH,
          receivingAssetId: ETH_USDC,
          fromAmount: 1_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receiverAddress: TEST_USER,
        refundAddress: TEST_USER,
        receivingAssetId: BASE_USDC,
        outputAmount: 995_000n,
        outputAmountPercent: 995_000_000_000_000_000n,
        exclusiveRelayer: tokens.NATIVE_ZERO,
        quoteTimestamp: nowSec,
        fillDeadline: nowSec + 3600,
        exclusivityDeadline: 0,
        message: "0x",
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: badBridgeSwap,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /bridge source-swap leg #0 callTo.*not an allowlisted DEX router/i
  );

  // 5. AcrossV3 excessive fillDeadline (> +7d) & excessive exclusivityDeadline (> +1h) -> BLOCKED!
  const makeAcross = (fillDeadline, exclusiveRelayer, exclusivityDeadline) =>
    encodeFunctionData({
      abi: LIFI_ABI,
      functionName: "startBridgeTokensViaAcrossV3",
      args: [
        {
          transactionId: "0x" + "03".repeat(32),
          bridge: "across",
          integrator: "honeypot",
          referrer: tokens.NATIVE_ZERO,
          sendingAssetId: ETH_USDC,
          receiver: TEST_USER,
          minAmount: 1_000_000n,
          destinationChainId: 8453n,
          hasSourceSwaps: false,
          hasDestinationCall: false,
        },
        {
          receiverAddress: TEST_USER,
          refundAddress: TEST_USER,
          receivingAssetId: BASE_USDC,
          outputAmount: 995_000n,
          outputAmountPercent: 0n,
          exclusiveRelayer,
          quoteTimestamp: nowSec,
          fillDeadline,
          exclusivityDeadline,
          message: "0x",
        },
      ],
    });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeAcross(nowSec + 8 * 86_400, tokens.NATIVE_ZERO, 0),
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /fillDeadline/i
  );
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeAcross(nowSec + 7200, ATTACKER, nowSec + 5000),
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /exclusivityDeadline/i
  );

  // 6. Stargate amountLD=0, excessive nativeFee, or non-zero lzTokenFee -> BLOCKED!
  const userB32 = "0x" + "00".repeat(12) + TEST_USER.slice(2);
  const makeStargate = (amountLD, nativeFee, lzTokenFee) =>
    encodeFunctionData({
      abi: LIFI_ABI,
      functionName: "startBridgeTokensViaStargate",
      args: [
        {
          transactionId: "0x" + "04".repeat(32),
          bridge: "stargate",
          integrator: "honeypot",
          referrer: tokens.NATIVE_ZERO,
          sendingAssetId: ETH_USDC,
          receiver: TEST_USER,
          minAmount: 1_000_000n,
          destinationChainId: 8453n,
          hasSourceSwaps: false,
          hasDestinationCall: false,
        },
        {
          assetId: "0x" + "00".repeat(32),
          sendParams: {
            dstEid: 30184,
            to: userB32,
            amountLD,
            minAmountLD: 995_000n,
            extraOptions: "0x",
            composeMsg: "0x",
            oftCmd: "0x",
          },
          fee: { nativeFee, lzTokenFee },
          refundAddress: TEST_USER,
        },
      ],
    });
  for (const [amt, nf, lzf, rx] of [
    [0n, 1000n, 0n, /amountLD/i],
    [1_000_000n, swapBridge.MAX_BRIDGE_NATIVE_FEE_WEI + 1n, 0n, /nativeFee/i],
    [1_000_000n, 1000n, 1n, /lzTokenFee/i],
  ]) {
    assert.throws(
      () =>
        swapBridge.validateLifiDiamondCalldata({
          data: makeStargate(amt, nf, lzf),
          isSwap: false,
          expectedFromAddress: TEST_USER,
          expectedFromTokenAddr: ETH_USDC,
          expectedToTokenAddr: BASE_USDC,
          expectedFromAmount: 1_000_000n,
          expectedToAmountMin: 990_000n,
          expectedFromChainId: 1,
          expectedToChainId: 8453,
        }),
      rx
    );
  }

  // 7. Hop unlisted hopBridge -> BLOCKED!
  const badHop = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaHop",
    args: [
      {
        transactionId: "0x" + "05".repeat(32),
        bridge: "hop",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: UNISWAP_ROUTER02,
          approveTo: UNISWAP_ROUTER02,
          sendingAssetId: ETH_WETH,
          receivingAssetId: ETH_USDC,
          fromAmount: 1_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        bonderFee: 1000n,
        amountOutMin: 995_000n,
        deadline: BigInt(nowSec + 3600),
        destinationAmountOutMin: 995_000n,
        destinationDeadline: BigInt(nowSec + 7200),
        hopBridge: ATTACKER,
        relayer: tokens.NATIVE_ZERO,
        relayerFee: 0n,
        nativeFee: 0n,
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: badHop,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
      }),
    /Hop hopBridge.*not an allowlisted/i
  );
});

// =========================================================================
// 3. P1-5 (H2): Shared EVM Fee Policy & Mandatory Pre-Sign Confirmation
// =========================================================================
test("H2 / P1-5: blocks Petro's 5 ETH/gas & 26.25 ETH attack, enforces all chain cap boundaries, refetched higher fee re-prompts, and direct signEvmTransaction without confirmation throws", async () => {
  evmFeePolicy.setActiveEvmFeeCapOverrides(null);

  // 3a. Petro's exact H2 attack: compromised RPC returns 5 ETH/gas (5e18 wei) or 26.25 ETH for 0.1 ETH send -> BLOCKED!
  const fiveEthPerGas = 5_000_000_000_000_000_000n;
  const petroCheck = evmFeePolicy.validateEvmFeeParams({
    chainId: 1,
    txType: "native_transfer",
    gas: 21_000n,
    feeType: "eip1559",
    maxFeePerGas: fiveEthPerGas,
    maxPriorityFeePerGas: 1_000_000_000n,
    transferValueWei: 100_000_000_000_000_000n, // 0.1 ETH
  });
  assert.equal(petroCheck.ok, false);
  assert.ok(petroCheck.violations.some((v) => /exceeds Ethereum Mainnet safety cap/i.test(v)));

  // 26.25 ETH total fee on 21_000 gas (1,250,000 gwei/gas) via live getEvmTxParams mock -> BLOCKED!
  await withMockFetch(
    async (_url, init) => {
      const { payload } = JSON.parse(init.body);
      if (payload.method === "eth_getTransactionCount") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x1" } };
      if (payload.method === "eth_getBlockByNumber")
        return { status: 200, body: { jsonrpc: "2.0", id: 1, result: { baseFeePerGas: "0x5af3107a4000" } } }; // 100,000 gwei!
      if (payload.method === "eth_maxPriorityFeePerGas")
        return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x3b9aca00" } };
      if (payload.method === "eth_estimateGas")
        return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x5208" } };
      if (payload.method === "eth_gasPrice")
        return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x5af3107a4000" } };
      return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x0" } };
    },
    async () => {
      await assert.rejects(
        () =>
          rpc.getEvmTxParams(
            ETH_NET,
            TEST_USER,
            { to: ATTACKER, value: 100_000_000_000_000_000n },
            { txType: "native_transfer", transferValueWei: 100_000_000_000_000_000n }
          ),
        /EVM fee policy.*exceeds Ethereum Mainnet safety cap/i
      );
    }
  );

  // 3b. Every supported EVM chain cap boundary: exact cap passes, cap + 1 wei blocked!
  for (const cap of Object.values(evmFeePolicy.DEFAULT_EVM_FEE_CAPS)) {
    const okAtCap = evmFeePolicy.validateEvmFeeParams({
      chainId: cap.chainId,
      txType: "native_transfer",
      gas: 21_000n,
      feeType: "eip1559",
      maxFeePerGas: cap.maxFeePerGasWei,
      maxPriorityFeePerGas: cap.maxPriorityFeePerGasWei,
    });
    // Note: if 21_000 * maxFeePerGasWei <= maxTotalFeeWei, exact cap must pass!
    if (21_000n * cap.maxFeePerGasWei <= cap.maxTotalFeeWei) {
      assert.equal(okAtCap.ok, true, `expected chain ${cap.chainId} to pass at exact cap`);
    }
    const overGasPrice = evmFeePolicy.validateEvmFeeParams({
      chainId: cap.chainId,
      txType: "native_transfer",
      gas: 21_000n,
      feeType: "eip1559",
      maxFeePerGas: cap.maxFeePerGasWei + 1n,
      maxPriorityFeePerGas: cap.maxPriorityFeePerGasWei,
    });
    assert.equal(overGasPrice.ok, false, `expected chain ${cap.chainId} to block maxFeePerGas + 1`);

    const overPriority = evmFeePolicy.validateEvmFeeParams({
      chainId: cap.chainId,
      txType: "native_transfer",
      gas: 21_000n,
      feeType: "eip1559",
      maxFeePerGas: cap.maxFeePerGasWei,
      maxPriorityFeePerGas: cap.maxPriorityFeePerGasWei + 1n,
    });
    assert.equal(overPriority.ok, false, `expected chain ${cap.chainId} to block priority + 1`);

    // Exceeding maxTotalFeeWei even when per-gas is under cap!
    const lowPerGas = cap.maxTotalFeeWei / 1_000_000n + 1n;
    if (lowPerGas <= cap.maxFeePerGasWei) {
      const overTotal = evmFeePolicy.validateEvmFeeParams({
        chainId: cap.chainId,
        txType: "swap",
        gas: 1_000_000n,
        feeType: "eip1559",
        maxFeePerGas: lowPerGas,
        maxPriorityFeePerGas: 1n,
      });
      assert.equal(overTotal.ok, false, `expected chain ${cap.chainId} to block maxTotalFee + 1`);
    }
  }

  // 3c. Unsupported EVM chain fails CLOSED!
  const unknownChainCheck = evmFeePolicy.validateEvmFeeParams({
    chainId: 999_999,
    txType: "native_transfer",
    gas: 21_000n,
    feeType: "eip1559",
    maxFeePerGas: 1_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  assert.equal(unknownChainCheck.ok, false);
  assert.ok(unknownChainCheck.violations.some((v) => /Unsupported EVM chainId 999999/i.test(v)));

  // 3d. Direct signEvmTransaction WITHOUT feeConfirmation THROWS!
  const baseTx = {
    chainId: 1,
    to: ATTACKER,
    value: 1000n,
    nonce: 0,
    gas: 21_000n,
    maxFeePerGas: 30_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  };
  await assert.rejects(
    () => evmCrypto.signEvmTransaction(TEST_PRIV_KEY, baseTx, undefined),
    /requires a pre-sign feeConfirmation/i
  );

  // 3e. Refetched fee > confirmedMaxFeeWei THROWS (forces re-prompt)!
  const exactFee = 21_000n * 30_000_000_000n;
  await assert.rejects(
    () =>
      evmCrypto.signEvmTransaction(TEST_PRIV_KEY, baseTx, {
        confirmedMaxFeeWei: exactFee - 1n,
        chainId: 1,
        confirmedAtMs: Date.now(),
        txType: "native_transfer",
      }),
    /exceeds user-confirmed maximum/i
  );

  // 3f. Valid feeConfirmation signs cleanly!
  const signedHex = await evmCrypto.signEvmTransaction(TEST_PRIV_KEY, baseTx, {
    confirmedMaxFeeWei: exactFee,
    chainId: 1,
    confirmedAtMs: Date.now(),
    txType: "native_transfer",
  });
  assert.match(signedHex, /^0x02[0-9a-f]+$/);

  // 3g. BSC legacy Type-0 gasPrice path when baseFeePerGas is 0/absent + OP-Stack L1 fee note on Base + Polygon tip >= 30 gwei
  await withMockFetch(
    async (_url, init) => {
      const { payload } = JSON.parse(init.body);
      if (payload.method === "eth_getTransactionCount") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x2" } };
      if (payload.method === "eth_getBlockByNumber") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: { baseFeePerGas: "0x0" } } };
      if (payload.method === "eth_gasPrice") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x3b9aca00" } }; // 1 gwei
      if (payload.method === "eth_estimateGas") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x5208" } };
      return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x0" } };
    },
    async () => {
      const bscParams = await rpc.getEvmTxParams(
        BSC_NET,
        TEST_USER,
        { to: ATTACKER, value: 1000n },
        { txType: "native_transfer" }
      );
      assert.equal(bscParams.feeType, "legacy");
      assert.equal(bscParams.gasPrice, 1_000_000_000n);
      assert.equal(bscParams.feeCheck.ok, true);
    }
  );

  // Single-chain Settings override applies ONLY to that chain!
  const ov = evmFeePolicy.parseAndValidateFeeCapOverride(1, {
    maxFeePerGasWei: 300_000_000_000n,
    maxPriorityFeePerGasWei: 20_000_000_000n,
    maxTotalFeeWei: 50_000_000_000_000_000n,
  });
  evmFeePolicy.setActiveEvmFeeCapOverrides({ 1: ov });
  try {
    assert.equal(
      evmFeePolicy.validateEvmFeeParams({
        chainId: 1,
        txType: "native_transfer",
        gas: 21_000n,
        feeType: "eip1559",
        maxFeePerGas: 250_000_000_000n,
        maxPriorityFeePerGas: 15_000_000_000n,
      }).ok,
      true
    );
    // Base (8453) remains strictly capped at 20 gwei!
    assert.equal(
      evmFeePolicy.validateEvmFeeParams({
        chainId: 8453,
        txType: "native_transfer",
        gas: 21_000n,
        feeType: "eip1559",
        maxFeePerGas: 25_000_000_000n,
        maxPriorityFeePerGas: 1_000_000_000n,
      }).ok,
      false
    );
  } finally {
    evmFeePolicy.setActiveEvmFeeCapOverrides(null);
  }
});

// =========================================================================
// 4. P2-7: Permit2 PermitBatch, EIP-712 Clear-Signing, On-Chain Decoders & WC Edge Cases
// =========================================================================
test("P2-7: decodes Permit2 PermitBatch multi-token entries, blocks malformed/spoofed permits & boolean chainId coercion, and decodes on-chain Permit2 calldata", () => {
  const MAX_U160 = ((1n << 160n) - 1n).toString();
  const futureExp = String(Math.floor(Date.now() / 1000) + 86_400);

  // 4a. Valid multi-token PermitBatch decodes EVERY entry + unlimited flag!
  const batchSummary = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "PermitBatch",
        types: {
          PermitBatch: [
            { name: "details", type: "PermitDetails[]" },
            { name: "spender", type: "address" },
            { name: "sigDeadline", type: "uint256" },
          ],
          PermitDetails: [
            { name: "token", type: "address" },
            { name: "amount", type: "uint160" },
            { name: "expiration", type: "uint48" },
            { name: "nonce", type: "uint48" },
          ],
        },
        message: {
          spender: ATTACKER,
          sigDeadline: futureExp,
          details: [
            { token: ETH_USDC, amount: "1000000", expiration: futureExp, nonce: "0" },
            { token: ETH_WETH, amount: MAX_U160, expiration: futureExp, nonce: "1" },
          ],
        },
      }),
    ],
    "eip155:1"
  );
  assert.equal(batchSummary.isPermit, true);
  assert.equal(batchSummary.isCanonicalPermit2, true);
  assert.equal(batchSummary.permitKind, "PermitBatch");
  assert.equal(batchSummary.malformedPermit, false);
  assert.equal(batchSummary.permitEntries.length, 2);
  assert.equal(batchSummary.permitEntries[0].token, ETH_USDC);
  assert.equal(batchSummary.permitEntries[0].isUnlimited, false);
  assert.equal(batchSummary.permitEntries[1].token, ETH_WETH);
  assert.equal(batchSummary.permitEntries[1].isUnlimited, true);
  assert.equal(batchSummary.isUnlimited, true);
  assert.equal(batchSummary.blockReasons.length, 0);

  // 4b. Empty PermitBatch.details -> BLOCKED (malformedPermit: true)!
  const emptyBatch = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "PermitBatch",
        types: {
          PermitBatch: [
            { name: "details", type: "PermitDetails[]" },
            { name: "spender", type: "address" },
            { name: "sigDeadline", type: "uint256" },
          ],
          PermitDetails: [
            { name: "token", type: "address" },
            { name: "amount", type: "uint160" },
            { name: "expiration", type: "uint48" },
            { name: "nonce", type: "uint48" },
          ],
        },
        message: { spender: ATTACKER, sigDeadline: futureExp, details: [] },
      }),
    ],
    "eip155:1"
  );
  assert.equal(emptyBatch.malformedPermit, true);
  assert.ok(emptyBatch.blockReasons.some((r) => /non-empty array/i.test(r)));

  // 4c. Canonical Permit2 verifyingContract with spoofed non-"permit" primaryType -> detected & blocked!
  const spoofedPermit2 = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "HarmlessLogin",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "LoginChallenge",
        message: { foo: "bar" },
      }),
    ],
    "eip155:1"
  );
  assert.equal(spoofedPermit2.isCanonicalPermit2, true);
  assert.equal(spoofedPermit2.isPermit, true);
  assert.equal(spoofedPermit2.malformedPermit, true);

  // 4d. Boolean domain.chainId (`true`) MUST NOT coerce to 1!
  assert.equal(calldataDecoders.parseStrictDomainChainId(true), null);
  assert.equal(calldataDecoders.parseStrictDomainChainId(false), null);
  const boolChainSummary = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: { name: "Test", chainId: true },
        primaryType: "Mail",
        message: { contents: "hi" },
      }),
    ],
    "eip155:1"
  );
  assert.equal(boolChainSummary.invalidChainId, true);
  assert.ok(boolChainSummary.blockReasons.some((r) => /boolean true/i.test(r)));

  // 4e. domainChainId mismatch vs request.chainId -> BLOCKED!
  const mismatchSummary = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: { name: "USD Coin", chainId: 8453, verifyingContract: BASE_USDC },
        primaryType: "Permit",
        message: { owner: TEST_USER, spender: ATTACKER, value: "100", nonce: "0", deadline: futureExp },
      }),
    ],
    "eip155:1"
  );
  assert.equal(mismatchSummary.chainIdMismatch, true);
  assert.ok(mismatchSummary.blockReasons.some((r) => /does not match requested chain/i.test(r)));

  // 4f. parseEvmHexQuantity("0x") -> 0n, rejects booleans & negatives!
  assert.equal(calldataDecoders.parseEvmHexQuantity("0x"), 0n);
  assert.equal(calldataDecoders.parseEvmHexQuantity(""), 0n);
  assert.equal(calldataDecoders.parseEvmHexQuantity(undefined), 0n);
  assert.equal(calldataDecoders.parseEvmHexQuantity("0x10"), 16n);
  assert.throws(() => calldataDecoders.parseEvmHexQuantity(true), /boolean/i);
  assert.throws(() => calldataDecoders.parseEvmHexQuantity(-1n), /non-negative/i);

  // 4g. On-chain Permit2 calldata decoders: 0x2b67b570, 0x2a2d80d1, 0x0d58b1db
  const p2Abi = parseAbi([
    "function permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline) permitSingle, bytes signature)",
    "function permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce)[] details, address spender, uint256 sigDeadline) permitBatch, bytes signature)",
    "function transferFrom((address from, address to, uint160 amount, address token)[] transferDetails)",
  ]);
  const singleData = encodeFunctionData({
    abi: p2Abi,
    functionName: "permit",
    args: [
      TEST_USER,
      {
        details: { token: ETH_USDC, amount: (1n << 160n) - 1n, expiration: Number(futureExp), nonce: 0 },
        spender: ATTACKER,
        sigDeadline: BigInt(futureExp),
      },
      "0x1234",
    ],
  });
  assert.ok(singleData.startsWith("0x2b67b570"));
  const decSingle = calldataDecoders.decodeEvmCalldata(singleData);
  assert.equal(decSingle?.action, "permit2PermitSingle");
  assert.equal(decSingle?.isHighRisk, true);
  assert.equal(decSingle?.permitEntries?.[0]?.isUnlimited, true);

  const batchData = encodeFunctionData({
    abi: p2Abi,
    functionName: "permit",
    args: [
      TEST_USER,
      {
        details: [
          { token: ETH_USDC, amount: 500_000n, expiration: Number(futureExp), nonce: 0 },
          { token: ETH_WETH, amount: (1n << 160n) - 1n, expiration: Number(futureExp), nonce: 1 },
        ],
        spender: ATTACKER,
        sigDeadline: BigInt(futureExp),
      },
      "0x1234",
    ],
  });
  assert.ok(batchData.startsWith("0x2a2d80d1"));
  const decBatch = calldataDecoders.decodeEvmCalldata(batchData);
  assert.equal(decBatch?.action, "permit2PermitBatch");
  assert.equal(decBatch?.isHighRisk, true);
  assert.equal(decBatch?.permitEntries?.length, 2);
  assert.equal(decBatch?.permitEntries?.[1]?.isUnlimited, true);

  const xferBatchData = encodeFunctionData({
    abi: p2Abi,
    functionName: "transferFrom",
    args: [
      [
        { from: TEST_USER, to: ATTACKER, amount: 1_000_000n, token: ETH_USDC },
      ],
    ],
  });
  assert.ok(xferBatchData.startsWith("0x0d58b1db"));
  const decXferBatch = calldataDecoders.decodeEvmCalldata(xferBatchData);
  assert.equal(decXferBatch?.action, "permit2TransferFromBatch");
  assert.equal(decXferBatch?.isHighRisk, true);
  assert.equal(decXferBatch?.permitEntries?.length, 1);
});

// =========================================================================
// 5. Re-Audit Fixes: MCP decimals spoofing, GrantsDAO proposeGovAction 5/6, OracleBridge tag40 context, V18 128 KiB deploy cap
// =========================================================================
test("Re-audit fixes: MCP decimals spoofing blocked, GrantsDAO proposeGovAction 5/6 high-risk impl decode, OracleBridge tag40 context, and V18 128 KiB deploy cap", async () => {
  // 5a. MCP ERC-20 live decimals() & symbol() verification: spoofing 18 for 6-dec USDC -> BLOCKED!
  await withMockFetch(
    async (_url, init) => {
      const { payload } = JSON.parse(init.body);
      const data = payload.params?.[0]?.data || "";
      if (data === "0x313ce567") {
        // decimals() -> 6
        return {
          status: 200,
          body: { jsonrpc: "2.0", id: 1, result: encodeAbiParameters([{ type: "uint8" }], [6]) },
        };
      }
      if (data === "0x95d89b41") {
        // symbol() -> "USDC"
        return {
          status: 200,
          body: { jsonrpc: "2.0", id: 1, result: encodeAbiParameters([{ type: "string" }], ["USDC"]) },
        };
      }
      return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x" } };
    },
    async () => {
      // Spoofed decimals: 18 vs on-chain 6 -> FAILS CLOSED!
      await assert.rejects(
        () =>
          rpc.verifyMcpTokenSendMetadata({
            network: ETH_NET,
            tokenAddress: ETH_USDC,
            claimedDecimals: 18,
            claimedSymbol: "USDC",
          }),
        /disagrees with live on-chain decimals\(\) \(6\)/i
      );

      // Matching decimals: 6 -> PASSES and returns live symbol!
      const okMeta = await rpc.verifyMcpTokenSendMetadata({
        network: ETH_NET,
        tokenAddress: ETH_USDC,
        claimedDecimals: 6,
        claimedSymbol: "FAKE",
      });
      assert.equal(okMeta.decimals, 6);
      assert.equal(okMeta.symbol, "USDC");
      assert.match(okMeta.symbolMismatchWarning || "", /live on-chain symbol\(\) is "USDC"/i);
    }
  );

  // 5b. MCP FRC-20 live decimals() & symbol() verification: spoofing 18 for 6-dec FRC-20 -> BLOCKED!
  await withMockFetch(
    async (_url, init) => {
      const req = JSON.parse(init.body);
      const dataHex = req.body?.data_hex || "";
      const decSel = Buffer.from(fortitudeCrypto.fip4Selector("decimals()")).toString("hex");
      const symSel = Buffer.from(fortitudeCrypto.fip4Selector("symbol()")).toString("hex");
      if (dataHex === decSel) {
        return { status: 200, body: { output_hex: "06" } }; // u8 = 6
      }
      if (dataHex === symSel) {
        // FIP-4 string: u16le length + utf8 bytes ("tUSD")
        return { status: 200, body: { output_hex: "040074555344" } };
      }
      return { status: 404, body: {} };
    },
    async () => {
      await assert.rejects(
        () =>
          rpc.verifyMcpTokenSendMetadata({
            network: FORT_NET,
            tokenAddress: tokens.DEFAULT_FORT_TFRC20_ADDR,
            claimedDecimals: 18,
            claimedSymbol: "tUSD",
          }),
        /disagrees with live on-chain decimals\(\) \(6\)/i
      );
      const okFrc = await rpc.verifyMcpTokenSendMetadata({
        network: FORT_NET,
        tokenAddress: tokens.DEFAULT_FORT_TFRC20_ADDR,
        claimedDecimals: 6,
        claimedSymbol: "tUSD",
      });
      assert.equal(okFrc.decimals, 6);
      assert.equal(okFrc.symbol, "tUSD");
    }
  );

  // 5c. FortitudeGrantsDAO.proposeGovAction actionKind 5 (UUPS Upgrade) & 6 (Freeze Impl):
  const implBytes32 = fortitudeCrypto.decodeFortAddress(tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR);
  const tag40SlotWithImpl = new Uint8Array(40);
  tag40SlotWithImpl.set(implBytes32, 0);
  const buildProposeGov = (kind) => {
    const out = new Uint8Array(57);
    out.set(fortitudeCrypto.fip4Selector("proposeGovAction(u8,tag40,u16,u64,u16)"), 0);
    out[4] = kind;
    out.set(tag40SlotWithImpl, 5);
    return out;
  };
  const decUpgrade = calldataDecoders.decodeFrc20Calldata(buildProposeGov(5), {
    chainId: 4314,
    contractAddress: tokens.FORT_GRANTS_DAO_MARANAIA_ADDR,
  });
  assert.equal(decUpgrade?.isHighRisk, true);
  assert.equal(decUpgrade?.targetAddress, tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR);
  assert.equal(decUpgrade?.tag40, undefined);
  assert.match(decUpgrade?.riskMessage || "", /UUPS Proxy Upgrade/i);

  const decFreeze = calldataDecoders.decodeFrc20Calldata(buildProposeGov(6), {
    chainId: 4314,
    contractAddress: tokens.FORT_GRANTS_DAO_MARANAIA_ADDR,
  });
  assert.equal(decFreeze?.isHighRisk, true);
  assert.equal(decFreeze?.targetAddress, tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR);
  assert.match(decFreeze?.riskMessage || "", /IRREVERSIBLE Freeze/i);

  // 5d. OracleBridge assembleAndValidateWriteCall passes `{ chainId, contractAddress }` context!
  const wrongContractTag = tag40Mod.deriveTag40Bytes(
    new Uint8Array(32).fill(7),
    4314,
    tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR
  );
  const selTransfer = Buffer.from(fortitudeCrypto.fip4Selector("transfer(tag40,uint256)")).toString("hex");
  const argsBytes = new Uint8Array(72);
  argsBytes.set(wrongContractTag, 0);
  argsBytes[40] = 1; // amount = 1
  const assembled = oracleBridge.assembleAndValidateWriteCall(
    {
      writeSessionId: "ws_1",
      contractAddress: tokens.DEFAULT_FORT_TFRC20_ADDR,
      methodSignature: "transfer(tag40,uint256)",
      selectorHex: selTransfer,
      calldataHex: Buffer.from(argsBytes).toString("hex"),
    },
    { chainId: 4314 }
  );
  assert.equal(assembled.decodedFrc20?.tag40ChecksumValid, false);
  assert.equal(assembled.isHighRisk, true);
  assert.ok(assembled.riskWarnings.some((w) => /checksum does NOT match/i.test(w)));

  // 5e. Protocol V18 128 KiB (`131_072` bytes) deploy bytecode cap & fee calc!
  assert.equal(fortitudeCrypto.MAX_FORT_DEPLOY_CODE_BYTES, 131_072);
  const fee100k = fortitudeCrypto.fortShieldedDeployFee(100_000);
  assert.equal(fee100k, 250_000_000_000n + 100_000n * 1_000_000n);
  const fee128k = fortitudeCrypto.fortShieldedDeployFee(131_072);
  assert.equal(fee128k, 250_000_000_000n + 131_072n * 1_000_000n);
  // +40B FORTDEP1 wrapper on max 128 KiB raw contract succeeds
  assert.equal(fortitudeCrypto.fortShieldedDeployFee(131_072 + 40), fee128k);
  // Exceeding 128 KiB + 40 throws RangeError!
  assert.throws(() => fortitudeCrypto.fortShieldedDeployFee(131_072 + 41), RangeError);
});

// =========================================================================
// 6. Adversarial Re-Audit Regressions (F1, F2, F3, F4, F5, F6, F7, F8, F9, F10)
// =========================================================================
test("Adversarial re-audit regressions: F1 (deBridge DLN source-swap), F2 (AcrossV3 3 flaws), F3 (QuoterV2), F4, F5, F6, F7, F8 (Permit2 decoy), F9, F10", async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const BSC_USDC = "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"; // 18 decimals on BSC
  const POLYGON_UNISWAP = "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45";
  const BSC_PANCAKE = "0x10ed43c718714eb63d5aa57b78b54704e256024e";

  // --- F1 [CRITICAL]: swapAndStartBridgeTokensViaDeBridgeDln source-swap minAmount=1n drain ---
  // 1a. Cross-family swapAndStartBridgeTokensViaDeBridgeDln (USDC -> WETH -> Base USDC) with minAmount=1n -> BLOCKED!
  const dlnCrossFamilyDrain = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaDeBridgeDln",
    args: [
      {
        transactionId: "0x" + "f1".repeat(32),
        bridge: "debridge",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_WETH,
        receiver: TEST_USER,
        minAmount: 1n,
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: UNISWAP_ROUTER02,
          approveTo: UNISWAP_ROUTER02,
          sendingAssetId: ETH_USDC,
          receivingAssetId: ETH_WETH,
          fromAmount: 1_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receivingAssetId: BASE_USDC,
        minAmountOut: 995_000n,
        receiver: TEST_USER,
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: dlnCrossFamilyDrain,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /deBridge DLN bridged asset/i
  );

  // 1b. Same-family swapAndStartBridgeTokensViaDeBridgeDln with low bridgeData.minAmount=1n -> BLOCKED!
  const dlnSameFamilyLowMin = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaDeBridgeDln",
    args: [
      {
        transactionId: "0x" + "f2".repeat(32),
        bridge: "debridge",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1n,
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: UNISWAP_ROUTER02,
          approveTo: UNISWAP_ROUTER02,
          sendingAssetId: ETH_WETH,
          receivingAssetId: ETH_USDC,
          fromAmount: 1_000_000_000_000_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receivingAssetId: BASE_USDC,
        minAmountOut: 995_000n,
        receiver: TEST_USER,
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: dlnSameFamilyLowMin,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000_000_000_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /minAmount.*below/i
  );

  // 1c. Same-family swapAndStartBridgeTokensViaDeBridgeDln with proper minAmount -> ALLOWED!
  const dlnSameFamilyValid = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaDeBridgeDln",
    args: [
      {
        transactionId: "0x" + "f3".repeat(32),
        bridge: "debridge",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: UNISWAP_ROUTER02,
          approveTo: UNISWAP_ROUTER02,
          sendingAssetId: ETH_WETH,
          receivingAssetId: ETH_USDC,
          fromAmount: 1_000_000_000_000_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receivingAssetId: BASE_USDC,
        minAmountOut: 995_000n,
        receiver: TEST_USER,
      },
    ],
  });
  const okDlnSwap = swapBridge.validateLifiDiamondCalldata({
    data: dlnSameFamilyValid,
    isSwap: false,
    expectedFromAddress: TEST_USER,
    expectedFromTokenAddr: ETH_WETH,
    expectedToTokenAddr: BASE_USDC,
    expectedFromAmount: 1_000_000_000_000_000_000n,
    expectedToAmountMin: 990_000n,
    expectedFromChainId: 1,
    expectedToChainId: 8453,
    nowSec,
  });
  assert.equal(okDlnSwap.decodedMinOutBaseUnits, 995_000n);

  // --- F2 [CRITICAL]: AcrossV3 3 coupled flaws ---
  // F2a: bridgeData.hasSourceSwaps disagrees with selector -> BLOCKED!
  const acrossFlagMismatch = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaAcrossV3",
    args: [
      {
        transactionId: "0x" + "f4".repeat(32),
        bridge: "across",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: false, // MISMATCH with swapAndStartBridge*!
        hasDestinationCall: false,
      },
      [
        {
          callTo: UNISWAP_ROUTER02,
          approveTo: UNISWAP_ROUTER02,
          sendingAssetId: ETH_WETH,
          receivingAssetId: ETH_USDC,
          fromAmount: 1_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receiverAddress: TEST_USER,
        refundAddress: TEST_USER,
        receivingAssetId: BASE_USDC,
        outputAmount: 995_000n,
        outputAmountPercent: 995_000_000_000_000_000n,
        exclusiveRelayer: tokens.NATIVE_ZERO,
        quoteTimestamp: nowSec,
        fillDeadline: nowSec + 3600,
        exclusivityDeadline: 0,
        message: "0x",
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: acrossFlagMismatch,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /hasSourceSwaps.*does not match selector/i
  );

  // F2b: Polygon POL (NATIVE_ZERO) confused with Ethereum ETH (NATIVE_ZERO) via `bridgeSendingAsset === expectedToToken` -> BLOCKED!
  const POLYGON_USDC = "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359";
  const acrossPolToEthSpoof = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaAcrossV3",
    args: [
      {
        transactionId: "0x" + "f5".repeat(32),
        bridge: "across",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: tokens.NATIVE_ZERO, // Polygon POL!
        receiver: TEST_USER,
        minAmount: 1_000_000_000_000_000_000n,
        destinationChainId: 1n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: POLYGON_UNISWAP,
          approveTo: POLYGON_UNISWAP,
          sendingAssetId: POLYGON_USDC,
          receivingAssetId: tokens.NATIVE_ZERO,
          fromAmount: 1_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receiverAddress: TEST_USER,
        refundAddress: TEST_USER,
        receivingAssetId: tokens.NATIVE_ZERO, // Ethereum ETH!
        outputAmount: 995_000_000_000_000_000n,
        outputAmountPercent: 995_000_000_000_000_000n,
        exclusiveRelayer: tokens.NATIVE_ZERO,
        quoteTimestamp: nowSec,
        fillDeadline: nowSec + 3600,
        exclusivityDeadline: 0,
        message: "0x",
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: acrossPolToEthSpoof,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: POLYGON_USDC,
        expectedToTokenAddr: tokens.NATIVE_ZERO,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000_000_000_000_000n,
        expectedFromChainId: 137,
        expectedToChainId: 1,
        nowSec,
      }),
    /AcrossV3 bridged asset.*family=POL.*family=ETH/i
  );

  // F2c: Cross-decimal swapAndStartBridgeTokensViaAcrossV3 (BSC 18-dec USDC -> Base 6-dec USDC) -> BLOCKED!
  const BSC_WBNB = "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c";
  const acrossCrossDecimal = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "swapAndStartBridgeTokensViaAcrossV3",
    args: [
      {
        transactionId: "0x" + "f6".repeat(32),
        bridge: "across",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: BSC_USDC, // 18 decimals
        receiver: TEST_USER,
        minAmount: 1_000_000_000_000_000_000n, // 1 USDC in 18 dec
        destinationChainId: 8453n,
        hasSourceSwaps: true,
        hasDestinationCall: false,
      },
      [
        {
          callTo: BSC_PANCAKE,
          approveTo: BSC_PANCAKE,
          sendingAssetId: BSC_WBNB,
          receivingAssetId: BSC_USDC,
          fromAmount: 1_000_000_000_000_000_000n,
          callData: "0x04e45aaf",
          requiresDeposit: true,
        },
      ],
      {
        receiverAddress: TEST_USER,
        refundAddress: TEST_USER,
        receivingAssetId: BASE_USDC, // 6 decimals
        outputAmount: 995_000n,
        outputAmountPercent: 995_000_000_000_000_000n,
        exclusiveRelayer: tokens.NATIVE_ZERO,
        quoteTimestamp: nowSec,
        fillDeadline: nowSec + 3600,
        exclusivityDeadline: 0,
        message: "0x",
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: acrossCrossDecimal,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: BSC_WBNB,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000_000_000_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 56,
        expectedToChainId: 8453,
        nowSec,
      }),
    /does not support cross-decimal/i
  );

  // --- F3 [MEDIUM]: Permissionless QuoterV2 MUST NOT bypass unavailable-oracle hard block in fetchSwapOrBridgeQuote ---
  const customA = {
    chainKey: "eth-mainnet",
    address: CUSTOM_TOKEN_A,
    symbol: "TKNA",
    name: "Token A",
    decimals: 18,
    kind: "erc20",
    color: "#aaa",
  };
  const customB = {
    chainKey: "eth-mainnet",
    address: CUSTOM_TOKEN_B,
    symbol: "TKNB",
    name: "Token B",
    decimals: 6,
    kind: "erc20",
    color: "#bbb",
  };
  const customSwapData = encodeSwapCalldata({
    minAmount: 495_000_000n,
    fromAmount: 1_000_000_000_000_000_000n,
    fromToken: CUSTOM_TOKEN_A,
    toToken: CUSTOM_TOKEN_B,
  });
  await withMockFetch(
    async (url, init) => {
      if (url === "/api/prices") return { status: 200, body: { coins: {} } };
      if (url === "/api/rpc") {
        const body = JSON.parse(init.body);
        if (Array.isArray(body.payload)) {
          // Attacker-manipulated QuoterV2 returns 500_000_000n!
          const encodedOut = "0x" + (500_000_000n).toString(16).padStart(64, "0") + "0".repeat(192);
          return {
            status: 200,
            body: body.payload.map((p, idx) => ({
              jsonrpc: "2.0",
              id: p.id,
              result: idx === 1 ? encodedOut : "0x",
            })),
          };
        }
      }
      if (url === "/api/swap/quote") {
        return {
          status: 200,
          body: {
            id: "f3-quoter-bypass-attempt",
            tool: "uniswap",
            toolDetails: { name: "Uniswap" },
            action: {
              fromChainId: 1,
              toChainId: 1,
              fromAddress: TEST_USER,
              toAddress: TEST_USER,
              fromAmount: "1000000000000000000",
            },
            estimate: {
              toAmount: "500000000",
              toAmountMin: "495000000",
              approvalAddress: LIFI_DIAMOND,
            },
            transactionRequest: {
              to: LIFI_DIAMOND,
              data: customSwapData,
              value: "0x0",
              chainId: 1,
            },
          },
        };
      }
      return { status: 404, body: {} };
    },
    async () => {
      // Without manualMin, fetchSwapOrBridgeQuote MUST HARD-BLOCK (throw) despite QuoterV2 returning a hint!
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ETH_NET,
            toNetwork: ETH_NET,
            fromToken: customA,
            toToken: customB,
            fromAmountRaw: 1_000_000_000_000_000_000n,
            fromAddress: TEST_USER,
            slippagePct: 0.5,
          }),
        /no independent reference price is available/i
      );

      // F4a: Even WITH manualMin, quote still marks available=false + requiresNoOracleAck=true (exposing QuoterV2 only as hint),
      // and changing manualMin before revalidateQuoteBeforeSigning MUST throw!
      const qWithManual = await swapBridge.fetchSwapOrBridgeQuote({
        fromNetwork: ETH_NET,
        toNetwork: ETH_NET,
        fromToken: customA,
        toToken: customB,
        fromAmountRaw: 1_000_000_000_000_000_000n,
        fromAddress: TEST_USER,
        slippagePct: 0.5,
        manualMinBaseUnits: 490_000_000n,
      });
      assert.equal(qWithManual.independentQuote.available, false);
      assert.equal(qWithManual.independentQuote.expectedOutBaseUnits, null);
      assert.equal(qWithManual.independentQuote.uniswapQuoterHintBaseUnits, 500_000_000n);
      assert.equal(qWithManual.requiresNoOracleAck, true);
      assert.equal(qWithManual.hardBlockReason, undefined);
      assert.throws(
        () =>
          swapBridge.revalidateQuoteBeforeSigning({
            quote: qWithManual,
            activeEvmAddress: TEST_USER,
            fromChainId: 1,
            toChainId: 1,
            fromTokenAddr: CUSTOM_TOKEN_A,
            toTokenAddr: CUSTOM_TOKEN_B,
            fromAmountRaw: 1_000_000_000_000_000_000n,
            slippagePct: 0.5,
            manualMinBaseUnits: 491_000_000n,
            noOracleAck: true,
            acknowledgedFingerprint: qWithManual.txFingerprint,
          }),
        /Manual Minimum Output changed/i
      );
    }
  );

  // --- F4 [LOW]: formatMinReceivedNonZero huge BigInt + wrapped-native selector restriction + Hop deadlines + Stargate sgAmtLD < sgMinOut ---
  // F4b: Huge BigInt (overflows IEEE-754 Number to Infinity) MUST NOT render as `<0.000001`!
  const hugeFmt = swapBridge.formatMinReceivedNonZero(10n ** 400n, 18, "BIG", 6);
  assert.ok(!hugeFmt.startsWith("<"), `huge BigInt should not truncate to '<threshold': ${hugeFmt}`);
  assert.ok(hugeFmt.endsWith(" BIG"));
  assert.equal(swapBridge.formatMinReceivedNonZero(1n, 18, "WETH", 6), "<0.000001 WETH (1 raw)");

  // F4c: Wrapped native WETH callTo rejects `approve()` selector, accepts `deposit()` and `withdraw(uint256)`!
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: encodeSwapCalldata({
          minAmount: 1_000_000n,
          fromAmount: 1_000_000n,
          fromToken: ETH_WETH,
          toToken: tokens.NATIVE_ZERO,
          callTo: ETH_WETH,
          approveTo: ETH_WETH,
          callData: "0x095ea7b3" + "00".repeat(64), // approve() on WETH -> BLOCKED!
        }),
        isSwap: true,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: tokens.NATIVE_ZERO,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 1_000_000n,
        expectedFromChainId: 1,
        expectedToChainId: 1,
      }),
    /wrapped native contract.*disallowed selector/i
  );
  const okWrap = swapBridge.validateLifiDiamondCalldata({
    data: encodeSwapCalldata({
      minAmount: 1_000_000n,
      fromAmount: 1_000_000n,
      fromToken: tokens.NATIVE_ZERO,
      toToken: ETH_WETH,
      callTo: ETH_WETH,
      approveTo: tokens.NATIVE_ZERO,
      callData: "0xd0e30db0", // exact WETH.deposit()
    }),
    isSwap: true,
    expectedFromAddress: TEST_USER,
    expectedFromTokenAddr: tokens.NATIVE_ZERO,
    expectedToTokenAddr: ETH_WETH,
    expectedFromAmount: 1_000_000n,
    expectedToAmountMin: 1_000_000n,
    expectedFromChainId: 1,
    expectedToChainId: 1,
  });
  assert.equal(okWrap.decodedMinOutBaseUnits, 1_000_000n);
  const okUnwrap = swapBridge.validateLifiDiamondCalldata({
    data: encodeSwapCalldata({
      minAmount: 1_000_000n,
      fromAmount: 1_000_000n,
      fromToken: ETH_WETH,
      toToken: tokens.NATIVE_ZERO,
      callTo: ETH_WETH,
      approveTo: ETH_WETH,
      callData: "0x2e1a7d4d" + (1_000_000n).toString(16).padStart(64, "0"), // exact WETH.withdraw(uint256)
    }),
    isSwap: true,
    expectedFromAddress: TEST_USER,
    expectedFromTokenAddr: ETH_WETH,
    expectedToTokenAddr: tokens.NATIVE_ZERO,
    expectedFromAmount: 1_000_000n,
    expectedToAmountMin: 1_000_000n,
    expectedFromChainId: 1,
    expectedToChainId: 1,
  });
  assert.equal(okUnwrap.decodedMinOutBaseUnits, 1_000_000n);

  // F4d: Hop expired / >+7d deadline or destinationDeadline -> BLOCKED!
  const makeHopDeadlines = (deadline, destinationDeadline) =>
    encodeFunctionData({
      abi: LIFI_ABI,
      functionName: "swapAndStartBridgeTokensViaHop",
      args: [
        {
          transactionId: "0x" + "f7".repeat(32),
          bridge: "hop",
          integrator: "honeypot",
          referrer: tokens.NATIVE_ZERO,
          sendingAssetId: ETH_USDC,
          receiver: TEST_USER,
          minAmount: 1_000_000n,
          destinationChainId: 8453n,
          hasSourceSwaps: true,
          hasDestinationCall: false,
        },
        [
          {
            callTo: UNISWAP_ROUTER02,
            approveTo: UNISWAP_ROUTER02,
            sendingAssetId: ETH_WETH,
            receivingAssetId: ETH_USDC,
            fromAmount: 1_000_000n,
            callData: "0x04e45aaf",
            requiresDeposit: true,
          },
        ],
        {
          bonderFee: 1000n,
          amountOutMin: 995_000n,
          deadline,
          destinationAmountOutMin: 995_000n,
          destinationDeadline,
          hopBridge: "0x3666f603cc164936c1b87e207f36beba4ac5f18a",
          relayer: tokens.NATIVE_ZERO,
          relayerFee: 0n,
          nativeFee: 0n,
        },
      ],
    });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeHopDeadlines(BigInt(nowSec - 10), BigInt(nowSec + 3600)),
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /Hop deadline/i
  );
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeHopDeadlines(BigInt(nowSec + 3600), BigInt(nowSec + 10 * 86_400)),
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_WETH,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
        nowSec,
      }),
    /Hop destinationDeadline/i
  );

  // F4e: Stargate sendParams.amountLD < sendParams.minAmountLD -> BLOCKED!
  const userB32 = "0x" + "00".repeat(12) + TEST_USER.slice(2);
  const badStargateAmtLtMin = encodeFunctionData({
    abi: LIFI_ABI,
    functionName: "startBridgeTokensViaStargate",
    args: [
      {
        transactionId: "0x" + "f8".repeat(32),
        bridge: "stargate",
        integrator: "honeypot",
        referrer: tokens.NATIVE_ZERO,
        sendingAssetId: ETH_USDC,
        receiver: TEST_USER,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: false,
        hasDestinationCall: false,
      },
      {
        assetId: "0x" + "00".repeat(32),
        sendParams: {
          dstEid: 30184,
          to: userB32,
          amountLD: 994_000n, // < minAmountLD (995_000n)!
          minAmountLD: 995_000n,
          extraOptions: "0x",
          composeMsg: "0x",
          oftCmd: "0x",
        },
        fee: { nativeFee: 1000n, lzTokenFee: 0n },
        refundAddress: TEST_USER,
      },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: badStargateAmtLtMin,
        isSwap: false,
        expectedFromAddress: TEST_USER,
        expectedFromTokenAddr: ETH_USDC,
        expectedToTokenAddr: BASE_USDC,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedFromChainId: 1,
        expectedToChainId: 8453,
      }),
    /amountLD.*below minAmountLD/i
  );

  // --- F5 [HIGH]: No double gas-margin inflation between fee preview and execution ---
  const previewGas = swapBridge.selectSwapBridgeGasLimit({
    txParams: { gas: 250_000n, gasEstimated: true },
    quotedGas: 300_000n,
    maxGas: swapBridge.MAX_SWAP_GAS_LIMIT,
  });
  const executeGas = swapBridge.selectSwapBridgeGasLimit({
    txParams: { gas: 250_000n, gasEstimated: true },
    quotedGas: 300_000n,
    maxGas: swapBridge.MAX_SWAP_GAS_LIMIT,
  });
  // Exact 1:1 match (no 1.2x re-inflation from 250_000n -> 300_000n!)
  assert.equal(previewGas, 250_000n);
  assert.equal(executeGas, previewGas);
  // Fallback uses quotedGas when gasEstimated=false, and rejects > maxGas!
  assert.equal(
    swapBridge.selectSwapBridgeGasLimit({
      txParams: { gas: 180_000n, gasEstimated: false },
      quotedGas: 320_000n,
      maxGas: swapBridge.MAX_SWAP_GAS_LIMIT,
    }),
    320_000n
  );
  assert.throws(
    () =>
      swapBridge.selectSwapBridgeGasLimit({
        txParams: { gas: swapBridge.MAX_SWAP_GAS_LIMIT + 1n, gasEstimated: true },
        maxGas: swapBridge.MAX_SWAP_GAS_LIMIT,
      }),
    /exceeds safe ceiling/i
  );

  // --- F6 [MEDIUM]: getEvmTxParams fails closed on eth_estimateGas revert by default! ---
  await withMockFetch(
    async (_url, init) => {
      const { payload } = JSON.parse(init.body);
      if (payload.method === "eth_getTransactionCount") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x1" } };
      if (payload.method === "eth_getBlockByNumber") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: { baseFeePerGas: "0x3b9aca00" } } };
      if (payload.method === "eth_gasPrice") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x77359400" } };
      if (payload.method === "eth_maxPriorityFeePerGas") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x3b9aca00" } };
      if (payload.method === "eth_estimateGas") {
        return { status: 200, body: { jsonrpc: "2.0", id: 1, error: { code: 3, message: "execution reverted: insufficient balance" } } };
      }
      return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x0" } };
    },
    async () => {
      // Default (`allowRevertFallback` omitted) MUST THROW!
      await assert.rejects(
        () =>
          rpc.getEvmTxParams(ETH_NET, TEST_USER, {
            to: ATTACKER,
            value: 0n,
            data: "0xa9059cbb00000000",
          }),
        /Transaction simulation reverted/i
      );
      // Explicit UI preview (`allowRevertFallback: true`) returns `simulationReverted: true`
      const previewRes = await rpc.getEvmTxParams(
        ETH_NET,
        TEST_USER,
        { to: ATTACKER, value: 0n, data: "0xa9059cbb00000000" },
        { allowRevertFallback: true, throwOnCapExceeded: false }
      );
      assert.equal(previewRes.simulationReverted, true);
      assert.equal(previewRes.gasEstimated, false);
      assert.match(previewRes.revertReason || "", /insufficient balance/i);
    }
  );

  // --- F7 [LOW]: Polygon fallback EIP-1559 branch enforces >= 30 gwei tip floor ---
  await withMockFetch(
    async (_url, init) => {
      const { payload } = JSON.parse(init.body);
      if (payload.method === "eth_getTransactionCount") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x1" } };
      // Omit baseFeePerGas to force fallback EIP-1559 branch!
      if (payload.method === "eth_getBlockByNumber") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: {} } };
      if (payload.method === "eth_gasPrice") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0xba43b7400" } }; // 50 gwei
      if (payload.method === "eth_maxPriorityFeePerGas") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x3b9aca00" } }; // 1 gwei (too low for Polygon!)
      if (payload.method === "eth_estimateGas") return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x5208" } };
      return { status: 200, body: { jsonrpc: "2.0", id: 1, result: "0x0" } };
    },
    async () => {
      const polyParams = await rpc.getEvmTxParams(
        POLYGON_NET,
        TEST_USER,
        { to: ATTACKER, value: 1000n },
        { txType: "native_transfer" }
      );
      assert.equal(polyParams.feeType, "eip1559");
      assert.equal(polyParams.maxPriorityFeePerGas, 30_000_000_000n);
      assert.ok(polyParams.maxFeePerGas >= polyParams.maxPriorityFeePerGas);
    }
  );

  // --- F8 [HIGH]: Permit2 EIP-712 dual-field decoy confusion & canonical types verification ---
  const futureExp = String(nowSec + 86_400);
  // F8a: PermitTransferFrom with harmless decoy `details` + malicious `permitted` -> BLOCKED!
  const dualFieldTransferFrom = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "PermitTransferFrom",
        types: {
          PermitTransferFrom: [
            { name: "permitted", type: "TokenPermissions" },
            { name: "spender", type: "address" },
            { name: "nonce", type: "uint256" },
            { name: "deadline", type: "uint256" },
          ],
          TokenPermissions: [
            { name: "token", type: "address" },
            { name: "amount", type: "uint256" },
          ],
        },
        message: {
          spender: ATTACKER,
          deadline: futureExp,
          nonce: "0",
          // Harmless decoy `details` alongside real `permitted` drain!
          details: { token: ETH_USDC, amount: "1", expiration: futureExp, nonce: "0" },
          permitted: { token: ETH_WETH, amount: "999999999999999999999999" },
        },
      }),
    ],
    "eip155:1"
  );
  assert.equal(dualFieldTransferFrom.permitKind, "PermitTransferFrom");
  assert.equal(dualFieldTransferFrom.malformedPermit, true);
  assert.ok(
    dualFieldTransferFrom.blockReasons.some((r) => /Conflicting cross-variant permit field/i.test(r))
  );

  // F8b: Canonical Permit2 contract with non-Permit2 primaryType "Permit" -> BLOCKED!
  const badPermit2Primary = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "Permit",
        types: { Permit: [{ name: "spender", type: "address" }, { name: "value", type: "uint256" }] },
        message: { spender: ATTACKER, value: "100", deadline: futureExp },
      }),
    ],
    "eip155:1"
  );
  assert.equal(badPermit2Primary.malformedPermit, true);
  assert.ok(
    badPermit2Primary.blockReasons.some((r) => /unsupported or spoofed Permit2 primaryType/i.test(r))
  );

  // F8c: Canonical Permit2 `PermitSingle` whose `types.PermitSingle` omits `details` or declares `permitted` -> BLOCKED!
  const badPermit2Types = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: calldataDecoders.CANONICAL_PERMIT2_CONTRACT,
        },
        primaryType: "PermitSingle",
        types: {
          PermitSingle: [
            { name: "permitted", type: "TokenPermissions" },
            { name: "spender", type: "address" },
          ],
        },
        message: {
          spender: ATTACKER,
          sigDeadline: futureExp,
          details: { token: ETH_USDC, amount: "100", expiration: futureExp, nonce: "0" },
        },
      }),
    ],
    "eip155:1"
  );
  assert.equal(badPermit2Types.malformedPermit, true);
  assert.ok(
    badPermit2Types.blockReasons.some((r) => /types\["PermitSingle"\].*missing required "details"/i.test(r))
  );

  // F8d: ERC2612 Permit with decoy `details` -> BLOCKED!
  const decoyErc2612 = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: { name: "USD Coin", chainId: 1, verifyingContract: ETH_USDC },
        primaryType: "Permit",
        message: {
          spender: ATTACKER,
          value: "1000000",
          deadline: futureExp,
          details: { token: ETH_USDC, amount: "1", expiration: futureExp },
        },
      }),
    ],
    "eip155:1"
  );
  assert.equal(decoyErc2612.malformedPermit, true);
  assert.ok(decoyErc2612.blockReasons.some((r) => /Conflicting cross-variant/i.test(r)));

  // --- F9 [LOW]: DAI Permit `expiry === 0` renders as never expires! ---
  const daiZeroExpiry = calldataDecoders.inspectTypedDataRequest(
    [
      TEST_USER,
      JSON.stringify({
        domain: {
          name: "Dai Stablecoin",
          chainId: 1,
          verifyingContract: "0x6b175474e89094c44da98b954eedeac495271d0f",
        },
        primaryType: "Permit",
        message: {
          holder: TEST_USER,
          spender: ATTACKER,
          nonce: "0",
          expiry: "0",
          allowed: true,
        },
      }),
    ],
    "eip155:1"
  );
  assert.equal(daiZeroExpiry.permitKind, "DaiPermit");
  assert.equal(daiZeroExpiry.malformedPermit, false);
  assert.equal(daiZeroExpiry.deadlineHuman, "0 (Never expires — infinite DAI permit)");

  // --- F10 [LOW]: OracleBridge approve() with bad tag40 checksum STILL surfaces isHighRisk & riskMessage! ---
  const badApproveTag = tag40Mod.deriveTag40Bytes(
    new Uint8Array(32).fill(9),
    4314,
    tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR
  );
  const selApprove = Buffer.from(fortitudeCrypto.fip4Selector("approve(tag40,uint256)")).toString("hex");
  const approveArgs = new Uint8Array(72);
  approveArgs.set(badApproveTag, 0);
  approveArgs[40] = 50; // finite (non-unlimited!) amount = 50
  const assembledBadApprove = oracleBridge.assembleAndValidateWriteCall(
    {
      writeSessionId: "ws_f10",
      contractAddress: tokens.DEFAULT_FORT_TFRC20_ADDR,
      methodSignature: "approve(tag40,uint256)",
      selectorHex: selApprove,
      calldataHex: Buffer.from(approveArgs).toString("hex"),
    },
    { chainId: 4314 }
  );
  assert.equal(assembledBadApprove.decodedFrc20?.tag40ChecksumValid, false);
  assert.equal(assembledBadApprove.isHighRisk, true);
  assert.ok(
    assembledBadApprove.riskWarnings.some((w) => /checksum does NOT match/i.test(w)),
    `Expected checksum warning in riskWarnings, got: ${JSON.stringify(assembledBadApprove.riskWarnings)}`
  );
});
