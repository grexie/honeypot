import React, { useEffect, useState } from "react";
import { ArrowDownUp, ArrowRightLeft, Clock, RefreshCw, ShieldAlert } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import {
  encodeErc20Approve,
  formatTokenBalance,
  parseTokenAmount,
  signEvmTransaction,
} from "../crypto/evm";
import { DEFAULT_NETWORKS, type NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  getErc20Allowance,
  getEvmTxParams,
  waitForEvmTransactionReceipt,
} from "../services/rpc";
import {
  fetchBridgeStatus,
  fetchSwapOrBridgeQuote,
  isAllowedLifiRouter,
  MAX_BRIDGE_GAS_LIMIT,
  MAX_SWAP_GAS_LIMIT,
  type SwapBridgeQuote,
} from "../services/swapBridge";
import { getTokensForChain, NATIVE_ZERO, type TokenConfig } from "../services/tokens";

interface SwapBridgePanelProps {
  mode: "swap" | "bridge";
  activeNetwork: NetworkConfig;
  account: DerivedWalletAccount;
  balances: Record<string, bigint>;
  customTokens: any[];
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onTxSubmitted: (rec: {
    type: "swap" | "bridge" | "approve";
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    txHash: string;
  }) => void;
}

export const SwapBridgePanel: React.FC<SwapBridgePanelProps> = ({
  mode,
  activeNetwork,
  account,
  balances,
  customTokens,
  onAuthorizeAction,
  onTxSubmitted,
}) => {
  const swappableNets = DEFAULT_NETWORKS.filter((n) => n.supportsSwap);
  const initialFromNet = activeNetwork.supportsSwap ? activeNetwork : swappableNets[0];
  const initialToNet =
    mode === "bridge"
      ? swappableNets.find((n) => n.key !== initialFromNet.key) ?? swappableNets[1]
      : initialFromNet;

  const [fromChainKey, setFromChainKey] = useState(initialFromNet.key);
  const [toChainKey, setToChainKey] = useState(initialToNet.key);

  const fromNetwork = swappableNets.find((n) => n.key === fromChainKey) ?? swappableNets[0];
  const toNetwork =
    mode === "swap"
      ? fromNetwork
      : swappableNets.find((n) => n.key === toChainKey) ?? swappableNets[1];

  const fromTokens = getTokensForChain(fromNetwork.key, customTokens);
  const toTokens = getTokensForChain(toNetwork.key, customTokens);

  const [fromTokenAddr, setFromTokenAddr] = useState(fromTokens[0]?.address ?? "native");
  const [toTokenAddr, setToTokenAddr] = useState(
    (mode === "swap" ? fromTokens[1]?.address : toTokens[0]?.address) ?? "native"
  );
  const [amountIn, setAmountIn] = useState("0.05");
  const [slippagePct, setSlippagePct] = useState(0.5);

  const [quote, setQuote] = useState<SwapBridgeQuote | null>(null);
  const [highImpactConfirmed, setHighImpactConfirmed] = useState(false);
  const [quoting, setQuoting] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [bridgeTrack, setBridgeTrack] = useState<{
    txHash: string;
    fromChainId: number;
    toChainId: number;
    bridge?: string;
    status: string;
    substatus?: string;
    receivingTxHash?: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Poll live cross-chain bridge settlement via `/api/bridge/status` (`INTERCHAIN-001`)
  useEffect(() => {
    if (!bridgeTrack || bridgeTrack.status === "DONE" || bridgeTrack.status === "FAILED") {
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const res = await fetchBridgeStatus({
          txHash: bridgeTrack.txHash,
          fromChainId: bridgeTrack.fromChainId,
          toChainId: bridgeTrack.toChainId,
          bridge: bridgeTrack.bridge,
        });
        if (!cancelled) {
          setBridgeTrack((prev) =>
            prev
              ? {
                  ...prev,
                  status: res.status,
                  substatus: res.substatus,
                  receivingTxHash: res.receivingTxHash ?? prev.receivingTxHash,
                }
              : null
          );
        }
      } catch {
        // retry on next tick
      }
    };
    const timer = window.setInterval(() => void poll(), 10_000);
    void poll();
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [bridgeTrack?.txHash, bridgeTrack?.status]);

  useEffect(() => {
    const fToks = getTokensForChain(fromNetwork.key, customTokens);
    if (!fToks.some((t) => t.address === fromTokenAddr)) {
      setFromTokenAddr(fToks[0]?.address ?? "native");
    }
  }, [fromNetwork.key, customTokens, fromTokenAddr]);

  useEffect(() => {
    if (mode === "swap") {
      setToChainKey(fromNetwork.key);
      const tToks = getTokensForChain(fromNetwork.key, customTokens);
      if (toTokenAddr === fromTokenAddr && tToks.length > 1) {
        const alt = tToks.find((t) => t.address !== fromTokenAddr);
        if (alt) setToTokenAddr(alt.address);
      }
    } else if (toChainKey === fromNetwork.key) {
      const other = swappableNets.find((n) => n.key !== fromNetwork.key);
      if (other) setToChainKey(other.key);
    }
  }, [mode, fromNetwork.key, toChainKey, fromTokenAddr, toTokenAddr, customTokens]);

  const fromToken: TokenConfig =
    fromTokens.find((t) => t.address === fromTokenAddr) ?? fromTokens[0];
  const toToken: TokenConfig = toTokens.find((t) => t.address === toTokenAddr) ?? toTokens[0];

  const handleGetQuote = async () => {
    setError(null);
    setStatusMsg(null);
    setQuote(null);
    setHighImpactConfirmed(false);
    if (!account.evmAddress) {
      setError("Swaps & bridges require an account with an EVM address.");
      return;
    }
    let raw: bigint;
    try {
      raw = parseTokenAmount(amountIn, fromToken.decimals);
      if (raw <= 0n) throw new Error("Enter an amount greater than zero.");
    } catch (e: any) {
      setError(e?.message || "Invalid amount.");
      return;
    }

    setQuoting(true);
    try {
      const q = await fetchSwapOrBridgeQuote({
        fromNetwork,
        toNetwork,
        fromToken,
        toToken,
        fromAmountRaw: raw,
        fromAddress: account.evmAddress,
        slippagePct,
      });
      setQuote(q);
    } catch (e: any) {
      setError(e?.message || "Could not fetch swap/bridge quote.");
    } finally {
      setQuoting(false);
    }
  };

  const handleExecute = async () => {
    if (!quote) return;
    if (!account.evmAddress || !account.evmPrivateKeyHex) {
      setError("Swaps & bridges require an account with an EVM private key.");
      return;
    }
    const evmAddress = account.evmAddress;
    const evmPrivateKeyHex = account.evmPrivateKeyHex;
    setError(null);
    const quoteAgeMs = Date.now() - quote.fetchedAt;
    if (quoteAgeMs > 60_000) {
      setError("Quote expired (>60s old). Refresh the quote before signing.");
      return;
    }
    const impactUnavailable = quote.priceImpactPct === undefined;
    const impactNum = !impactUnavailable ? Number(quote.priceImpactPct) : 0;
    const requiresRiskAck = impactUnavailable || (Number.isFinite(impactNum) && impactNum > 5);
    if (requiresRiskAck && !highImpactConfirmed) {
      setError(
        impactUnavailable
          ? "USD price impact is unavailable for this route. Check the confirmation box before proceeding."
          : "High price impact (>5%). Check the confirmation box before proceeding."
      );
      return;
    }
    let userAmountRaw: bigint;
    try {
      userAmountRaw = parseTokenAmount(amountIn, fromToken.decimals);
    } catch {
      setError("Invalid input amount.");
      return;
    }
    const expectedFromTokenAddr = (
      fromToken.kind === "native" ? NATIVE_ZERO : fromToken.address
    ).toLowerCase();
    const expectedToTokenAddr = (
      toToken.kind === "native" ? NATIVE_ZERO : toToken.address
    ).toLowerCase();
    // Re-verify all bound quote parameters & allowlisted router before signing ([HP-06]).
    if (quote.fromAddress.toLowerCase() !== evmAddress.toLowerCase()) {
      setError("Active account changed since quote was fetched. Please refresh quote.");
      return;
    }
    if (quote.fromChainId !== fromNetwork.chainId || quote.toChainId !== toNetwork.chainId) {
      setError("Selected source/destination network changed since quote was fetched. Please refresh quote.");
      return;
    }
    if (
      quote.fromTokenAddress !== expectedFromTokenAddr ||
      quote.toTokenAddress !== expectedToTokenAddr
    ) {
      setError("Selected token pair changed since quote was fetched. Please refresh quote.");
      return;
    }
    if (BigInt(quote.fromAmount) !== userAmountRaw) {
      setError("Quote input amount no longer matches form amount. Please refresh quote.");
      return;
    }
    if (BigInt(quote.toAmountMin) <= 0n) {
      setError("Quote minimum received amount is zero. Refusing to sign.");
      return;
    }
    if (quote.transactionRequest.chainId !== fromNetwork.chainId) {
      setError("Quote chainId does not match the selected source network.");
      return;
    }
    if (!isAllowedLifiRouter(fromNetwork.chainId, quote.transactionRequest.to)) {
      setError("Quote router address is not in Honeypot's audited LI.FI router allowlist.");
      return;
    }
    if (
      quote.approvalAddress &&
      !isAllowedLifiRouter(fromNetwork.chainId, quote.approvalAddress)
    ) {
      setError("Quote approval spender is not in Honeypot's audited LI.FI router allowlist.");
      return;
    }
    setExecuting(true);
    try {
      setStatusMsg("Confirm with your Passkey to sign transaction...");
      await onAuthorizeAction(mode === "bridge" ? "Bridge tokens" : "Swap tokens");
      const amountRaw = BigInt(quote.fromAmount);

      // 1. Check & submit ERC-20 approval if needed (exact MetaMask Swap/Bridge mechanic!)
      if (fromToken.kind === "erc20" && quote.approvalAddress) {
        setStatusMsg(`Checking ${fromToken.symbol} allowance...`);
        const allowance = await getErc20Allowance(
          fromNetwork,
          fromToken.address as `0x${string}`,
          evmAddress,
          quote.approvalAddress
        );
        if (allowance < amountRaw) {
          setStatusMsg(`Signing ${fromToken.symbol} approval for ${quote.toolName}...`);
          const approveData = encodeErc20Approve(quote.approvalAddress, amountRaw);
          const appParams = await getEvmTxParams(fromNetwork, evmAddress, {
            to: fromToken.address as `0x${string}`,
            data: approveData,
          });
          const signedApp = await signEvmTransaction(evmPrivateKeyHex, {
            chainId: fromNetwork.chainId,
            to: fromToken.address as `0x${string}`,
            data: approveData,
            nonce: appParams.nonce,
            gas: appParams.gas,
            maxFeePerGas: appParams.maxFeePerGas,
            maxPriorityFeePerGas: appParams.maxPriorityFeePerGas,
          });
          const appHash = await broadcastEvmRawTx(fromNetwork, signedApp);
          onTxSubmitted({
            type: "approve",
            chainKey: fromNetwork.key,
            chainName: fromNetwork.shortName,
            summary: `Approve ${fromToken.symbol} for ${quote.toolName}`,
            amount: amountIn,
            symbol: fromToken.symbol,
            txHash: appHash,
          });
          setStatusMsg("Approval submitted! Waiting for on-chain receipt...");
          await waitForEvmTransactionReceipt(fromNetwork, appHash, 90_000);
          if (Date.now() - quote.fetchedAt > 60_000) {
            throw new Error(
              "Quote expired while waiting for ERC-20 approval to confirm. Refresh your quote before executing."
            );
          }
        }
      }

      // 2. Sign & broadcast aggregated swap / bridge transaction locally
      setStatusMsg(`Signing ${mode} via ${quote.toolName}...`);
      const val = BigInt(quote.transactionRequest.value || "0x0");
      const txParams = await getEvmTxParams(fromNetwork, evmAddress, {
        to: quote.transactionRequest.to,
        value: val,
        data: quote.transactionRequest.data,
      });
      const maxGas = mode === "swap" ? MAX_SWAP_GAS_LIMIT : MAX_BRIDGE_GAS_LIMIT;
      // Only prefer local RPC estimate when `eth_estimateGas` actually succeeded (NOT on the 180k
      // pre-approval fallback), capping strictly at `maxGas` (`INTERCHAIN-001` B1)!
      const localEstimated = txParams.gasEstimated ? (txParams.gas * 120n) / 100n : 0n;
      const quotedGas = quote.transactionRequest.gasLimit
        ? BigInt(quote.transactionRequest.gasLimit)
        : 0n;
      const gas =
        localEstimated > 0n
          ? quotedGas > 0n && localEstimated > quotedGas
            ? quotedGas
            : localEstimated
          : quotedGas > 0n
            ? quotedGas
            : txParams.gas;
      if (gas <= 0n || gas > maxGas) {
        throw new Error(
          `Swap/bridge gas limit (${gas.toString()}) exceeds safe ceiling (${maxGas.toString()}).`
        );
      }

      const signed = await signEvmTransaction(evmPrivateKeyHex, {
        chainId: fromNetwork.chainId,
        to: quote.transactionRequest.to,
        value: val,
        data: quote.transactionRequest.data,
        nonce: txParams.nonce,
        gas,
        maxFeePerGas: txParams.maxFeePerGas,
        maxPriorityFeePerGas: txParams.maxPriorityFeePerGas,
      });
      const txHash = await broadcastEvmRawTx(fromNetwork, signed);

      onTxSubmitted({
        type: mode,
        chainKey: fromNetwork.key,
        chainName: fromNetwork.shortName,
        summary:
          mode === "swap"
            ? `Swap ${amountIn} ${fromToken.symbol} → ${toToken.symbol} (${quote.toolName})`
            : `Bridge ${amountIn} ${fromToken.symbol} (${fromNetwork.shortName} → ${toNetwork.shortName})`,
        amount: amountIn,
        symbol: fromToken.symbol,
        txHash,
      });
      if (mode === "bridge") {
        setBridgeTrack({
          txHash,
          fromChainId: fromNetwork.chainId,
          toChainId: toNetwork.chainId,
          bridge: quote.tool,
          status: "PENDING",
        });
      }
      setStatusMsg(`Submitted! Tx Hash: ${txHash}`);
      setQuote(null);
    } catch (e: any) {
      setError(e?.message || "Execution failed.");
    } finally {
      setExecuting(false);
    }
  };

  const fromBal = fromNetwork.key === activeNetwork.key ? balances[fromToken.address] ?? 0n : null;

  return (
    <div className="ph-no-capture" data-pii="true">
      {!activeNetwork.supportsSwap && (
        <div className="hp-alert" style={{ fontSize: "0.78rem" }}>
          <ShieldAlert size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Mainnet DEX Swap &amp; Cross-Chain Bridge routes run across Ethereum, Base, BSC, Polygon,
          Arbitrum, Optimism &amp; Avalanche using your same BIP-44 EVM account.
        </div>
      )}

      {error && <div className="hp-alert error">{error}</div>}
      {statusMsg && <div className="hp-alert success">{statusMsg}</div>}
      {bridgeTrack && (
        <div className="hp-card-box" style={{ fontSize: "0.78rem", borderColor: "var(--border-strong)" }}>
          <div className="hp-row">
            <strong>Bridge Delivery Status</strong>
            <span
              className={`hp-badge ${
                bridgeTrack.status === "DONE"
                  ? "green"
                  : bridgeTrack.status === "FAILED"
                    ? "red"
                    : "purple"
              }`}
            >
              {bridgeTrack.status}
              {bridgeTrack.substatus ? ` (${bridgeTrack.substatus})` : ""}
            </span>
          </div>
          <div className="hp-mono hp-muted" style={{ fontSize: "0.7rem", wordBreak: "break-all", marginTop: 4 }}>
            Source Tx: {bridgeTrack.txHash}
          </div>
          {bridgeTrack.receivingTxHash && (
            <div className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all", marginTop: 4, color: "var(--success)" }}>
              Destination Tx: {bridgeTrack.receivingTxHash}
            </div>
          )}
        </div>
      )}

      <div className="hp-card-box">
        <div className="hp-row" style={{ marginBottom: 8 }}>
          <span className="hp-label" style={{ marginBottom: 0 }}>
            {mode === "swap" ? "Swap From" : "Source Network & Asset"}
          </span>
          {fromBal !== null && (
            <span className="hp-muted hp-mono" style={{ fontSize: "0.74rem" }}>
              Bal: {formatTokenBalance(fromBal, fromToken.decimals)} {fromToken.symbol}
            </span>
          )}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginBottom: 8 }}>
          <select
            className="hp-select"
            value={fromNetwork.key}
            onChange={(e) => {
              setFromChainKey(e.target.value);
              setQuote(null);
            }}
          >
            {swappableNets.map((n) => (
              <option key={n.key} value={n.key}>
                {n.shortName}
              </option>
            ))}
          </select>

          <select
            className="hp-select"
            value={fromToken.address}
            onChange={(e) => {
              setFromTokenAddr(e.target.value);
              setQuote(null);
            }}
          >
            {fromTokens.map((t) => (
              <option key={t.address} value={t.address}>
                {t.symbol}
              </option>
            ))}
          </select>
        </div>

        <input
          className="hp-input hp-mono"
          value={amountIn}
          onChange={(e) => {
            setAmountIn(e.target.value);
            setQuote(null);
          }}
          placeholder="0.00"
        />
      </div>

      <div style={{ display: "flex", justifyContent: "center", margin: "-6px 0 6px" }}>
        <button
          type="button"
          className="hp-icon-btn"
          title="Flip direction"
          onClick={() => {
            if (mode === "bridge") {
              setFromChainKey(toNetwork.key);
              setToChainKey(fromNetwork.key);
            } else {
              const prevFrom = fromTokenAddr;
              setFromTokenAddr(toTokenAddr);
              setToTokenAddr(prevFrom);
            }
            setQuote(null);
          }}
        >
          {mode === "swap" ? <ArrowDownUp size={15} /> : <ArrowRightLeft size={15} />}
        </button>
      </div>

      <div className="hp-card-box">
        <div className="hp-row" style={{ marginBottom: 8 }}>
          <span className="hp-label" style={{ marginBottom: 0 }}>
            {mode === "swap" ? "Swap To" : "Destination Network & Asset"}
          </span>
          <span className="hp-muted" style={{ fontSize: "0.74rem" }}>
            Slippage: {slippagePct}%
          </span>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
          <select
            className="hp-select"
            value={toNetwork.key}
            disabled={mode === "swap"}
            onChange={(e) => {
              setToChainKey(e.target.value);
              setQuote(null);
            }}
          >
            {swappableNets.map((n) => (
              <option key={n.key} value={n.key}>
                {n.shortName}
              </option>
            ))}
          </select>

          <select
            className="hp-select"
            value={toToken.address}
            onChange={(e) => {
              setToTokenAddr(e.target.value);
              setQuote(null);
            }}
          >
            {toTokens.map((t) => (
              <option key={t.address} value={t.address}>
                {t.symbol}
              </option>
            ))}
          </select>
        </div>

        <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
          {[0.5, 1, 3].map((s) => (
            <button
              key={s}
              type="button"
              className="hp-pill-btn"
              style={{
                padding: "4px 10px",
                fontSize: "0.73rem",
                borderColor: slippagePct === s ? "var(--honey)" : "var(--border)",
                color: slippagePct === s ? "var(--honey-bright)" : "var(--text-muted)",
              }}
              onClick={() => {
                setSlippagePct(s);
                setQuote(null);
              }}
            >
              {s}%
            </button>
          ))}
        </div>
      </div>

      {quote && (
        <div className="hp-card-box" style={{ borderColor: "var(--border-strong)" }}>
          <div className="hp-row" style={{ marginBottom: 8 }}>
            <span className="hp-badge green">Best Route: {quote.toolName}</span>
            <span className="hp-muted" style={{ fontSize: "0.75rem", display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Clock size={12} /> ~{quote.estimatedDurationSec}s
            </span>
          </div>
          <div style={{ fontSize: "1.25rem", fontWeight: 700, marginBottom: 8 }} className="hp-mono">
            ≈ {formatTokenBalance(BigInt(quote.toAmount), quote.toTokenDecimals, 6)}{" "}
            {quote.toTokenSymbol}
          </div>
          <div style={{ fontSize: "0.77rem", display: "flex", flexDirection: "column", gap: 4 }} className="hp-muted">
            <div className="hp-row">
              <span>Minimum received</span>
              <span className="hp-mono">
                {formatTokenBalance(BigInt(quote.toAmountMin), quote.toTokenDecimals, 6)}{" "}
                {quote.toTokenSymbol}
              </span>
            </div>
            <div className="hp-row">
              <span>Estimated Gas / Protocol Fee</span>
              <span className="hp-mono">
                ${quote.gasUsd} gas, ${quote.feeUsd} fee
              </span>
            </div>
            {(() => {
              const txVal = BigInt(quote.transactionRequest.value || "0x0");
              const extraNative =
                fromToken.kind === "native"
                  ? txVal > BigInt(quote.fromAmount)
                    ? txVal - BigInt(quote.fromAmount)
                    : 0n
                  : txVal;
              if (extraNative <= 0n) return null;
              return (
                <div className="hp-row" style={{ color: "var(--honey-bright)", fontWeight: 600 }}>
                  <span>Extra Native Bridge Fee</span>
                  <span className="hp-mono">
                    {formatTokenBalance(extraNative, 18, 6)} {fromNetwork.symbol}
                  </span>
                </div>
              );
            })()}
            <div className="hp-row">
              <span>Router Contract (to)</span>
              <span className="hp-mono" title={quote.transactionRequest.to}>
                {quote.transactionRequest.to.slice(0, 10)}…{quote.transactionRequest.to.slice(-6)}
              </span>
            </div>
            {fromToken.kind === "erc20" && quote.approvalAddress && (
              <div className="hp-row">
                <span>ERC-20 Approval Spender</span>
                <span className="hp-mono" title={quote.approvalAddress}>
                  {quote.approvalAddress.slice(0, 10)}…{quote.approvalAddress.slice(-6)}
                </span>
              </div>
            )}
            {quote.priceImpactPct !== undefined ? (
              <div className="hp-row">
                <span>Price Impact</span>
                <span
                  className="hp-mono"
                  style={{
                    color: Number(quote.priceImpactPct) > 5 ? "#f87171" : undefined,
                    fontWeight: Number(quote.priceImpactPct) > 5 ? 700 : undefined,
                  }}
                >
                  {quote.priceImpactPct}%
                </span>
              </div>
            ) : (
              <div className="hp-row">
                <span>Price Impact</span>
                <span className="hp-mono" style={{ color: "var(--honey-bright)", fontWeight: 700 }}>
                  Unavailable
                </span>
              </div>
            )}
          </div>
          {(quote.priceImpactPct === undefined || Number(quote.priceImpactPct) > 5) && (
            <div className="hp-alert error" style={{ marginTop: 10, marginBottom: 0, fontSize: "0.75rem" }}>
              <div>
                {quote.priceImpactPct === undefined ? (
                  <>
                    <strong>USD price impact unavailable.</strong> Verify minimum received and router address carefully before signing.
                  </>
                ) : (
                  <>
                    <strong>High price impact ({quote.priceImpactPct}%).</strong> Verify the route before signing.
                  </>
                )}
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={highImpactConfirmed}
                  onChange={(e) => setHighImpactConfirmed(e.target.checked)}
                />
                I understand and want to proceed anyway
              </label>
            </div>
          )}
        </div>
      )}

      {!quote ? (
        <button className="hp-btn-primary" onClick={handleGetQuote} disabled={quoting}>
          <RefreshCw size={16} />
          {quoting ? "Fetching Live Aggregator Quote..." : `Get ${mode === "swap" ? "Swap" : "Bridge"} Quote`}
        </button>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <button
            className="hp-btn-primary"
            onClick={handleExecute}
            disabled={
              executing ||
              ((quote.priceImpactPct === undefined || Number(quote.priceImpactPct) > 5) &&
                !highImpactConfirmed)
            }
          >
            {executing
              ? "Signing & Broadcasting..."
              : `Confirm ${mode === "swap" ? "Swap" : "Bridge"} via ${quote.toolName}`}
          </button>
          <button className="hp-btn-secondary" onClick={handleGetQuote} disabled={quoting || executing}>
            Refresh Quote
          </button>
        </div>
      )}
    </div>
  );
};
