import React, { useEffect, useState } from "react";
import { ArrowDownUp, ArrowRightLeft, Clock, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import {
  encodeErc20Approve,
  formatTokenBalance,
  parseTokenAmount,
  signEvmTransaction,
} from "../crypto/evm";
import {
  formatGwei,
  formatNativeWei,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";
import { DEFAULT_NETWORKS, type NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  fetchSpotUsdPrices,
  getErc20Allowance,
  getEvmTxParams,
  waitForEvmTransactionReceipt,
  type EvmTxParamsResult,
} from "../services/rpc";
import {
  fetchBridgeStatus,
  fetchSwapOrBridgeQuote,
  formatMinReceivedNonZero,
  MAX_BRIDGE_GAS_LIMIT,
  MAX_SWAP_GAS_LIMIT,
  revalidateQuoteBeforeSigning,
  selectSwapBridgeGasLimit,
  SWAP_IMPACT_HARD_BLOCK_PCT,
  SWAP_IMPACT_WARN_PCT,
  SWAP_QUOTE_TTL_MS,
  SWAP_SLIPPAGE_DEFAULT_PCT,
  SWAP_SLIPPAGE_HARD_MAX_PCT,
  SWAP_SLIPPAGE_MIN_PCT,
  SWAP_SLIPPAGE_NORMAL_MAX_PCT,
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

interface SwapFeePreview {
  needsApproval: boolean;
  approveParams?: EvmTxParamsResult;
  swapParams: EvmTxParamsResult;
  combinedEstimatedFeeWei: bigint;
  combinedMaxFeeWei: bigint;
  nativeUsdPrice?: number;
  blockedViolations: string[];
  warnings: string[];
  fetchedAtMs: number;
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
  const [slippageInput, setSlippageInput] = useState(String(SWAP_SLIPPAGE_DEFAULT_PCT));
  const [manualMinInput, setManualMinInput] = useState("");

  const [quote, setQuote] = useState<SwapBridgeQuote | null>(null);
  const [highImpactAck, setHighImpactAck] = useState(false);
  const [highSlippageAck, setHighSlippageAck] = useState(false);
  const [noOracleAck, setNoOracleAck] = useState(false);
  const [acknowledgedFingerprint, setAcknowledgedFingerprint] = useState<string | null>(null);

  const [feePreview, setFeePreview] = useState<SwapFeePreview | null>(null);
  const [feeLoading, setFeeLoading] = useState(false);
  const [feeError, setFeeError] = useState<string | null>(null);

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

  const parsedSlippage = Number(slippageInput);
  const slippageValid =
    Number.isFinite(parsedSlippage) &&
    parsedSlippage >= SWAP_SLIPPAGE_MIN_PCT &&
    parsedSlippage <= SWAP_SLIPPAGE_HARD_MAX_PCT;

  const resetQuoteAndAcks = () => {
    setQuote(null);
    setHighImpactAck(false);
    setHighSlippageAck(false);
    setNoOracleAck(false);
    setAcknowledgedFingerprint(null);
    setFeePreview(null);
    setFeeError(null);
  };

  // Invalidate quote & clear all acknowledgements whenever account, chain, token, amount, slippage, or manual min changes
  useEffect(() => {
    resetQuoteAndAcks();
  }, [
    account.evmAddress,
    fromChainKey,
    toChainKey,
    fromTokenAddr,
    toTokenAddr,
    amountIn,
    slippageInput,
    manualMinInput,
    mode,
  ]);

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

  // Preview combined EVM approval + swap/bridge fees BEFORE Passkey confirmation (`H2` / `P1-5`)
  const loadFeePreview = async (q: SwapBridgeQuote): Promise<SwapFeePreview | null> => {
    if (!account.evmAddress) return null;
    setFeeLoading(true);
    setFeeError(null);
    try {
      const evmAddress = account.evmAddress;
      const amountRaw = BigInt(q.fromAmount);
      let needsApproval = false;
      let approveParams: EvmTxParamsResult | undefined;

      if (fromToken.kind === "erc20" && q.approvalAddress) {
        const allowance = await getErc20Allowance(
          fromNetwork,
          fromToken.address as `0x${string}`,
          evmAddress,
          q.approvalAddress
        );
        if (allowance < amountRaw) {
          needsApproval = true;
          const approveData = encodeErc20Approve(q.approvalAddress, amountRaw);
          approveParams = await getEvmTxParams(
            fromNetwork,
            evmAddress,
            { to: fromToken.address as `0x${string}`, data: approveData },
            { txType: "erc20_approve", throwOnCapExceeded: false, allowRevertFallback: true }
          );
        }
      }

      const val = BigInt(q.transactionRequest.value || "0x0");
      const maxGas = mode === "swap" ? MAX_SWAP_GAS_LIMIT : MAX_BRIDGE_GAS_LIMIT;
      const quotedGas = q.transactionRequest.gasLimit
        ? BigInt(q.transactionRequest.gasLimit)
        : undefined;
      const rawSwapParams = await getEvmTxParams(
        fromNetwork,
        evmAddress,
        {
          to: q.transactionRequest.to,
          value: val,
          data: q.transactionRequest.data,
        },
        {
          txType: mode === "swap" ? "swap" : "bridge",
          // Before ERC-20 approval lands on-chain, eth_estimateGas on the swap tx may revert;
          // use quote's bounded gasLimit for fee preview when approval is pending.
          gasOverride: needsApproval && quotedGas && quotedGas <= maxGas ? quotedGas : undefined,
          allowRevertFallback: true,
          transferValueWei: val > 0n ? val : undefined,
          throwOnCapExceeded: false,
        }
      );
      // F5: Use the exact same gas-selection logic in preview and execution (no double margin).
      let swapParams = rawSwapParams;
      try {
        const selectedGas = selectSwapBridgeGasLimit({
          txParams: rawSwapParams,
          quotedGas,
          maxGas,
        });
        if (selectedGas !== rawSwapParams.gas) {
          const effPerGas =
            rawSwapParams.feeType === "eip1559"
              ? rawSwapParams.maxFeePerGas
              : rawSwapParams.gasPrice ?? rawSwapParams.maxFeePerGas;
          const estPerGas =
            rawSwapParams.feeType === "eip1559"
              ? (rawSwapParams.baseFeePerGas ?? rawSwapParams.maxFeePerGas) +
                rawSwapParams.maxPriorityFeePerGas
              : rawSwapParams.gasPrice ?? rawSwapParams.maxFeePerGas;
          swapParams = {
            ...rawSwapParams,
            gas: selectedGas,
            estimatedFeeWei: selectedGas * estPerGas + rawSwapParams.l1DataFeeWei,
            maxFeeWei: selectedGas * effPerGas + rawSwapParams.l1DataFeeWei,
          };
        }
      } catch {
        // Keep rawSwapParams so blockedViolations displays cap failure cleanly
      }

      let nativeUsdPrice: number | undefined;
      if (fromNetwork.llamaPriceKey) {
        const prices = await fetchSpotUsdPrices([fromNetwork.llamaPriceKey]).catch(
          () => ({} as Record<string, number>)
        );
        nativeUsdPrice = prices[fromNetwork.llamaPriceKey];
      }

      const blockedViolations: string[] = [
        ...(approveParams && !approveParams.feeCheck.ok
          ? approveParams.feeCheck.violations.map((v) => `Approval: ${v}`)
          : []),
        ...(!swapParams.feeCheck.ok
          ? swapParams.feeCheck.violations.map((v) => `${mode === "bridge" ? "Bridge" : "Swap"}: ${v}`)
          : []),
      ];
      const warnings: string[] = [
        ...(approveParams?.feeCheck.warnings ?? []),
        ...swapParams.feeCheck.warnings,
      ];
      if (!needsApproval && swapParams.simulationReverted) {
        warnings.push(
          `Simulation warning: eth_estimateGas reverted (${swapParams.revertReason || "execution reverted"}).`
        );
      }

      const preview: SwapFeePreview = {
        needsApproval,
        approveParams,
        swapParams,
        combinedEstimatedFeeWei:
          (approveParams?.estimatedFeeWei ?? 0n) + swapParams.estimatedFeeWei,
        combinedMaxFeeWei: (approveParams?.maxFeeWei ?? 0n) + swapParams.maxFeeWei,
        nativeUsdPrice,
        blockedViolations,
        warnings,
        fetchedAtMs: Date.now(),
      };
      setFeePreview(preview);
      return preview;
    } catch (e: any) {
      setFeeError(e?.message || "Failed to estimate EVM network fees.");
      setFeePreview(null);
      return null;
    } finally {
      setFeeLoading(false);
    }
  };

  const handleGetQuote = async () => {
    setError(null);
    setStatusMsg(null);
    resetQuoteAndAcks();
    if (!account.evmAddress) {
      setError("Swaps & bridges require an account with an EVM address.");
      return;
    }
    if (!slippageValid) {
      setError(
        `Slippage must be between ${SWAP_SLIPPAGE_MIN_PCT}% and ${SWAP_SLIPPAGE_HARD_MAX_PCT}%.`
      );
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

    let manualMinRaw: bigint | undefined;
    if (manualMinInput.trim()) {
      try {
        manualMinRaw = parseTokenAmount(manualMinInput.trim(), toToken.decimals);
        if (manualMinRaw <= 0n) {
          throw new Error("Manual minimum output must be greater than zero.");
        }
      } catch (e: any) {
        setError(e?.message || "Invalid manual minimum output.");
        return;
      }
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
        slippagePct: parsedSlippage,
        manualMinBaseUnits: manualMinRaw,
        allowUnavailablePreview: true,
      });
      setQuote(q);
      void loadFeePreview(q);
    } catch (e: any) {
      setError(e?.message || "Could not fetch swap/bridge quote.");
    } finally {
      setQuoting(false);
    }
  };

  const parseManualMinRaw = (): bigint | undefined => {
    if (!manualMinInput.trim()) return undefined;
    try {
      const v = parseTokenAmount(manualMinInput.trim(), toToken.decimals);
      return v > 0n ? v : undefined;
    } catch {
      return undefined;
    }
  };

  const handleToggleAck = (
    setter: React.Dispatch<React.SetStateAction<boolean>>,
    checked: boolean
  ) => {
    setter(checked);
    if (checked && quote) {
      setAcknowledgedFingerprint(quote.txFingerprint);
    }
  };

  const handleExecute = async () => {
    if (!quote) return;
    if (!account.evmAddress || !account.evmPrivateKeyHex) {
      setError("Swaps & bridges require an account with an EVM private key.");
      return;
    }
    if (!feePreview) {
      setError("Network fee preview is required before signing. Wait for fee estimate or refresh quote.");
      return;
    }
    if (feePreview.blockedViolations.length > 0) {
      setError(`Blocked by EVM fee policy: ${feePreview.blockedViolations.join(" ")}`);
      return;
    }
    if (quote.hardBlockReason) {
      setError(quote.hardBlockReason);
      return;
    }

    const evmAddress = account.evmAddress;
    const evmPrivateKeyHex = account.evmPrivateKeyHex;
    setError(null);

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
    const manualMinRaw = parseManualMinRaw();

    const revalidateNow = () =>
      revalidateQuoteBeforeSigning({
        quote,
        activeEvmAddress: evmAddress,
        fromChainId: fromNetwork.chainId,
        toChainId: toNetwork.chainId,
        fromTokenAddr: expectedFromTokenAddr,
        toTokenAddr: expectedToTokenAddr,
        fromAmountRaw: userAmountRaw,
        slippagePct: parsedSlippage,
        manualMinBaseUnits: manualMinRaw,
        acknowledgedFingerprint,
        highSlippageAck,
        highImpactAck,
        noOracleAck,
      });

    // Pre-authorization full revalidation (`H1` + `P2-8`)
    try {
      revalidateNow();
    } catch (valErr: any) {
      setError(valErr?.message || "Quote revalidation failed.");
      return;
    }

    // Bind user-confirmed maximum fees BEFORE Passkey authorization (`H2` / `P1-5`)
    const confirmedAtMs = Date.now();
    const confirmedApproveMaxFeeWei = feePreview.approveParams?.maxFeeWei ?? 0n;
    const confirmedSwapMaxFeeWei = feePreview.swapParams.maxFeeWei;

    setExecuting(true);
    try {
      setStatusMsg("Confirm with your Passkey to sign transaction...");
      await onAuthorizeAction(mode === "bridge" ? "Bridge tokens" : "Swap tokens");
      const amountRaw = BigInt(quote.fromAmount);

      // 1. Check & submit ERC-20 approval if needed — re-verify quote + calldata + TTL IMMEDIATELY before approval!
      if (fromToken.kind === "erc20" && quote.approvalAddress) {
        setStatusMsg(`Checking ${fromToken.symbol} allowance...`);
        const allowance = await getErc20Allowance(
          fromNetwork,
          fromToken.address as `0x${string}`,
          evmAddress,
          quote.approvalAddress
        );
        if (allowance < amountRaw) {
          revalidateNow();
          if (confirmedApproveMaxFeeWei <= 0n) {
            throw new Error(
              "ERC-20 approval became required after preview. Refresh quote to preview approval fees."
            );
          }
          setStatusMsg(`Signing ${fromToken.symbol} approval for ${quote.toolName}...`);
          const approveData = encodeErc20Approve(quote.approvalAddress, amountRaw);
          const appParams = await getEvmTxParams(
            fromNetwork,
            evmAddress,
            { to: fromToken.address as `0x${string}`, data: approveData },
            { txType: "erc20_approve" }
          );
          if (appParams.maxFeeWei > confirmedApproveMaxFeeWei) {
            void loadFeePreview(quote);
            throw new Error(
              `Approval network fee increased from ${formatNativeWei(confirmedApproveMaxFeeWei, fromNetwork.symbol)} to ${formatNativeWei(appParams.maxFeeWei, fromNetwork.symbol)}. Review updated fee and confirm again.`
            );
          }
          const approveFeeConfirmation: EvmFeeConfirmation = {
            confirmedMaxFeeWei: confirmedApproveMaxFeeWei,
            chainId: fromNetwork.chainId,
            confirmedAtMs,
            txType: "erc20_approve",
            overrideAllowed: appParams.feeCheck.overrideUsed,
          };
          const signedApp = await signEvmTransaction(
            evmPrivateKeyHex,
            {
              chainId: fromNetwork.chainId,
              to: fromToken.address as `0x${string}`,
              data: approveData,
              nonce: appParams.nonce,
              gas: appParams.gas,
              ...(appParams.feeType === "eip1559"
                ? {
                    maxFeePerGas: appParams.maxFeePerGas,
                    maxPriorityFeePerGas: appParams.maxPriorityFeePerGas,
                  }
                : { gasPrice: appParams.gasPrice ?? appParams.maxFeePerGas }),
              l1DataFeeWei: appParams.l1DataFeeWei,
            },
            approveFeeConfirmation
          );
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
        }
      }

      // 2. Re-run FULL calldata + independent floor + 60s TTL check IMMEDIATELY before swap/bridge signing!
      revalidateNow();

      setStatusMsg(`Signing ${mode} via ${quote.toolName}...`);
      const val = BigInt(quote.transactionRequest.value || "0x0");
      const maxGas = mode === "swap" ? MAX_SWAP_GAS_LIMIT : MAX_BRIDGE_GAS_LIMIT;
      const quotedGas = quote.transactionRequest.gasLimit
        ? BigInt(quote.transactionRequest.gasLimit)
        : undefined;
      const txParams = await getEvmTxParams(
        fromNetwork,
        evmAddress,
        {
          to: quote.transactionRequest.to,
          value: val,
          data: quote.transactionRequest.data,
        },
        {
          txType: mode === "swap" ? "swap" : "bridge",
          allowRevertFallback: false,
        }
      );
      // F5: Reuse `selectSwapBridgeGasLimit` (no duplicate +20% inflation on top of getEvmTxParams's +25%!)
      const gas = selectSwapBridgeGasLimit({ txParams, quotedGas, maxGas });

      const effectivePerGas =
        txParams.feeType === "eip1559"
          ? txParams.maxFeePerGas
          : txParams.gasPrice ?? txParams.maxFeePerGas;
      const finalSwapMaxFeeWei = gas * effectivePerGas + txParams.l1DataFeeWei;
      if (finalSwapMaxFeeWei > confirmedSwapMaxFeeWei) {
        void loadFeePreview(quote);
        throw new Error(
          `Network fee increased from ${formatNativeWei(confirmedSwapMaxFeeWei, fromNetwork.symbol)} to ${formatNativeWei(finalSwapMaxFeeWei, fromNetwork.symbol)}. Review updated fee and confirm again.`
        );
      }

      const swapFeeConfirmation: EvmFeeConfirmation = {
        confirmedMaxFeeWei: confirmedSwapMaxFeeWei,
        chainId: fromNetwork.chainId,
        confirmedAtMs,
        txType: mode === "swap" ? "swap" : "bridge",
        overrideAllowed: txParams.feeCheck.overrideUsed,
      };

      const signed = await signEvmTransaction(
        evmPrivateKeyHex,
        {
          chainId: fromNetwork.chainId,
          to: quote.transactionRequest.to,
          value: val,
          data: quote.transactionRequest.data,
          nonce: txParams.nonce,
          gas,
          ...(txParams.feeType === "eip1559"
            ? {
                maxFeePerGas: txParams.maxFeePerGas,
                maxPriorityFeePerGas: txParams.maxPriorityFeePerGas,
              }
            : { gasPrice: txParams.gasPrice ?? txParams.maxFeePerGas }),
          l1DataFeeWei: txParams.l1DataFeeWei,
        },
        swapFeeConfirmation
      );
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
      resetQuoteAndAcks();
    } catch (e: any) {
      setError(e?.message || "Execution failed.");
    } finally {
      setExecuting(false);
    }
  };

  const fromBal = fromNetwork.key === activeNetwork.key ? balances[fromToken.address] ?? 0n : null;

  const formatUsd = (wei: bigint, usdPrice?: number): string => {
    if (!usdPrice || !Number.isFinite(usdPrice) || usdPrice <= 0) return "";
    const val = (Number(wei) / 1e18) * usdPrice;
    return val < 0.01 && wei > 0n ? " (<$0.01)" : ` (~$${val.toFixed(2)})`;
  };

  const quoteBlockedForSign = Boolean(
    !quote ||
      quote.decodedMinOutBaseUnits <= 0n ||
      quote.hardBlockReason ||
      (quote.independentPriceImpactPct !== undefined &&
        quote.independentPriceImpactPct > SWAP_IMPACT_HARD_BLOCK_PCT) ||
      (quote.requiresHighSlippageAck && !highSlippageAck) ||
      (quote.requiresHighImpactAck && !highImpactAck) ||
      (quote.requiresNoOracleAck && (!noOracleAck || !parseManualMinRaw())) ||
      !feePreview ||
      feeLoading ||
      feePreview.blockedViolations.length > 0
  );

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
            onChange={(e) => setFromChainKey(e.target.value)}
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
            onChange={(e) => setFromTokenAddr(e.target.value)}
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
          onChange={(e) => setAmountIn(e.target.value)}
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
            Slippage: {slippageValid ? `${parsedSlippage}%` : "Invalid"}
          </span>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
          <select
            className="hp-select"
            value={toNetwork.key}
            disabled={mode === "swap"}
            onChange={(e) => setToChainKey(e.target.value)}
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
            onChange={(e) => setToTokenAddr(e.target.value)}
          >
            {toTokens.map((t) => (
              <option key={t.address} value={t.address}>
                {t.symbol}
              </option>
            ))}
          </select>
        </div>

        <div style={{ display: "flex", gap: 6, marginTop: 10, alignItems: "center", flexWrap: "wrap" }}>
          {[0.1, 0.5, 1, 3, 5].map((s) => (
            <button
              key={s}
              type="button"
              className="hp-pill-btn"
              style={{
                padding: "4px 9px",
                fontSize: "0.72rem",
                borderColor: parsedSlippage === s ? "var(--honey)" : "var(--border)",
                color: parsedSlippage === s ? "var(--honey-bright)" : "var(--text-muted)",
              }}
              onClick={() => setSlippageInput(String(s))}
            >
              {s}%
            </button>
          ))}
          <input
            type="number"
            min={SWAP_SLIPPAGE_MIN_PCT}
            max={SWAP_SLIPPAGE_HARD_MAX_PCT}
            step="0.1"
            className="hp-input hp-mono"
            style={{ width: 78, padding: "4px 8px", fontSize: "0.73rem" }}
            value={slippageInput}
            onChange={(e) => setSlippageInput(e.target.value)}
            aria-label="Custom slippage percentage"
            title="Slippage % (0.1% - 10%; >5% requires explicit acknowledgement)"
          />
          <span className="hp-muted" style={{ fontSize: "0.72rem" }}>% max</span>
        </div>

        <div style={{ marginTop: 10 }}>
          <label className="hp-label" style={{ fontSize: "0.72rem", marginBottom: 4 }}>
            Manual Minimum Output ({toToken.symbol}, optional — required if oracle unavailable)
          </label>
          <input
            className="hp-input hp-mono"
            style={{ fontSize: "0.78rem", padding: "6px 10px" }}
            value={manualMinInput}
            onChange={(e) => setManualMinInput(e.target.value)}
            placeholder={`e.g. minimum ${toToken.symbol} you accept`}
          />
        </div>
      </div>

      {quote && (
        <div className="hp-card-box" style={{ borderColor: "var(--border-strong)" }}>
          <div className="hp-row" style={{ marginBottom: 8 }}>
            <span className="hp-badge green">Best Route: {quote.toolName}</span>
            <span className="hp-muted" style={{ fontSize: "0.75rem", display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Clock size={12} /> ~{quote.estimatedDurationSec}s · TTL {Math.round(SWAP_QUOTE_TTL_MS / 1000)}s
            </span>
          </div>

          <div style={{ fontSize: "1.15rem", fontWeight: 700, marginBottom: 8 }} className="hp-mono">
            ≈ {formatTokenBalance(BigInt(quote.toAmount), quote.toTokenDecimals, 6)}{" "}
            {quote.toTokenSymbol}
          </div>

          <div style={{ fontSize: "0.76rem", display: "flex", flexDirection: "column", gap: 5 }} className="hp-muted">
            <div className="hp-row">
              <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                <ShieldCheck size={12} color="#10b981" />
                Minimum received (calldata verified)
              </span>
              <span className="hp-mono" style={{ fontWeight: 700, color: "var(--text)" }}>
                {formatMinReceivedNonZero(
                  quote.decodedMinOutBaseUnits,
                  quote.toTokenDecimals,
                  quote.toTokenSymbol,
                  6
                )}
              </span>
            </div>

            <div className="hp-row">
              <span>Independent Reference Output</span>
              <span className="hp-mono">
                {quote.independentQuote.available && quote.independentQuote.expectedOutBaseUnits !== null
                  ? `${formatMinReceivedNonZero(
                      quote.independentQuote.expectedOutBaseUnits,
                      quote.toTokenDecimals,
                      quote.toTokenSymbol,
                      6
                    )} (${quote.independentQuote.sources.join(" + ")})`
                  : "Unavailable (manual floor required)"}
              </span>
            </div>

            {quote.requiredFloorBaseUnits !== null && (
              <div className="hp-row">
                <span>Enforced Minimum Floor</span>
                <span className="hp-mono">
                  {formatMinReceivedNonZero(
                    quote.requiredFloorBaseUnits,
                    quote.toTokenDecimals,
                    quote.toTokenSymbol,
                    6
                  )}
                </span>
              </div>
            )}

            <div className="hp-row">
              <span>Independent Price Impact</span>
              {quote.independentPriceImpactPct !== undefined ? (
                <span
                  className="hp-mono"
                  style={{
                    color:
                      quote.independentPriceImpactPct > SWAP_IMPACT_WARN_PCT
                        ? "#f87171"
                        : undefined,
                    fontWeight:
                      quote.independentPriceImpactPct > SWAP_IMPACT_WARN_PCT ? 700 : undefined,
                  }}
                >
                  {quote.independentPriceImpactPct.toFixed(2)}%
                </span>
              ) : (
                <span className="hp-mono" style={{ color: "#f87171", fontWeight: 700 }}>
                  Unavailable
                </span>
              )}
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
          </div>

          {/* Combined EVM Network Fee Preview BEFORE Passkey confirmation (`H2` / `P1-5`) */}
          <div
            style={{
              marginTop: 10,
              padding: "8px 10px",
              borderRadius: 8,
              background: "var(--bg-surface-soft)",
              border: "1px solid var(--border)",
              fontSize: "0.74rem",
              display: "flex",
              flexDirection: "column",
              gap: 4,
            }}
          >
            <div className="hp-row">
              <strong>Pre-Sign Network Fee ({fromNetwork.shortName})</strong>
              <button
                type="button"
                style={{
                  background: "none",
                  border: "none",
                  color: "var(--honey-bright)",
                  fontSize: "0.71rem",
                  cursor: "pointer",
                  fontWeight: 600,
                }}
                onClick={() => void loadFeePreview(quote)}
                disabled={feeLoading}
              >
                {feeLoading ? "Estimating…" : "Refresh Fee"}
              </button>
            </div>
            {feeError && <div style={{ color: "#f87171" }}>{feeError}</div>}
            {feePreview && (
              <>
                {feePreview.needsApproval && feePreview.approveParams && (
                  <div className="hp-row hp-muted">
                    <span>ERC-20 Approval Max Fee</span>
                    <span className="hp-mono">
                      {formatNativeWei(feePreview.approveParams.maxFeeWei, fromNetwork.symbol)}
                      {formatUsd(feePreview.approveParams.maxFeeWei, feePreview.nativeUsdPrice)}
                    </span>
                  </div>
                )}
                <div className="hp-row hp-muted">
                  <span>{mode === "bridge" ? "Bridge" : "Swap"} Max Fee</span>
                  <span className="hp-mono">
                    {formatNativeWei(feePreview.swapParams.maxFeeWei, fromNetwork.symbol)}
                    {formatUsd(feePreview.swapParams.maxFeeWei, feePreview.nativeUsdPrice)}
                  </span>
                </div>
                <div className="hp-row" style={{ fontWeight: 700 }}>
                  <span>Combined Max Network Fee</span>
                  <span className="hp-mono">
                    {formatNativeWei(feePreview.combinedMaxFeeWei, fromNetwork.symbol)}
                    {formatUsd(feePreview.combinedMaxFeeWei, feePreview.nativeUsdPrice)}
                  </span>
                </div>
                <div className="hp-row hp-muted">
                  <span>Gas Limit / Max Fee Rate</span>
                  <span className="hp-mono">
                    {feePreview.swapParams.gas.toLocaleString()} · {formatGwei(feePreview.swapParams.maxFeePerGas)}
                  </span>
                </div>
                {feePreview.swapParams.l1DataFeeNote && (
                  <div className="hp-muted" style={{ fontSize: "0.69rem" }}>
                    {feePreview.swapParams.l1DataFeeNote}
                  </div>
                )}
                {feePreview.warnings.map((w, idx) => (
                  <div key={idx} className="hp-alert" style={{ margin: "4px 0 0", fontSize: "0.71rem" }}>
                    {w}
                  </div>
                ))}
                {feePreview.blockedViolations.length > 0 && (
                  <div className="hp-alert error" style={{ margin: "4px 0 0", fontSize: "0.71rem" }}>
                    <strong>Blocked by EVM Fee Policy:</strong> {feePreview.blockedViolations.join(" ")}
                  </div>
                )}
              </>
            )}
          </div>

          {quote.independentQuote.oracleDivergenceWarning && (
            <div className="hp-alert" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
              <strong>Oracle Divergence Notice:</strong> {quote.independentQuote.oracleDivergenceWarning}
            </div>
          )}

          {quote.hardBlockReason && (
            <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.74rem" }}>
              <strong>Execution Blocked:</strong> {quote.hardBlockReason}
            </div>
          )}

          {quote.requiresNoOracleAck && !quote.hardBlockReason && (
            <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.74rem" }}>
              <div>
                <strong>Independent Oracle Price Unavailable.</strong> You entered a manual minimum
                of{" "}
                <span className="hp-mono">
                  {formatMinReceivedNonZero(
                    quote.manualMinBaseUnits ?? 0n,
                    quote.toTokenDecimals,
                    quote.toTokenSymbol
                  )}
                </span>
                . Verify token addresses and minimum output carefully.
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={noOracleAck}
                  onChange={(e) => handleToggleAck(setNoOracleAck, e.target.checked)}
                />
                I understand no independent price oracle verified this quote and accept the manual minimum
              </label>
            </div>
          )}

          {quote.requiresHighImpactAck && (
            <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.74rem" }}>
              <div>
                <strong>High Independent Price Impact ({quote.independentPriceImpactPct?.toFixed(2)}% &gt; {SWAP_IMPACT_WARN_PCT}%).</strong>{" "}
                You may receive significantly less than market value.
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={highImpactAck}
                  onChange={(e) => handleToggleAck(setHighImpactAck, e.target.checked)}
                />
                I understand the high price impact and want to proceed
              </label>
            </div>
          )}

          {quote.requiresHighSlippageAck && (
            <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.74rem" }}>
              <div>
                <strong>High Slippage Tolerance ({quote.slippagePct}% &gt; {SWAP_SLIPPAGE_NORMAL_MAX_PCT}%).</strong>{" "}
                Your trade is exposed to MEV sandwich attacks up to {quote.slippagePct}%.
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={highSlippageAck}
                  onChange={(e) => handleToggleAck(setHighSlippageAck, e.target.checked)}
                />
                I explicitly authorize high slippage ({quote.slippagePct}%) for this exact transaction
              </label>
            </div>
          )}
        </div>
      )}

      {!quote ? (
        <button className="hp-btn-primary" onClick={handleGetQuote} disabled={quoting || !slippageValid}>
          <RefreshCw size={16} />
          {quoting ? "Fetching Quote & Independent Oracles..." : `Get ${mode === "swap" ? "Swap" : "Bridge"} Quote`}
        </button>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <button
            className="hp-btn-primary"
            onClick={handleExecute}
            disabled={executing || quoteBlockedForSign}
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
