import React, { useEffect, useMemo, useState } from "react";
import { ArrowUpRight, Check, Copy, Users, X } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import type { AddressRequestItem, VaultContact } from "../crypto/passkey";
import {
  encodeErc20Transfer,
  formatTokenBalance,
  isValidEvmAddress,
  parseTokenAmount,
  signEvmTransaction,
} from "../crypto/evm";
import {
  buildFortShieldedFrc20Transfer,
  buildFortShieldedTransfer,
  ensureFortZkReady,
  FORT_FRC34_CALL_FEE,
  FORT_SHIELDED_CALL_FEE,
  FORT_SHIELDED_TRANSFER_FEE,
  getFortShieldedAddressString,
  getFortShieldedContractTag40,
  isValidFortShieldedAddress,
  parseFortTag40,
} from "../crypto/fortitude";
import { resolveRequestedAccount } from "../services/accountSelection";
import {
  formatGwei,
  formatNativeWei,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";
import { buildFrc34ShieldedTransferEnvelope } from "../services/frc34";
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  ensureFortNotesForSpend,
  fetchFortConsistentMerklePaths,
  fetchSpotUsdPrices,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  resolvePinnedFortFrc20Contract,
  submitFortitudeTx,
  type EvmTxParamsResult,
} from "../services/rpc";
import type { TokenConfig } from "../services/tokens";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface SendModalProps {
  network: NetworkConfig;
  account: DerivedWalletAccount;
  accounts?: DerivedWalletAccount[];
  tokens: TokenConfig[];
  balances: Record<string, bigint>;
  contacts?: VaultContact[];
  initialToken?: TokenConfig;
  onRequestMissingTag40?: (preset: AddressRequestItem) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onClose: () => void;
  onSuccess: (record: {
    txHash: string;
    to: string;
    amount: string;
    symbol: string;
  }) => void;
}

export const SendModal: React.FC<SendModalProps> = ({
  network,
  account,
  accounts = [],
  tokens,
  balances,
  contacts = [],
  initialToken,
  onRequestMissingTag40,
  onAuthorizeAction,
  onClose,
  onSuccess,
}) => {
  const [selectedAddr, setSelectedAddr] = useState(
    initialToken?.address ?? tokens[0]?.address ?? "native"
  );
  const [recipient, setRecipient] = useState("");
  const [amount, setAmount] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [callerTag40, setCallerTag40] = useState<string>("");
  const [copiedTag, setCopiedTag] = useState(false);
  const [evmFeePreview, setEvmFeePreview] = useState<EvmTxParamsResult | null>(null);
  const [evmFeeLoading, setEvmFeeLoading] = useState(false);
  const [evmFeeError, setEvmFeeError] = useState<string | null>(null);
  const [evmNativeUsdPrice, setEvmNativeUsdPrice] = useState<number | undefined>(undefined);
  const [evmRevertAck, setEvmRevertAck] = useState(false);
  const [evmFeeRefreshTick, setEvmFeeRefreshTick] = useState(0);

  const token = tokens.find((t) => t.address === selectedAddr) ?? tokens[0];
  const rawBal = balances[token.address] ?? 0n;
  const isFortFrc20 = network.kind === "fortitude" && token.kind === "frc20";
  const pinnedFrc20Contract = isFortFrc20
    ? resolvePinnedFortFrc20Contract(network, token.address).trim().toLowerCase()
    : "";

  const matchingContacts = useMemo(() => {
    const out: Array<{ id: string; name: string; value: string }> = [];
    for (const c of contacts) {
      if (network.kind === "evm") {
        if (c.evmAddress) out.push({ id: c.id, name: c.name, value: c.evmAddress });
      } else if (token.kind === "native" || token.kind === "frc34") {
        if (c.fortitudeForts3) out.push({ id: c.id, name: c.name, value: c.fortitudeForts3 });
      } else if (isFortFrc20) {
        const hit = (c.fortitudeTags ?? []).find(
          (t) =>
            t.chainId === network.chainId &&
            t.contract.trim().toLowerCase() === pinnedFrc20Contract
        );
        if (hit) out.push({ id: c.id, name: c.name, value: hit.tag40 });
      }
    }
    return out;
  }, [contacts, network.kind, network.chainId, token.kind, isFortFrc20, pinnedFrc20Contract]);

  useEffect(() => {
    setCopiedTag(false);
    if (!isFortFrc20 || !account.fortitude) {
      setCallerTag40("");
      return;
    }
    let cancelled = false;
    const pinnedContract = resolvePinnedFortFrc20Contract(network, token.address);
    getFortShieldedContractTag40(account.fortitude, pinnedContract, network.chainId)
      .then((res) => {
        if (!cancelled) setCallerTag40(res.tag40);
      })
      .catch(() => {
        if (!cancelled) setCallerTag40("");
      });
    return () => {
      cancelled = true;
    };
  }, [isFortFrc20, account.fortitude, network, token.address]);

  const shortenedCallerTag =
    callerTag40.length > 26
      ? `${callerTag40.slice(0, 14)}…${callerTag40.slice(-10)}`
      : callerTag40;

  // Live pre-sign EVM fee preview (`H2` / `P1-5`): computes estimated fee, max fee, total max debit,
  // gas limit, OP-Stack L1 fee note, >10% warning, and cap violation BEFORE Passkey confirmation!
  useEffect(() => {
    setEvmFeePreview(null);
    setEvmFeeError(null);
    setEvmRevertAck(false);
    if (network.kind !== "evm" || !account.evmAddress) return;
    let resolvedTo = recipient.trim();
    if (!isValidEvmAddress(resolvedTo)) {
      const ownRes = resolveRequestedAccount(accounts, resolvedTo);
      if (ownRes.ok && ownRes.account.evmAddress) {
        resolvedTo = ownRes.account.evmAddress;
      } else {
        return;
      }
    }
    let parsedAmt: bigint;
    try {
      parsedAmt = parseTokenAmount(amount, token.decimals);
      if (parsedAmt <= 0n) return;
    } catch {
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void (async () => {
        setEvmFeeLoading(true);
        try {
          const isNative = token.kind === "native";
          const txTo = (isNative ? resolvedTo : token.address) as `0x${string}`;
          const txValue = isNative ? parsedAmt : 0n;
          const txData = isNative
            ? ("0x" as `0x${string}`)
            : encodeErc20Transfer(resolvedTo as `0x${string}`, parsedAmt);
          const [params, prices] = await Promise.all([
            getEvmTxParams(
              network,
              account.evmAddress!,
              { to: txTo, value: txValue, data: txData },
              {
                txType: isNative ? "native_transfer" : "erc20_transfer",
                transferValueWei: isNative ? parsedAmt : undefined,
                throwOnCapExceeded: false,
                allowRevertFallback: true,
              }
            ),
            network.llamaPriceKey
              ? fetchSpotUsdPrices([network.llamaPriceKey]).catch(() => ({} as Record<string, number>))
              : Promise.resolve({} as Record<string, number>),
          ]);
          if (!cancelled) {
            setEvmFeePreview(params);
            setEvmNativeUsdPrice(network.llamaPriceKey ? prices[network.llamaPriceKey] : undefined);
          }
        } catch (err: any) {
          if (!cancelled) {
            setEvmFeeError(err?.message || "Failed to estimate EVM network fee.");
          }
        } finally {
          if (!cancelled) setEvmFeeLoading(false);
        }
      })();
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [network, account.evmAddress, accounts, recipient, amount, token.address, token.decimals, token.kind, evmFeeRefreshTick]);

  const handleCopyCallerTag = async () => {
    if (!callerTag40) return;
    try {
      await navigator.clipboard.writeText(callerTag40);
      setCopiedTag(true);
      setTimeout(() => setCopiedTag(false), 1800);
    } catch {
      setError("Clipboard access denied: copy your tag40 manually.");
    }
  };

  const handleMaxClick = async () => {
    setError(null);
    if (token.kind !== "native") {
      setAmount(formatTokenBalance(rawBal, token.decimals, 8));
      return;
    }
    // Subtract protocol fee / estimated native gas on Max send ([HP-12], [L3] cap to top 2 notes).
    if (network.kind === "fortitude") {
      let spendableCap = rawBal;
      let consolidationFees = 0n;
      if (account.fortitude) {
        try {
          const { notes } = await getFortitudeUnspentNotes(network, account.fortitude);
          if (notes.length > 2) {
            // Up to 8 automatic consolidation steps can merge up to 10 notes into 2 spendable notes
            const sorted = [...notes].sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
            const usable = sorted.slice(0, 10);
            spendableCap = usable.reduce((sum, n) => sum + n.value, 0n);
            const stepsNeeded = BigInt(Math.max(0, usable.length - 2));
            consolidationFees = stepsNeeded * FORT_SHIELDED_TRANSFER_FEE;
          }
        } catch {
          // Fall back to cached balance if RPC momentarily unavailable
        }
      }
      const totalFee = FORT_SHIELDED_TRANSFER_FEE + consolidationFees;
      const maxSendable = spendableCap > totalFee ? spendableCap - totalFee : 0n;
      setAmount(formatTokenBalance(maxSendable, token.decimals, 8));
      return;
    }
    if (account.evmAddress) {
      try {
        const params = await getEvmTxParams(
          network,
          account.evmAddress,
          {
            to: isValidEvmAddress(recipient.trim())
              ? (recipient.trim() as `0x${string}`)
              : account.evmAddress,
            value: 1n,
          },
          { txType: "native_transfer", throwOnCapExceeded: false }
        );
        const gasReserve = params.maxFeeWei;
        const maxSendable = rawBal > gasReserve ? rawBal - gasReserve : 0n;
        setAmount(formatTokenBalance(maxSendable, token.decimals, 8));
        return;
      } catch {
        // Fallback conservative gas reserve (21,000 * 30 gwei)
        const fallbackReserve = 21_000n * 30_000_000_000n;
        const maxSendable = rawBal > fallbackReserve ? rawBal - fallbackReserve : 0n;
        setAmount(formatTokenBalance(maxSendable, token.decimals, 8));
        return;
      }
    }
    setAmount(formatTokenBalance(rawBal, token.decimals, 8));
  };

  const otherOwnAccounts = useMemo(() => {
    return accounts.filter((a) => {
      if (a.id === account.id) return false;
      return network.kind === "fortitude" ? Boolean(a.fortitude) : Boolean(a.evmAddress);
    });
  }, [accounts, account.id, network.kind]);

  const handlePickOwnAccount = async (targetAcct: DerivedWalletAccount) => {
    setError(null);
    try {
      if (network.kind === "evm") {
        if (!targetAcct.evmAddress) {
          setError(`Account "${targetAcct.label}" has no EVM address.`);
          return;
        }
        setRecipient(targetAcct.evmAddress);
      } else if (token.kind === "native" || token.kind === "frc34") {
        if (!targetAcct.fortitude) {
          setError(`Account "${targetAcct.label}" has no Fortitude key.`);
          return;
        }
        await ensureFortZkReady();
        const forts3 = await getFortShieldedAddressString(targetAcct.fortitude);
        setRecipient(forts3);
      } else {
        if (!targetAcct.fortitude) {
          setError(`Account "${targetAcct.label}" has no Fortitude key.`);
          return;
        }
        await ensureFortZkReady();
        const pinnedContract = resolvePinnedFortFrc20Contract(network, token.address);
        const derived = await getFortShieldedContractTag40(
          targetAcct.fortitude,
          pinnedContract,
          network.chainId
        );
        setRecipient(derived.tag40);
      }
    } catch (err: any) {
      setError(err?.message || `Failed to derive recipient address for ${targetAcct.label}.`);
    }
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    let to = recipient.trim();
    const isFortShieldedRecipient =
      network.kind === "fortitude" && (token.kind === "native" || token.kind === "frc34");
    if (network.kind === "fortitude") {
      if (isFortShieldedRecipient && !isValidFortShieldedAddress(to)) {
        const ownRes = resolveRequestedAccount(accounts, to);
        if (ownRes.ok && ownRes.account.fortitude) {
          await ensureFortZkReady();
          to = await getFortShieldedAddressString(ownRes.account.fortitude);
        } else {
          setError(
            token.kind === "frc34"
              ? "Private FRC-34 transfers require a valid FIP-118 ML-KEM-1024 forts3:... shielded payment address."
              : "Fortitude Protocol V16+ requires a valid FIP-118 ML-KEM-1024 forts3:... shielded payment address (legacy forts2:/forts1: addresses are rejected)."
          );
          return;
        }
      }
      if (!isFortShieldedRecipient) {
        const pinnedContract = resolvePinnedFortFrc20Contract(network, token.address);
        let validTag = false;
        try {
          parseFortTag40(to, network.chainId, pinnedContract);
          validTag = true;
        } catch {
          validTag = false;
        }
        if (!validTag) {
          const ownRes = resolveRequestedAccount(accounts, to);
          if (ownRes.ok && ownRes.account.fortitude) {
            await ensureFortZkReady();
            const derived = await getFortShieldedContractTag40(
              ownRes.account.fortitude,
              pinnedContract,
              network.chainId
            );
            to = derived.tag40;
          } else {
            try {
              parseFortTag40(to, network.chainId, pinnedContract);
            } catch (tagErr: any) {
              setError(
                tagErr?.message ||
                  `Enter a valid ft1… contract tag40 bound to ${token.symbol} on Chain ${network.chainId}.`
              );
              return;
            }
          }
        }
      }
    } else if (!isValidEvmAddress(to)) {
      const ownRes = resolveRequestedAccount(accounts, to);
      if (ownRes.ok && ownRes.account.evmAddress) {
        to = ownRes.account.evmAddress;
      } else {
        setError("Enter a valid EVM address (0x...).");
        return;
      }
    }

    let amountRaw: bigint;
    try {
      amountRaw = parseTokenAmount(amount, token.decimals);
      if (amountRaw <= 0n) throw new Error("Amount must be greater than zero.");
      if (amountRaw > rawBal) throw new Error(`Insufficient ${token.symbol} balance.`);
    } catch (err: any) {
      setError(err?.message || "Invalid amount.");
      return;
    }

    if (network.kind === "evm") {
      if (!evmFeePreview) {
        setError("Wait for the EVM network fee preview before sending.");
        return;
      }
      if (!evmFeePreview.feeCheck.ok) {
        setError(`Blocked by EVM fee policy: ${evmFeePreview.feeCheck.violations.join(" ")}`);
        return;
      }
      if (evmFeePreview.simulationReverted && !evmRevertAck) {
        setError("Simulation reverted. Check the acknowledgement box if you still want to send.");
        return;
      }
    }

    const confirmedAtMs = Date.now();
    const confirmedMaxFeeWei = evmFeePreview?.maxFeeWei ?? 0n;
    const confirmedOverrideAllowed = evmFeePreview?.feeCheck.overrideUsed ?? false;

    setBusy(true);
    try {
      await onAuthorizeAction(`Send ${amount} ${token.symbol}`);
      if (network.kind === "fortitude") {
        if (!account.fortitude) {
          throw new Error("This account does not have a Fortitude key. Switch to a dual-chain or Fortitude account.");
        }
        await ensureFortZkReady();
        const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
          getFortitudeUnspentNotes(network, account.fortitude),
          getFortitudeStatus(network),
          getFortitudeFinalityLatest(network),
        ]);
        const identity = resolveLiveFortitudeIdentity(status, finality);
        if (!identity.ok) {
          throw new Error(identity.error);
        }
        if (identity.chainId !== network.chainId) {
          throw new Error(
            `Fortitude RPC chain_id (${identity.chainId}) does not match selected network (${network.chainId}).`
          );
        }
        if (network.genesisHash) {
          const pinned = normalizeGenesisHash(network.genesisHash);
          if (!pinned || pinned !== identity.genesisHash) {
            throw new Error(
              "Fortitude RPC genesis_hash does not match Honeypot's pinned network genesis."
            );
          }
        }
        const liveChainId = identity.chainId;
        const isNative = token.kind === "native";

        if (isNative) {
          const prep = await ensureFortNotesForSpend({
            network,
            account: account.fortitude,
            needed: amountRaw + FORT_SHIELDED_TRANSFER_FEE,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
            initialNotes: notes,
            initialFinality: finality,
            initialCommitments: commitments,
            initialCommitmentsByEpoch: commitmentsByEpoch,
          });
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            prep.selected,
            prep.finality,
            prep.commitments,
            prep.commitmentsByEpoch
          );
          const env = buildFortShieldedTransfer({
            account: account.fortitude,
            spends,
            recipientStr: to,
            amount: amountRaw,
            anchorRoot,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(network, env);
          onSuccess({ txHash: res.tx_hash, to, amount, symbol: token.symbol });
          onClose();
          return;
        } else if (token.kind === "frc34") {
          const prep = await ensureFortNotesForSpend({
            network,
            account: account.fortitude,
            needed: FORT_FRC34_CALL_FEE,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
            initialNotes: notes,
            initialFinality: finality,
            initialCommitments: commitments,
            initialCommitmentsByEpoch: commitmentsByEpoch,
          });
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            prep.selected,
            prep.finality,
            prep.commitments,
            prep.commitmentsByEpoch
          );
          const env = await buildFrc34ShieldedTransferEnvelope({
            network,
            account: account.fortitude,
            contractAddress: token.address,
            recipientShieldedAddress: to,
            amount: amountRaw,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(network, env);
          onSuccess({ txHash: res.tx_hash, to, amount, symbol: token.symbol });
          onClose();
          return;
        } else {
          const pinnedContract = resolvePinnedFortFrc20Contract(network, token.address);
          const prep = await ensureFortNotesForSpend({
            network,
            account: account.fortitude,
            needed: FORT_SHIELDED_CALL_FEE,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
            initialNotes: notes,
            initialFinality: finality,
            initialCommitments: commitments,
            initialCommitmentsByEpoch: commitmentsByEpoch,
          });
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            prep.selected,
            prep.finality,
            prep.commitments,
            prep.commitmentsByEpoch
          );
          const env = buildFortShieldedFrc20Transfer({
            account: account.fortitude,
            spends,
            contractAddress: pinnedContract,
            recipientTag: to,
            amount: amountRaw,
            anchorRoot,
            chainId: liveChainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(network, env);
          onSuccess({ txHash: res.tx_hash, to, amount, symbol: token.symbol });
          onClose();
          return;
        }
      }

      // EVM transfer (native or ERC-20) — enforce H2 pre-sign confirmation & re-prompt on fee jump!
      if (!account.evmAddress || !account.evmPrivateKeyHex) {
        throw new Error("This account does not have an EVM key. Switch to a dual-chain or EVM account.");
      }
      const isNative = token.kind === "native";
      const txType = isNative ? "native_transfer" : "erc20_transfer";
      const txTo = (isNative ? to : token.address) as `0x${string}`;
      const txValue = isNative ? amountRaw : 0n;
      const txData = isNative
        ? ("0x" as `0x${string}`)
        : encodeErc20Transfer(to as `0x${string}`, amountRaw);

      const params = await getEvmTxParams(
        network,
        account.evmAddress,
        { to: txTo, value: txValue, data: txData },
        {
          txType,
          transferValueWei: isNative ? amountRaw : undefined,
          allowRevertFallback: evmRevertAck,
        }
      );

      if (params.maxFeeWei > confirmedMaxFeeWei) {
        setEvmFeePreview(params);
        throw new Error(
          `Network fee increased from ${formatNativeWei(confirmedMaxFeeWei, network.symbol)} to ${formatNativeWei(params.maxFeeWei, network.symbol)}. Review the updated fee and confirm again.`
        );
      }

      const feeConfirmation: EvmFeeConfirmation = {
        confirmedMaxFeeWei,
        chainId: network.chainId,
        confirmedAtMs,
        txType,
        overrideAllowed: confirmedOverrideAllowed || params.feeCheck.overrideUsed,
      };

      const signed = await signEvmTransaction(
        account.evmPrivateKeyHex,
        {
          chainId: network.chainId,
          to: txTo,
          value: txValue,
          data: txData,
          nonce: params.nonce,
          gas: params.gas,
          ...(params.feeType === "eip1559"
            ? {
                maxFeePerGas: params.maxFeePerGas,
                maxPriorityFeePerGas: params.maxPriorityFeePerGas,
              }
            : { gasPrice: params.gasPrice ?? params.maxFeePerGas }),
          l1DataFeeWei: params.l1DataFeeWei,
        },
        feeConfirmation
      );

      const txHash = await broadcastEvmRawTx(network, signed);
      onSuccess({ txHash, to, amount, symbol: token.symbol });
      onClose();
    } catch (err: any) {
      setError(err?.message || "Transaction failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div className="hp-modal ph-no-capture" data-pii="true" onClick={(e) => e.stopPropagation()}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <ArrowUpRight size={18} color="#f5a623" />
            Send on {network.shortName}
          </div>
          <button className="hp-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <form className="hp-modal-body" onSubmit={handleSend}>
          {error && <div className="hp-alert error">{error}</div>}

          <div className="hp-field">
            <label className="hp-label">Asset</label>
            <select
              className="hp-select"
              value={selectedAddr}
              onChange={(e) => setSelectedAddr(e.target.value)}
            >
              {tokens.map((t) => (
                <option key={t.address} value={t.address}>
                  {t.symbol} (Balance: {formatTokenBalance(balances[t.address] ?? 0n, t.decimals)})
                </option>
              ))}
            </select>
          </div>

          {isFortFrc20 && account.fortitude && (
            <div className="hp-field">
              <label className="hp-label">Your {token.symbol} Tag40 (ft1… · Chain {network.chainId}, click to copy)</label>
              <button
                type="button"
                className="hp-card-box"
                onClick={() => void handleCopyCallerTag()}
                disabled={!callerTag40}
                title={callerTag40 || "Deriving contract tag40…"}
                style={{
                  width: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  cursor: callerTag40 ? "pointer" : "default",
                  textAlign: "left",
                  fontSize: "0.82rem",
                  marginBottom: 0,
                  padding: "10px 12px",
                }}
              >
                <span className="hp-mono" style={{ color: "var(--addr-text)", fontWeight: 600 }}>
                  {shortenedCallerTag || "Deriving ft1… tag40…"}
                </span>
                <span
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 5,
                    fontSize: "0.75rem",
                    fontWeight: 600,
                    color: copiedTag ? "#16a34a" : "var(--honey-bright)",
                    flexShrink: 0,
                  }}
                >
                  {copiedTag ? <Check size={14} /> : <Copy size={14} />}
                  {copiedTag ? "Copied" : "Copy"}
                </span>
              </button>
            </div>
          )}

          {otherOwnAccounts.length > 0 && (
            <div className="hp-field">
              <label className="hp-label" style={{ marginBottom: 4 }}>
                My Accounts (auto-resolves{" "}
                {network.kind === "evm"
                  ? "0x…"
                  : token.kind === "native" || token.kind === "frc34"
                    ? "forts3:…"
                    : `${token.symbol} ft1… tag40`}
                )
              </label>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                {otherOwnAccounts.map((acct) => (
                  <button
                    key={acct.id}
                    type="button"
                    className="hp-btn-secondary"
                    style={{ width: "auto", padding: "4px 9px", fontSize: "0.74rem" }}
                    onClick={() => void handlePickOwnAccount(acct)}
                  >
                    {acct.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          {(matchingContacts.length > 0 || (isFortFrc20 && onRequestMissingTag40)) && (
            <div className="hp-field">
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <label className="hp-label" style={{ marginBottom: 0, display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <Users size={12} /> Contacts ({matchingContacts.length})
                </label>
                {isFortFrc20 && onRequestMissingTag40 && (
                  <button
                    type="button"
                    style={{
                      background: "none",
                      border: "none",
                      color: "var(--honey-bright)",
                      fontSize: "0.73rem",
                      cursor: "pointer",
                      fontWeight: 600,
                    }}
                    onClick={() =>
                      onRequestMissingTag40({
                        id: `req_${token.symbol.toLowerCase()}`,
                        kind: "fortitude_tag40",
                        chainId: network.chainId,
                        chainName: network.name,
                        contract: pinnedFrc20Contract,
                        tokenSymbol: token.symbol,
                        label: `${token.symbol} Tag40`,
                      })
                    }
                  >
                    + Request missing {token.symbol} tag40
                  </button>
                )}
              </div>
              {matchingContacts.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  {matchingContacts.map((mc) => (
                    <button
                      key={mc.id}
                      type="button"
                      className="hp-btn-secondary"
                      style={{ width: "auto", padding: "4px 9px", fontSize: "0.74rem" }}
                      onClick={() => setRecipient(mc.value)}
                      title={mc.value}
                    >
                      {mc.name}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="hp-field">
            <label className="hp-label">
              Recipient (
              {network.kind === "fortitude"
                ? token.kind === "native" || token.kind === "frc34"
                  ? "forts3:... shielded address (ML-KEM-1024)"
                  : `ft1… contract tag40 (Chain ${network.chainId})`
                : "0x... address"}
              )
            </label>
            <input
              className="hp-input hp-mono"
              placeholder={
                network.kind === "fortitude"
                  ? token.kind === "native" || token.kind === "frc34"
                    ? "forts3:..."
                    : "ft1..."
                  : "0x..."
              }
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              required
            />
          </div>

          <div className="hp-field">
            <div className="hp-row" style={{ marginBottom: 6 }}>
              <label className="hp-label" style={{ marginBottom: 0 }}>
                Amount ({token.symbol})
              </label>
              <button
                type="button"
                style={{
                  background: "none",
                  border: "none",
                  color: "var(--honey-bright)",
                  fontSize: "0.76rem",
                  cursor: "pointer",
                  fontWeight: 600,
                }}
                onClick={() => void handleMaxClick()}
              >
                Max: {formatTokenBalance(rawBal, token.decimals)}
              </button>
            </div>
            <input
              className="hp-input hp-mono"
              placeholder="0.00"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              required
            />
          </div>

          {network.kind === "evm" && (
            <div className="hp-card-box" style={{ fontSize: "0.75rem", display: "flex", flexDirection: "column", gap: 4 }}>
              <div className="hp-row">
                <strong>Network Fee Preview ({network.shortName})</strong>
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
                  onClick={() => setEvmFeeRefreshTick((n) => n + 1)}
                  disabled={evmFeeLoading}
                >
                  {evmFeeLoading ? "Estimating…" : "Refresh"}
                </button>
              </div>
              {evmFeeError && <div style={{ color: "#f87171" }}>{evmFeeError}</div>}
              {!evmFeePreview && !evmFeeLoading && !evmFeeError && (
                <div className="hp-muted">Enter a valid recipient and amount to preview exact network fees.</div>
              )}
              {evmFeePreview && (() => {
                const fmtUsd = (wei: bigint) => {
                  if (!evmNativeUsdPrice || evmNativeUsdPrice <= 0) return "";
                  const usd = (Number(wei) / 1e18) * evmNativeUsdPrice;
                  return usd < 0.01 && wei > 0n ? " (<$0.01)" : ` (~$${usd.toFixed(2)})`;
                };
                let parsedSendAmt = 0n;
                try {
                  parsedSendAmt = parseTokenAmount(amount, token.decimals);
                } catch {}
                const totalMaxDebit =
                  token.kind === "native" ? parsedSendAmt + evmFeePreview.maxFeeWei : evmFeePreview.maxFeeWei;
                return (
                  <>
                    <div className="hp-row hp-muted">
                      <span>Estimated Fee</span>
                      <span className="hp-mono">
                        {formatNativeWei(evmFeePreview.estimatedFeeWei, network.symbol)}
                        {fmtUsd(evmFeePreview.estimatedFeeWei)}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted">Max Fee</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {formatNativeWei(evmFeePreview.maxFeeWei, network.symbol)}
                        {fmtUsd(evmFeePreview.maxFeeWei)}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted">Total Max Debit</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {token.kind === "native"
                          ? `${formatNativeWei(totalMaxDebit, network.symbol)}${fmtUsd(totalMaxDebit)}`
                          : `${amount || "0"} ${token.symbol} + ${formatNativeWei(evmFeePreview.maxFeeWei, network.symbol)}`}
                      </span>
                    </div>
                    <div className="hp-row hp-muted">
                      <span>Gas Limit / Max Fee Rate</span>
                      <span className="hp-mono">
                        {evmFeePreview.gas.toLocaleString()} · {formatGwei(evmFeePreview.maxFeePerGas)}
                      </span>
                    </div>
                    {evmFeePreview.l1DataFeeNote && (
                      <div className="hp-muted" style={{ fontSize: "0.7rem" }}>
                        {evmFeePreview.l1DataFeeNote}
                      </div>
                    )}
                    {evmFeePreview.feeCheck.warnings.map((w, idx) => (
                      <div key={idx} className="hp-alert" style={{ margin: "4px 0 0", fontSize: "0.72rem" }}>
                        {w}
                      </div>
                    ))}
                    {evmFeePreview.simulationReverted && (
                      <div className="hp-alert error" style={{ margin: "4px 0 0", fontSize: "0.72rem" }}>
                        <div>
                          <strong>Simulation Reverted:</strong> {evmFeePreview.revertReason || "eth_estimateGas failed."}
                        </div>
                        <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 5, cursor: "pointer" }}>
                          <input
                            type="checkbox"
                            checked={evmRevertAck}
                            onChange={(e) => setEvmRevertAck(e.target.checked)}
                          />
                          I understand this transaction may revert on-chain and want to send anyway
                        </label>
                      </div>
                    )}
                    {!evmFeePreview.feeCheck.ok && (
                      <div className="hp-alert error" style={{ margin: "4px 0 0", fontSize: "0.72rem" }}>
                        <strong>Blocked by EVM Fee Policy:</strong>{" "}
                        {evmFeePreview.feeCheck.violations.join(" ")}
                      </div>
                    )}
                  </>
                );
              })()}
            </div>
          )}

          <div className="hp-card-box" style={{ fontSize: "0.78rem" }}>
            <div className="hp-row">
              <span className="hp-muted">Proof / Signing</span>
              <span className="hp-mono">
                {network.kind === "fortitude"
                  ? token.kind === "frc34"
                    ? "FIP-114 L2 FRC-34 + KoalaBear ZK-STARK"
                    : "Plonky3 KoalaBear + Poseidon2 ZK-STARK"
                  : evmFeePreview?.feeType === "legacy"
                    ? "secp256k1 Legacy (Type-0)"
                    : "secp256k1 EIP-1559"}
              </span>
            </div>
            <div className="hp-row" style={{ marginTop: 5 }}>
              <span className="hp-muted">BIP Derivation Path</span>
              <span className="hp-mono">
                {network.kind === "fortitude" ? account.fortPath : account.evmPath}
              </span>
            </div>
          </div>

          <div className="hp-alert" style={{ fontSize: "0.73rem", marginBottom: 10 }}>
            <strong>RPC Privacy Notice:</strong> RPC requests to{" "}
            <span className="hp-mono">{network.rpcUrl}</span> reveal network-level request timing
            and (for public FRC-20 / EVM tokens) your sender address or scoped contract tag to the
            RPC operator. Shielded FORT and FRC-34 ZK proofs keep transaction amounts, senders, and
            recipients hidden on-chain.
          </div>

          <button
            className="hp-btn-primary"
            type="submit"
            disabled={
              busy ||
              (network.kind === "evm" &&
                (!evmFeePreview ||
                  evmFeeLoading ||
                  !evmFeePreview.feeCheck.ok ||
                  (evmFeePreview.simulationReverted && !evmRevertAck)))
            }
          >
            <ArrowUpRight size={17} />
            {busy ? "Signing & Broadcasting..." : `Send ${token.symbol}`}
          </button>
        </form>
      </div>
    </div>
  );
};
