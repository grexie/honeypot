import React, { useEffect, useState } from "react";
import { ArrowUpRight, Check, Copy, X } from "lucide-react";
import { bytesToHex, type DerivedWalletAccount } from "../crypto/bip";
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
  getFortShieldedContractTag,
  isValidFortShieldedAddress,
  isValidFortTagHex,
} from "../crypto/fortitude";
import { buildFrc34ShieldedTransferEnvelope } from "../services/frc34";
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  fetchFortConsistentMerklePaths,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  resolvePinnedFortFrc20Contract,
  selectFortNotesForSpend,
  submitFortitudeTx,
} from "../services/rpc";
import type { TokenConfig } from "../services/tokens";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface SendModalProps {
  network: NetworkConfig;
  account: DerivedWalletAccount;
  tokens: TokenConfig[];
  balances: Record<string, bigint>;
  initialToken?: TokenConfig;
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
  tokens,
  balances,
  initialToken,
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
  const [callerTagHex, setCallerTagHex] = useState<string>("");
  const [copiedTag, setCopiedTag] = useState(false);

  const token = tokens.find((t) => t.address === selectedAddr) ?? tokens[0];
  const rawBal = balances[token.address] ?? 0n;
  const isFortFrc20 = network.kind === "fortitude" && token.kind === "frc20";

  useEffect(() => {
    setCopiedTag(false);
    if (!isFortFrc20 || !account.fortitude) {
      setCallerTagHex("");
      return;
    }
    let cancelled = false;
    const pinnedContract = resolvePinnedFortFrc20Contract(network, token.address);
    getFortShieldedContractTag(account.fortitude, pinnedContract)
      .then((tag) => {
        if (!cancelled) setCallerTagHex(bytesToHex(tag));
      })
      .catch(() => {
        if (!cancelled) setCallerTagHex("");
      });
    return () => {
      cancelled = true;
    };
  }, [isFortFrc20, account.fortitude, network, token.address]);

  const shortenedCallerTag =
    callerTagHex.length > 22
      ? `${callerTagHex.slice(0, 10)}…${callerTagHex.slice(-10)}`
      : callerTagHex;

  const handleCopyCallerTag = async () => {
    if (!callerTagHex) return;
    try {
      await navigator.clipboard.writeText(callerTagHex);
      setCopiedTag(true);
      setTimeout(() => setCopiedTag(false), 1800);
    } catch {
      setError("Clipboard access denied: copy your tag manually.");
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
      if (account.fortitude) {
        try {
          const { notes } = await getFortitudeUnspentNotes(network, account.fortitude);
          if (notes.length > 2) {
            const sorted = [...notes].sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
            spendableCap = sorted[0].value + sorted[1].value;
          }
        } catch {
          // Fall back to cached balance if RPC momentarily unavailable
        }
      }
      const maxSendable =
        spendableCap > FORT_SHIELDED_TRANSFER_FEE ? spendableCap - FORT_SHIELDED_TRANSFER_FEE : 0n;
      setAmount(formatTokenBalance(maxSendable, token.decimals, 8));
      return;
    }
    if (account.evmAddress) {
      try {
        const params = await getEvmTxParams(network, account.evmAddress, {
          to: isValidEvmAddress(recipient.trim())
            ? (recipient.trim() as `0x${string}`)
            : account.evmAddress,
          value: 1n,
        });
        const gasReserve = params.gas * params.maxFeePerGas;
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

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const to = recipient.trim();
    const isFortShieldedRecipient =
      network.kind === "fortitude" && (token.kind === "native" || token.kind === "frc34");
    if (network.kind === "fortitude") {
      if (isFortShieldedRecipient && !isValidFortShieldedAddress(to)) {
        setError(
          token.kind === "frc34"
            ? "Private FRC-34 transfers require a valid FIP-118 ML-KEM-1024 forts3:... shielded payment address."
            : "Fortitude Protocol V16+ requires a valid FIP-118 ML-KEM-1024 forts3:... shielded payment address (legacy forts2:/forts1: addresses are rejected)."
        );
        return;
      }
      if (!isFortShieldedRecipient && !isValidFortTagHex(to)) {
        setError("Enter a valid 64-char hex anonymous FRC-20 holder tag (tag32).");
        return;
      }
    } else if (!isValidEvmAddress(to)) {
      setError("Enter a valid EVM address (0x...).");
      return;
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
          const chosen = selectFortNotesForSpend(notes, amountRaw + FORT_SHIELDED_TRANSFER_FEE);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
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
          const chosen = selectFortNotesForSpend(notes, FORT_FRC34_CALL_FEE);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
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
          const chosen = selectFortNotesForSpend(notes, FORT_SHIELDED_CALL_FEE);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            network,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
          );
          const env = buildFortShieldedFrc20Transfer({
            account: account.fortitude,
            spends,
            contractAddress: pinnedContract,
            recipientTagHex: to,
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

      // EVM transfer (native or ERC-20)
      if (!account.evmAddress || !account.evmPrivateKeyHex) {
        throw new Error("This account does not have an EVM key. Switch to a dual-chain or EVM account.");
      }
      const isNative = token.kind === "native";
      const txTo = (isNative ? to : token.address) as `0x${string}`;
      const txValue = isNative ? amountRaw : 0n;
      const txData = isNative
        ? ("0x" as `0x${string}`)
        : encodeErc20Transfer(to as `0x${string}`, amountRaw);

      const params = await getEvmTxParams(network, account.evmAddress, {
        to: txTo,
        value: txValue,
        data: txData,
      });

      const signed = await signEvmTransaction(account.evmPrivateKeyHex, {
        chainId: network.chainId,
        to: txTo,
        value: txValue,
        data: txData,
        nonce: params.nonce,
        gas: params.gas,
        maxFeePerGas: params.maxFeePerGas,
        maxPriorityFeePerGas: params.maxPriorityFeePerGas,
      });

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
              <label className="hp-label">Your {token.symbol} Caller Tag (click to copy)</label>
              <button
                type="button"
                className="hp-card-box"
                onClick={() => void handleCopyCallerTag()}
                disabled={!callerTagHex}
                title={callerTagHex || "Deriving contract caller tag…"}
                style={{
                  width: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  cursor: callerTagHex ? "pointer" : "default",
                  textAlign: "left",
                  fontSize: "0.82rem",
                  marginBottom: 0,
                  padding: "10px 12px",
                }}
              >
                <span className="hp-mono" style={{ color: "var(--addr-text)", fontWeight: 600 }}>
                  {shortenedCallerTag || "Deriving tag32…"}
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

          <div className="hp-field">
            <label className="hp-label">
              Recipient (
              {network.kind === "fortitude"
                ? token.kind === "native" || token.kind === "frc34"
                  ? "forts3:... shielded address (ML-KEM-1024)"
                  : "64-char hex anonymous holder tag32"
                : "0x... address"}
              )
            </label>
            <input
              className="hp-input hp-mono"
              placeholder={
                network.kind === "fortitude"
                  ? token.kind === "native" || token.kind === "frc34"
                    ? "forts3:..."
                    : "64-char hex tag32..."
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

          <div className="hp-card-box" style={{ fontSize: "0.78rem" }}>
            <div className="hp-row">
              <span className="hp-muted">Proof / Signing</span>
              <span className="hp-mono">
                {network.kind === "fortitude"
                  ? token.kind === "frc34"
                    ? "FIP-114 L2 FRC-34 + KoalaBear ZK-STARK"
                    : "Plonky3 KoalaBear + Poseidon2 ZK-STARK"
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

          <button className="hp-btn-primary" type="submit" disabled={busy}>
            <ArrowUpRight size={17} />
            {busy ? "Signing & Broadcasting..." : `Send ${token.symbol}`}
          </button>
        </form>
      </div>
    </div>
  );
};
