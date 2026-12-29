import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ExternalLink,
  Fingerprint,
  Lock,
  Send,
  ShieldCheck,
} from "lucide-react";
import { hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { parseTokenAmount, signEvmTransaction } from "../crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedTransfer,
  ensureFortZkReady,
  fortShieldedCallFee,
  FORT_SHIELDED_TRANSFER_FEE,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  fetchFortConsistentMerklePaths,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  selectFortNotesForSpend,
  submitFortitudeTx,
} from "../services/rpc";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface StagedActionIntent {
  action_id: string;
  kind: "send" | "contract_call";
  chain_id: number;
  label: string;
  target: string;
  amount?: string;
  symbol?: string;
  calldata_hex?: string;
  gas_limit?: number;
  sponsored?: boolean;
  description?: string;
  status: string;
  tx_hash?: string;
  tx_url?: string;
}

export interface ActionIntentPanelProps {
  unlocked: boolean;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  allNetworks: NetworkConfig[];
  onSelectAccount: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  onRecordActivity?: (entry: {
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    from: string;
    txHash?: string;
  }) => void;
  children?: React.ReactNode;
}

export const ActionIntentPanel: React.FC<ActionIntentPanelProps> = ({
  unlocked,
  activeAccount,
  derivedAccounts,
  allNetworks,
  onSelectAccount,
  onAuthorizeAction,
  onLock,
  onRecordActivity,
  children,
}) => {
  const actionId = useMemo(
    () => (new URLSearchParams(window.location.search).get("id") || "").trim(),
    []
  );
  const [action, setAction] = useState<StagedActionIntent | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (!actionId || !/^act_[0-9a-fA-F]{16,48}$/.test(actionId)) {
      setError("Invalid or missing Honeypot action ID (?id=act_...).");
      setLoading(false);
      return;
    }
    (async () => {
      try {
        const res = await fetch(`/api/mcp/action/${encodeURIComponent(actionId)}`, {
          headers: { accept: "application/json" },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `Failed to load action (HTTP ${res.status})`);
        if (!active) return;
        setAction(data);
        if (data.status === "completed" && data.tx_hash) setTxHash(data.tx_hash);
      } catch (err: any) {
        if (active) setError(err?.message || "Failed to load action link.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [actionId]);

  const targetNetwork = useMemo(() => {
    if (!action) return null;
    return (
      allNetworks.find((n) => n.chainId === action.chain_id && !n.isComingSoon) ??
      allNetworks.find((n) => n.chainId === action.chain_id) ??
      null
    );
  }, [allNetworks, action]);

  const handleExecute = async () => {
    if (!action || !activeAccount || !targetNetwork) return;
    setBusy(true);
    setError(null);
    try {
      await onAuthorizeAction(`${action.label} on ${targetNetwork.name}`);
      let hash = "";

      if (targetNetwork.kind === "fortitude") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        await ensureFortZkReady();
        const [{ notes, commitments }, status, finality] = await Promise.all([
          getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
          getFortitudeStatus(targetNetwork),
          getFortitudeFinalityLatest(targetNetwork),
        ]);
        const identity = resolveLiveFortitudeIdentity(status, finality);
        if (!identity.ok) throw new Error(identity.error);
        if (identity.chainId !== action.chain_id) {
          throw new Error(`RPC chain_id ${identity.chainId} != requested ${action.chain_id}`);
        }
        if (targetNetwork.genesisHash) {
          const pinned = normalizeGenesisHash(targetNetwork.genesisHash);
          if (!pinned || pinned !== identity.genesisHash) {
            throw new Error("RPC genesis_hash mismatch.");
          }
        }

        if (action.kind === "send") {
          const amountWei = parseTokenAmount(action.amount || "0", 18);
          if (amountWei <= 0n) throw new Error("Transfer amount must be > 0.");
          const totalNeeded = amountWei + FORT_SHIELDED_TRANSFER_FEE;
          const selected = selectFortNotesForSpend(notes, totalNeeded);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments
          );
          const tx = buildFortShieldedTransfer({
            account: activeAccount.fortitude,
            spends,
            recipientStr: action.target,
            amount: amountWei,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(targetNetwork, tx);
          hash = res.tx_hash;
        } else {
          const gasLimit = action.gas_limit || 5_000_000;
          const attached = action.amount ? BigInt(action.amount) : 0n;
          const fee = fortShieldedCallFee(gasLimit);
          const selected = selectFortNotesForSpend(notes, attached + fee);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments
          );
          const payload = hexToBytes(action.calldata_hex || "");
          const tx = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: action.target,
            payload,
            attachedValue: attached,
            fee,
            gasLimit,
            scoped: true,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(targetNetwork, tx);
          hash = res.tx_hash;
        }
      } else {
        if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
          throw new Error("Selected account does not have an EVM key.");
        }
        const value = parseTokenAmount(action.amount || "0", 18);
        const params = await getEvmTxParams(targetNetwork, activeAccount.evmAddress, {
          to: action.target as `0x${string}`,
          value,
        });
        const signed = await signEvmTransaction(activeAccount.evmPrivateKeyHex, {
          chainId: targetNetwork.chainId,
          to: action.target as `0x${string}`,
          value,
          nonce: params.nonce,
          gas: params.gas,
          maxFeePerGas: params.maxFeePerGas,
          maxPriorityFeePerGas: params.maxPriorityFeePerGas,
        });
        hash = await broadcastEvmRawTx(targetNetwork, signed);
      }

      await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tx_hash: hash }),
      }).catch(() => {});

      setTxHash(hash);
      onRecordActivity?.({
        chainKey: targetNetwork.key,
        chainName: targetNetwork.shortName,
        summary: action.label,
        amount: action.amount || "0",
        symbol: action.symbol || targetNetwork.symbol,
        from:
          targetNetwork.kind === "fortitude"
            ? activeAccount.fortitude?.address || ""
            : activeAccount.evmAddress || "",
        txHash: hash,
      });
    } catch (err: any) {
      setError(err?.message || "Failed to execute authorized transaction.");
    } finally {
      setBusy(false);
    }
  };

  if (!unlocked) {
    return <>{children}</>;
  }

  const explorerTxUrl =
    txHash && targetNetwork
      ? targetNetwork.kind === "fortitude"
        ? `${targetNetwork.explorerUrl}/tx/${txHash.replace(/^0x/i, "")}`
        : `${targetNetwork.explorerUrl}/tx/${txHash}`
      : null;

  return (
    <div className="hp-shell">
      <header className="hp-site-header">
        <div className="hp-site-header-inner">
          <div className="hp-header-left">
            <a className="hp-brand" href="/">
              <img src="/logo.png" alt="Honeypot" />
              <span className="hp-brand-name">Honeypot</span>
            </a>
          </div>
          <div className="hp-header-right">
            <a className="hp-pill-btn" href="/">Open Wallet</a>
            <button className="hp-icon-btn" title="Lock Honeypot" onClick={onLock}>
              <Lock size={15} />
            </button>
          </div>
        </div>
      </header>

      <main className="hp-main">
        <div className="hp-wallet-card" style={{ padding: 22 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.05rem" }}>
              <Send size={18} color="#9340ff" />
              Authorize Transaction
            </div>
            <span className="hp-badge purple">Passkey Protected</span>
          </div>

          {error && (
            <div className="hp-alert error" style={{ marginBottom: 12 }}>
              <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              {error}
            </div>
          )}

          {loading ? (
            <div className="hp-muted" style={{ padding: "28px 0", textAlign: "center" }}>
              Loading staged transaction...
            </div>
          ) : !action ? (
            <div className="hp-muted" style={{ padding: "20px 0", textAlign: "center" }}>
              Action not found or expired.
            </div>
          ) : txHash ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert success">
                <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                <strong>Transaction Confirmed &amp; Broadcast!</strong>
                <div className="hp-mono" style={{ marginTop: 6, fontSize: "0.75rem", wordBreak: "break-all" }}>
                  Tx: {txHash}
                </div>
              </div>
              {explorerTxUrl && (
                <a
                  className="hp-btn-primary"
                  href={explorerTxUrl}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Transaction on Explorer <ExternalLink size={14} />
                </a>
              )}
              {action.kind === "contract_call" && targetNetwork?.kind === "fortitude" && (
                <a
                  className="hp-btn-secondary"
                  href={`${targetNetwork.explorerUrl}/contract/${action.target}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Contract on Fortscan <ExternalLink size={14} />
                </a>
              )}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ fontWeight: 700, fontSize: "0.95rem" }}>{action.label}</div>
                {action.description && (
                  <div className="hp-muted" style={{ fontSize: "0.81rem" }}>{action.description}</div>
                )}
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Network</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {targetNetwork ? `${targetNetwork.name} (${action.chain_id})` : `Chain ${action.chain_id}`}
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Action</span>
                  <span className="hp-badge purple">
                    {action.kind === "send" ? "Transfer" : "Contract Call"}
                  </span>
                </div>
                {action.amount && (
                  <div className="hp-row">
                    <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Amount</span>
                    <span className="hp-mono" style={{ fontWeight: 700 }}>
                      {action.amount} {action.symbol || targetNetwork?.symbol || ""}
                    </span>
                  </div>
                )}
                <div>
                  <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                    {action.kind === "send" ? "Recipient" : "Target Contract"}
                  </div>
                  <div className="hp-mono" style={{ fontSize: "0.74rem", wordBreak: "break-all", marginTop: 2 }}>
                    {action.target}
                  </div>
                </div>
                {action.calldata_hex && (
                  <div>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>FIP-4 Calldata</div>
                    <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                      0x{action.calldata_hex.slice(0, 128)}
                      {action.calldata_hex.length > 128 ? "…" : ""}
                    </div>
                  </div>
                )}
              </div>

              <div>
                <label className="hp-label">Signing Honeypot Account</label>
                <select
                  className="hp-input"
                  value={activeAccount?.id || ""}
                  onChange={(e) => onSelectAccount(e.target.value)}
                  disabled={busy}
                >
                  {derivedAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label} (
                      {targetNetwork?.kind === "fortitude"
                        ? a.fortitude?.address.slice(0, 14) ?? "EVM-only"
                        : a.evmAddress?.slice(0, 14) ?? "Fortitude-only"}
                      )
                    </option>
                  ))}
                </select>
              </div>

              <button
                className="hp-btn-primary"
                disabled={busy || !targetNetwork}
                onClick={() => void handleExecute()}
              >
                <Fingerprint size={16} />
                {busy ? "Signing & Broadcasting..." : "Confirm with Passkey & Execute"}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
