import React, { useState } from "react";
import { AlertTriangle, Check, ExternalLink, Link2, Lock, ShieldCheck, Trash2, X } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import type { NetworkConfig } from "../services/networks";
import {
  normalizeGenesisHash,
  parseFortitudeCaip2,
} from "../services/wcGuard";
import type {
  WcActiveSession,
  WcPendingRequest,
  WcSessionProposal,
} from "../services/walletConnect";

interface WalletConnectModalProps {
  sessions: WcActiveSession[];
  onPairUri: (uri: string) => Promise<void>;
  onDisconnect: (sessionTopic: string) => Promise<void>;
  onClose: () => void;
}

export const WalletConnectModal: React.FC<WalletConnectModalProps> = ({
  sessions,
  onPairUri,
  onDisconnect,
  onClose,
}) => {
  const [uriInput, setUriInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handlePair = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!uriInput.trim()) return;
    setBusy(true);
    try {
      await onPairUri(uriInput.trim());
      setUriInput("");
    } catch (err: any) {
      setError(err?.message || "Failed to pair WalletConnect URI.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div className="hp-modal" onClick={(e) => e.stopPropagation()}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Link2 size={18} color="#f5a623" />
            WalletConnect (E2E Encrypted)
          </div>
          <button className="hp-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body">
          {error && <div className="hp-alert error">{error}</div>}

          <div className="hp-alert" style={{ fontSize: "0.79rem" }}>
            <Lock size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Every WalletConnect session upgrades via <strong>X25519 ECDH + AES-256-GCM</strong>.
            dApps open Honeypot in its own tab and route transaction confirmations E2E-encrypted
            directly here.
          </div>

          <form onSubmit={handlePair} style={{ marginBottom: 18 }}>
            <div className="hp-field">
              <label className="hp-label">Paste WalletConnect v2 URI (`wc:...`)</label>
              <input
                className="hp-input hp-mono"
                placeholder="wc:topic@2?relay-protocol=irn&symKey=..."
                value={uriInput}
                onChange={(e) => setUriInput(e.target.value)}
              />
            </div>
            <button className="hp-btn-primary" type="submit" disabled={busy || !uriInput.trim()}>
              <Link2 size={16} />
              {busy ? "Completing X25519 Handshake..." : "Pair dApp"}
            </button>
          </form>

          <div className="hp-row" style={{ marginBottom: 10 }}>
            <span className="hp-label" style={{ marginBottom: 0 }}>
              Active E2E Sessions ({sessions.length})
            </span>
            <a
              href="/dapp"
              target="_blank"
              rel="noreferrer"
              style={{ fontSize: "0.76rem", display: "inline-flex", alignItems: "center", gap: 4 }}
            >
              Launch dApp Tab Tester <ExternalLink size={12} />
            </a>
          </div>

          {sessions.length === 0 ? (
            <div className="hp-card-box hp-muted" style={{ fontSize: "0.8rem", textAlign: "center" }}>
              No connected dApps yet. Open the dApp tester tab or paste a `wc:` URI above.
            </div>
          ) : (
            sessions.map((s) => (
              <div key={s.sessionTopic} className="hp-card-box">
                <div className="hp-row" style={{ marginBottom: 6 }}>
                  <div>
                    <strong style={{ fontSize: "0.9rem" }}>{s.peer.name}</strong>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      {s.peer.url}
                    </div>
                  </div>
                  <button
                    className="hp-icon-btn"
                    title="Disconnect"
                    onClick={() => onDisconnect(s.sessionTopic)}
                  >
                    <Trash2 size={14} color="#f87171" />
                  </button>
                </div>
                <div className="hp-row" style={{ fontSize: "0.73rem" }}>
                  <span className="hp-badge green">
                    <ShieldCheck size={11} /> E2E Code: {s.safetyCode}
                  </span>
                  <span className="hp-muted">{s.chains.length} chains</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};

interface WcProposalModalProps {
  proposal: WcSessionProposal;
  account: DerivedWalletAccount;
  allNetworks?: NetworkConfig[];
  onApprove: () => Promise<void>;
  onReject: () => Promise<void>;
}

export const WcProposalModal: React.FC<WcProposalModalProps> = ({
  proposal,
  account,
  allNetworks,
  onApprove,
  onReject,
}) => {
  const [busy, setBusy] = useState(false);

  const isUnsupportedFortChain = (caip2: string): boolean => {
    if (!caip2.startsWith("fortitude:")) return false;
    const cid = parseFortitudeCaip2(caip2);
    if (cid === null) return true;
    if (!allNetworks) return false;
    return !allNetworks.some(
      (n) => n.kind === "fortitude" && n.caip2 === caip2 && n.chainId === cid
    );
  };

  const unsupportedFortChains = proposal.requiredChains.filter(isUnsupportedFortChain);

  return (
    <div className="hp-modal-backdrop">
      <div className="hp-modal">
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Link2 size={18} color="#f5a623" />
            Approve WalletConnect Session
          </div>
          <span className="hp-badge green">
            <Lock size={11} /> X25519 E2E
          </span>
        </div>

        <div className="hp-modal-body">
          <div className="hp-card-box">
            <div style={{ fontSize: "1.05rem", fontWeight: 700 }}>{proposal.proposer.name}</div>
            <div className="hp-muted" style={{ fontSize: "0.8rem", marginTop: 3 }}>
              {proposal.proposer.url}
            </div>
            <p style={{ fontSize: "0.8rem", color: "var(--text-muted)", margin: "8px 0 0" }}>
              {proposal.proposer.description}
            </p>
          </div>

          <div className="hp-card-box" style={{ fontSize: "0.79rem" }}>
            <div className="hp-label">Sharing Account ({account.label})</div>
            {account.evmAddress && (
              <div className="hp-mono" style={{ marginBottom: 4 }}>
                EVM: {account.evmAddress}
              </div>
            )}
            {account.fortitude && (
              <div className="hp-mono" style={{ color: "var(--fortitude-addr)" }}>
                FORT: {account.fortitude.address}
              </div>
            )}
          </div>

          <div className="hp-card-box" style={{ fontSize: "0.78rem" }}>
            <div className="hp-label">Requested Networks &amp; Methods</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>
              {proposal.requiredChains.map((c) => {
                const unsupported = isUnsupportedFortChain(c);
                return (
                  <span
                    key={c}
                    className={`hp-badge ${unsupported ? "" : ""}`}
                    style={
                      unsupported
                        ? {
                            background: "rgba(248,113,113,0.16)",
                            color: "#f87171",
                            border: "1px solid rgba(248,113,113,0.4)",
                          }
                        : undefined
                    }
                  >
                    {unsupported && <AlertTriangle size={11} style={{ marginRight: 3 }} />}
                    {c}
                    {unsupported ? " (unsupported)" : ""}
                  </span>
                );
              })}
            </div>
            {unsupportedFortChains.length > 0 && (
              <div className="hp-alert error" style={{ fontSize: "0.74rem", marginBottom: 8 }}>
                Unsupported Fortitude network(s) ({unsupportedFortChains.join(", ")}) will NOT be
                authorized or mapped to Chain 4080.
              </div>
            )}
            <div className="hp-muted hp-mono" style={{ fontSize: "0.72rem" }}>
              {proposal.methods.join(", ")}
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <button
              className="hp-btn-secondary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                await onReject();
                setBusy(false);
              }}
            >
              Reject
            </button>
            <button
              className="hp-btn-primary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                await onApprove();
                setBusy(false);
              }}
            >
              <Check size={16} />
              {busy ? "Connecting..." : "Approve & Connect"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

interface WcRequestModalProps {
  request: WcPendingRequest;
  account: DerivedWalletAccount;
  activeNetwork?: NetworkConfig;
  allNetworks?: NetworkConfig[];
  onConfirm: () => Promise<void>;
  onReject: () => Promise<void>;
}

export const WcRequestModal: React.FC<WcRequestModalProps> = ({
  request,
  account,
  activeNetwork,
  allNetworks,
  onConfirm,
  onReject,
}) => {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const isFortSignTx = request.method === "fort_signTransaction";
  const txObj =
    isFortSignTx && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const reqFortChain = isFortSignTx ? parseFortitudeCaip2(request.chainId) : null;
  const matchedFortNet =
    isFortSignTx && reqFortChain !== null && allNetworks
      ? allNetworks.find(
          (n) => n.kind === "fortitude" && n.caip2 === request.chainId && n.chainId === reqFortChain
        )
      : undefined;
  const reqGenesisHex = txObj
    ? normalizeGenesisHash(txObj.genesis_hash ?? txObj.genesisHash)
    : null;
  const activeMatchesReq =
    Boolean(activeNetwork) &&
    activeNetwork!.kind === "fortitude" &&
    activeNetwork!.caip2 === request.chainId &&
    reqFortChain !== null &&
    activeNetwork!.chainId === reqFortChain;

  return (
    <div className="hp-modal-backdrop">
      <div className="hp-modal">
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <ShieldCheck size={18} color="#f5a623" />
            Confirm Request in Wallet
          </div>
          <span className="hp-badge green">E2E {request.safetyCode}</span>
        </div>

        <div className="hp-modal-body">
          {err && <div className="hp-alert error">{err}</div>}

          <div className="hp-card-box">
            <div className="hp-row" style={{ marginBottom: 6 }}>
              <strong>{request.peer.name}</strong>
              <span className="hp-badge">{request.chainId}</span>
            </div>
            <div className="hp-muted" style={{ fontSize: "0.78rem" }}>
              Method: <span className="hp-mono" style={{ color: "var(--honey-bright)" }}>{request.method}</span>
            </div>
            <div className="hp-muted" style={{ fontSize: "0.76rem", marginTop: 4 }}>
              Account: {account.label} ({(account.evmAddress ?? account.fortitude?.address ?? "").slice(0, 10)}…)
            </div>
          </div>

          {isFortSignTx && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Fortitude Network &amp; Transaction Checks</div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Requested Chain</span>
                <span className="hp-mono">{request.chainId}</span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Active Network</span>
                <span className="hp-mono">
                  {activeNetwork ? `${activeNetwork.shortName} (${activeNetwork.caip2})` : "unknown"}
                </span>
              </div>
              {activeNetwork && (
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Active RPC</span>
                  <span className="hp-mono" style={{ maxWidth: 230, overflow: "hidden", textOverflow: "ellipsis" }}>
                    {activeNetwork.rpcUrl}
                  </span>
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Requested Genesis</span>
                <span className="hp-mono">
                  {reqGenesisHex
                    ? `${reqGenesisHex.slice(0, 12)}…${reqGenesisHex.slice(-8)}`
                    : "missing / invalid"}
                </span>
              </div>
              {txObj && (
                <>
                  <div className="hp-row" style={{ marginBottom: 4 }}>
                    <span className="hp-muted">Target (to)</span>
                    <span className="hp-mono" style={{ maxWidth: 230, overflow: "hidden", textOverflow: "ellipsis" }}>
                      {typeof txObj.to === "string" && txObj.to.trim() ? txObj.to : "missing"}
                    </span>
                  </div>
                  <div className="hp-row" style={{ marginBottom: 4 }}>
                    <span className="hp-muted">Value</span>
                    <span className="hp-mono">{String(txObj.value ?? 0)}</span>
                  </div>
                  <div className="hp-row" style={{ marginBottom: 6 }}>
                    <span className="hp-muted">Gas Limit</span>
                    <span className="hp-mono">{String(txObj.gas_limit ?? 800000)}</span>
                  </div>
                </>
              )}
              <div className="hp-row">
                <span className="hp-muted">Status</span>
                {matchedFortNet && activeMatchesReq && reqGenesisHex ? (
                  <span className="hp-badge green">Chain &amp; Active Match</span>
                ) : (
                  <span
                    className="hp-badge"
                    style={{
                      background: "rgba(248,113,113,0.16)",
                      color: "#f87171",
                      border: "1px solid rgba(248,113,113,0.4)",
                    }}
                  >
                    <AlertTriangle size={11} style={{ marginRight: 3 }} />
                    {!matchedFortNet
                      ? "Unsupported chain"
                      : !activeMatchesReq
                      ? "Active network mismatch"
                      : "Missing genesis_hash"}
                  </span>
                )}
              </div>
            </div>
          )}

          <div className="hp-card-box">
            <div className="hp-label">Decrypted Request Payload</div>
            <pre
              className="hp-mono"
              style={{
                margin: 0,
                fontSize: "0.73rem",
                whiteSpace: "pre-wrap",
                wordBreak: "break-all",
                maxHeight: 200,
                overflowY: "auto",
                color: "#f6e5c4",
              }}
            >
              {JSON.stringify(request.params, null, 2)}
            </pre>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <button
              className="hp-btn-secondary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                await onReject();
                setBusy(false);
              }}
            >
              Reject
            </button>
            <button
              className="hp-btn-primary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                setErr(null);
                try {
                  await onConfirm();
                } catch (e: any) {
                  setErr(e?.message || "Failed to execute request");
                  setBusy(false);
                }
              }}
            >
              <Check size={16} />
              {busy ? "Signing..." : "Confirm & Sign"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
