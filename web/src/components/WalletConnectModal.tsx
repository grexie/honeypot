import React, { useState } from "react";
import { AlertTriangle, Check, ExternalLink, Link2, Lock, ShieldCheck, Trash2, X } from "lucide-react";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { formatTokenBalance } from "../crypto/evm";
import { decodeEvmCalldata, decodeFrc20Calldata } from "../services/calldataDecoders";
import {
  decodePermitCallbackPreview,
  extractCrossContractTagTargets,
  inspectL2RequestForSpendAuthority,
} from "../services/l2Prover";
import {
  normalizeShieldedBalanceRequests,
  shieldedBalanceConsentKey,
} from "../services/shieldedActions";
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
            Every WalletConnect session upgrades via{" "}
            <strong>Hybrid X25519 + ML-KEM-768 (Post-Quantum) + AES-256-GCM</strong> (falling back
            to X25519 for legacy peers). dApps route transaction confirmations E2E-encrypted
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
              rel="noopener noreferrer"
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
                  <span className="hp-badge">
                    {s.e2eSuite === "x25519-mlkem768" ? "PQ X25519+ML-KEM-768" : "X25519"}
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
  onApprove: (approvedContractTagTargets: string[]) => Promise<void>;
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
  const requestedTagTargets = proposal.contractTagTargets ?? [];
  const [selectedTagTargets, setSelectedTagTargets] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    for (const t of requestedTagTargets) init[t] = true;
    return init;
  });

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
            <Lock size={11} /> {proposal.proposerMlKemEk ? "PQ X25519+ML-KEM-768" : "X25519 E2E"}
          </span>
        </div>

        <div className="hp-modal-body">
          <div className="hp-card-box">
            <div style={{ fontSize: "1.05rem", fontWeight: 700 }}>{proposal.proposer.name}</div>
            <div className="hp-muted hp-mono" style={{ fontSize: "0.8rem", marginTop: 3, wordBreak: "break-all" }}>
              {proposal.proposer.url || "(no URL provided)"}
            </div>
            <div className="hp-alert" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.72rem" }}>
              <AlertTriangle size={12} style={{ verticalAlign: "middle", marginRight: 5 }} />
              <strong>Unverified self-asserted dApp URL:</strong> WalletConnect peer metadata is
              supplied by the connecting app and is not cryptographically verified by the browser.
              Confirm you opened this connection from the legitimate site.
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
              <>
                <div className="hp-mono" style={{ color: "var(--fortitude-addr)" }}>
                  FORT: {account.fortitude.address}
                </div>
                {proposal.requiredChains.some((c) => c.startsWith("fortitude:")) && (
                  <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 6 }}>
                    Connecting on Fortitude also shares your shielded display ID, recipient hash,
                    and public key with this dApp (private spend/viewing keys never leave Honeypot).
                  </div>
                )}
              </>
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
                authorized or mapped to Chain 4314.
              </div>
            )}
            <div className="hp-muted hp-mono" style={{ fontSize: "0.72rem" }}>
              {proposal.methods.join(", ")}
            </div>
          </div>

          {requestedTagTargets.length > 0 && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">
                Scoped Contract Tag Access ({requestedTagTargets.length} requested)
              </div>
              <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 8 }}>
                Uncheck any contract you do not want this dApp to read balances or link your
                contract-scoped tag for:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {requestedTagTargets.map((target) => (
                  <label
                    key={target}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      cursor: "pointer",
                      padding: "4px 6px",
                      borderRadius: 6,
                      background: "rgba(147, 64, 255, 0.06)",
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={selectedTagTargets[target] !== false}
                      onChange={(e) =>
                        setSelectedTagTargets((prev) => ({ ...prev, [target]: e.target.checked }))
                      }
                      style={{ accentColor: "#9340ff" }}
                    />
                    <span className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                      {target}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          )}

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
                const consented = requestedTagTargets.filter(
                  (t) => selectedTagTargets[t] !== false
                );
                await onApprove(consented);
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
  initialGrantedBalanceKeys?: string[];
  onConfirm: (options?: {
    consentedBalanceKeys?: string[];
    allowGlobalSpendSk?: boolean;
    allowedScopedTagContracts?: string[];
  }) => Promise<void>;
  onReject: () => Promise<void>;
}

interface DecodedTypedDataSummary {
  primaryType: string;
  domainName?: string;
  verifyingContract?: string;
  domainChainId?: string;
  missingChainId: boolean;
  isPermit: boolean;
  spender?: string;
  amount?: string;
  deadline?: string;
}

function inspectTypedDataRequest(params: unknown[]): DecodedTypedDataSummary | null {
  try {
    const rawTyped = params[1] ?? params[0];
    const parsed = typeof rawTyped === "string" ? JSON.parse(rawTyped) : rawTyped;
    if (!parsed || typeof parsed !== "object") return null;
    const domain = (parsed.domain ?? {}) as Record<string, unknown>;
    const msg = (parsed.message ?? {}) as Record<string, unknown>;
    const primaryType = String(parsed.primaryType ?? "Unknown");
    const missingChainId = domain.chainId === undefined || domain.chainId === null || domain.chainId === "";
    const permitType = /permit/i.test(primaryType) || (typeof msg.spender === "string" && (msg.value !== undefined || msg.amount !== undefined || msg.details !== undefined));
    const details = (msg.details && typeof msg.details === "object" ? msg.details : null) as Record<string, unknown> | null;
    const spender = typeof msg.spender === "string" ? msg.spender : typeof details?.spender === "string" ? details.spender : undefined;
    const amtRaw = msg.value ?? msg.amount ?? details?.amount;
    const deadlineRaw = msg.deadline ?? msg.sigDeadline ?? details?.expiration;
    return {
      primaryType,
      domainName: typeof domain.name === "string" ? domain.name : undefined,
      verifyingContract: typeof domain.verifyingContract === "string" ? domain.verifyingContract : undefined,
      domainChainId: missingChainId ? undefined : String(domain.chainId),
      missingChainId,
      isPermit: permitType,
      spender,
      amount: amtRaw !== undefined ? String(amtRaw) : undefined,
      deadline: deadlineRaw !== undefined ? String(deadlineRaw) : undefined,
    };
  } catch {
    return null;
  }
}

function decodePersonalSignPreview(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  if (raw.startsWith("0x") && /^0x[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
    try {
      const bytes = hexToBytes(raw);
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      return decoded;
    } catch {
      return `Binary (${(raw.length - 2) / 2} bytes): 0x${bytesToHex(hexToBytes(raw)).slice(0, 64)}`;
    }
  }
  return raw;
}

export const WcRequestModal: React.FC<WcRequestModalProps> = ({
  request,
  account,
  activeNetwork,
  allNetworks,
  initialGrantedBalanceKeys,
  onConfirm,
  onReject,
}) => {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const isFortSignTx = request.method === "fort_signTransaction";
  const isEvmSendTx = request.method === "eth_sendTransaction";
  const isPersonalSign = request.method === "personal_sign";
  const isTypedData =
    request.method === "eth_signTypedData_v4" || request.method === "eth_signTypedData";
  const isFortSignMsg = request.method === "fort_signMessage";
  const isFortScopedPermit = request.method === "fort_signScopedPermit";
  const isFortProveL2 = request.method === "fort_proveAndCallL2";
  const isFortClaimCommitment = request.method === "fort_getClaimCommitment";
  const isFortShieldedBalance = request.method === "fort_getShieldedBalance";

  const claimCommReqObj =
    isFortClaimCommitment && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;

  const parsedBalanceReq = (() => {
    if (!isFortShieldedBalance) return null;
    try {
      return normalizeShieldedBalanceRequests(request.params[0]);
    } catch {
      return null;
    }
  })();

  // B5: Per-contract balance consent ALWAYS defaults to OFF (unchecked) unless already granted in this session
  const [selectedBalanceKeys, setSelectedBalanceKeys] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    const preGranted = new Set(initialGrantedBalanceKeys ?? []);
    if (parsedBalanceReq) {
      for (const item of parsedBalanceReq.requests) {
        const k = shieldedBalanceConsentKey(item);
        init[k] = preGranted.has(k);
      }
    }
    return init;
  });
  const permitReqObj =
    isFortScopedPermit && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const proveL2ReqObj =
    isFortProveL2 && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const proveL2ActionType = proveL2ReqObj
    ? String(proveL2ReqObj.action_type ?? proveL2ReqObj.actionType ?? "")
    : "";
  const proveL2Params = proveL2ReqObj
    ? ((proveL2ReqObj.params ?? {}) as Record<string, any>)
    : null;
  const proveL2AuthCheck =
    isFortProveL2 && proveL2Params ? inspectL2RequestForSpendAuthority(proveL2Params) : null;
  const proveL2CrossTagTargets =
    isFortProveL2 && proveL2ActionType === "verified_l2_call" && proveL2Params && proveL2ReqObj
      ? extractCrossContractTagTargets(
          proveL2Params,
          String(proveL2ReqObj.contract_address ?? proveL2ReqObj.contractAddress ?? "")
        )
      : [];
  const [globalSpendSkConfirmed, setGlobalSpendSkConfirmed] = useState(false);
  const [consentedCrossTags, setConsentedCrossTags] = useState<Record<string, boolean>>({});
  const requiresGlobalSpendSkConsent = Boolean(
    isFortProveL2 && proveL2ActionType === "verified_l2_call" && proveL2AuthCheck?.usesGlobalSpendSk
  );
  const missingCrossTagConsent = proveL2CrossTagTargets.some((t) => !consentedCrossTags[t]);
  const evmTxObj =
    isEvmSendTx && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const evmNet =
    isEvmSendTx && allNetworks
      ? allNetworks.find((n) => n.kind === "evm" && n.caip2 === request.chainId)
      : undefined;
  let evmValueFormatted: string | null = null;
  let evmGasDisplay: string | null = null;
  if (evmTxObj) {
    try {
      const wei = evmTxObj.value ? BigInt(String(evmTxObj.value)) : 0n;
      evmValueFormatted = `${formatTokenBalance(wei, 18, 6)} ${evmNet?.symbol ?? "ETH"}`;
    } catch {
      evmValueFormatted = String(evmTxObj.value ?? "0");
    }
    if (evmTxObj.gas !== undefined && evmTxObj.gas !== null) {
      try {
        evmGasDisplay = BigInt(String(evmTxObj.gas)).toLocaleString();
      } catch {
        evmGasDisplay = String(evmTxObj.gas);
      }
    }
  }
  const decodedEvmCall = evmTxObj ? decodeEvmCalldata(evmTxObj.data) : null;
  const typedDataSummary = isTypedData ? inspectTypedDataRequest(request.params) : null;
  const personalSignText = isPersonalSign ? decodePersonalSignPreview(request.params[0]) : null;
  const txObj =
    isFortSignTx && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const decodedFrc20 = txObj ? decodeFrc20Calldata(txObj.data) : null;
  let fortValueDisplay: string | null = null;
  let fortHasAttachedValue = false;
  if (txObj) {
    try {
      const rawVal = txObj.value !== undefined && txObj.value !== null && txObj.value !== ""
        ? BigInt(String(txObj.value))
        : 0n;
      fortValueDisplay = `${formatTokenBalance(rawVal, 18, 6)} FORT (${rawVal.toString()} base units)`;
      const hasData =
        (Array.isArray(txObj.data) && txObj.data.length > 0) ||
        (typeof txObj.data === "string" && txObj.data.replace(/^0x/i, "").length > 0);
      fortHasAttachedValue = hasData && rawVal > 0n;
    } catch {
      fortValueDisplay = String(txObj.value ?? 0);
    }
  }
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
            <div className="hp-row" style={{ marginBottom: 4 }}>
              <strong>{request.peer.name}</strong>
              <span className="hp-badge">{request.chainId}</span>
            </div>
            <div className="hp-muted hp-mono" style={{ fontSize: "0.72rem", marginBottom: 4, wordBreak: "break-all" }}>
              {request.peer.url || "(no URL provided)"} · unverified self-asserted dApp URL
            </div>
            <div className="hp-muted" style={{ fontSize: "0.78rem" }}>
              Method: <span className="hp-mono" style={{ color: "var(--honey-bright)" }}>{request.method}</span>
            </div>
            <div className="hp-muted" style={{ fontSize: "0.76rem", marginTop: 4 }}>
              Account: {account.label} ({(account.evmAddress ?? account.fortitude?.address ?? "").slice(0, 10)}…)
            </div>
          </div>

          {isEvmSendTx && evmTxObj && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Decoded EVM Transaction Summary</div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">To</span>
                <span className="hp-mono" style={{ maxWidth: 230, overflow: "hidden", textOverflow: "ellipsis" }}>
                  {typeof evmTxObj.to === "string" ? evmTxObj.to : "Contract Deployment"}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Native Value</span>
                <span className="hp-mono" style={{ fontWeight: 700 }}>
                  {evmValueFormatted}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Gas Limit</span>
                <span className="hp-mono">
                  {evmGasDisplay ?? "Auto-estimated (bounded ≤ 30M)"}
                </span>
              </div>
              {decodedEvmCall && (
                <>
                  <div className="hp-row" style={{ marginBottom: 4 }}>
                    <span className="hp-muted">Decoded Call</span>
                    <span className="hp-badge" style={{ color: decodedEvmCall.isHighRisk ? "#f87171" : undefined }}>
                      {decodedEvmCall.action}()
                    </span>
                  </div>
                  {decodedEvmCall.fromAddr && (
                    <div className="hp-row" style={{ marginBottom: 4 }}>
                      <span className="hp-muted">From</span>
                      <span className="hp-mono">{decodedEvmCall.fromAddr}</span>
                    </div>
                  )}
                  <div className="hp-row" style={{ marginBottom: 4 }}>
                    <span className="hp-muted">
                      {decodedEvmCall.action === "approve" ||
                      decodedEvmCall.action === "increaseAllowance"
                        ? "Spender"
                        : decodedEvmCall.action === "setApprovalForAll"
                          ? "Operator"
                          : "Recipient"}
                    </span>
                    <span className="hp-mono">{decodedEvmCall.target}</span>
                  </div>
                  {decodedEvmCall.rawAmount !== undefined && (
                    <div className="hp-row">
                      <span className="hp-muted">Raw Token Units</span>
                      <span className="hp-mono">
                        {decodedEvmCall.rawAmount >= 1n << 255n
                          ? "UNLIMITED (MAX_UINT256)"
                          : decodedEvmCall.rawAmount.toString()}
                      </span>
                    </div>
                  )}
                  {decodedEvmCall.approvedBool !== undefined && (
                    <div className="hp-row">
                      <span className="hp-muted">Approved</span>
                      <span className="hp-mono" style={{ color: decodedEvmCall.approvedBool ? "#f87171" : undefined }}>
                        {decodedEvmCall.approvedBool ? "TRUE (ALL ASSETS)" : "false (revoke)"}
                      </span>
                    </div>
                  )}
                  {decodedEvmCall.riskMessage && (
                    <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
                      {decodedEvmCall.riskMessage}
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {isTypedData && typedDataSummary && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">EIP-712 Typed Data Summary</div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Primary Type</span>
                <span className="hp-mono" style={{ fontWeight: 700 }}>
                  {typedDataSummary.primaryType}
                </span>
              </div>
              {typedDataSummary.domainName && (
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Domain</span>
                  <span className="hp-mono">{typedDataSummary.domainName}</span>
                </div>
              )}
              {typedDataSummary.verifyingContract && (
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Verifying Contract</span>
                  <span className="hp-mono">{typedDataSummary.verifyingContract}</span>
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Domain Chain ID</span>
                <span className="hp-mono" style={{ color: typedDataSummary.missingChainId ? "#f87171" : undefined }}>
                  {typedDataSummary.domainChainId ?? "MISSING (cross-chain replay risk)"}
                </span>
              </div>
              {typedDataSummary.isPermit && (
                <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
                  <strong>Token Permit / Permit2 Signature Detected!</strong> This off-chain signature
                  can authorize token spending without an on-chain approval tx.
                  {typedDataSummary.spender && <div>Spender: {typedDataSummary.spender}</div>}
                  {typedDataSummary.amount && <div>Amount: {typedDataSummary.amount}</div>}
                  {typedDataSummary.deadline && <div>Deadline: {typedDataSummary.deadline}</div>}
                </div>
              )}
              {typedDataSummary.missingChainId && (
                <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
                  Warning: EIP-712 domain omits <code>chainId</code>. This signature could be replayed
                  across other EVM chains!
                </div>
              )}
            </div>
          )}

          {isPersonalSign && personalSignText !== null && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Human-Readable Message (EIP-191)</div>
              <pre
                style={{
                  margin: 0,
                  fontSize: "0.76rem",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                  maxHeight: 140,
                  overflowY: "auto",
                }}
              >
                {personalSignText}
              </pre>
            </div>
          )}

          {isFortSignMsg && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Domain-Separated Fortitude Message (fort:msg:v1:)</div>
              <pre
                style={{
                  margin: 0,
                  fontSize: "0.76rem",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                  maxHeight: 140,
                  overflowY: "auto",
                }}
              >
                {String(request.params[0] ?? "")}
              </pre>
            </div>
          )}

          {isFortScopedPermit && permitReqObj && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">FRC-2634 Scoped Cross-Contract Permit</div>
              {typeof permitReqObj.description === "string" && permitReqObj.description && (
                <div className="hp-muted" style={{ marginBottom: 6 }}>
                  {permitReqObj.description}
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Token</span>
                <span className="hp-mono" style={{ maxWidth: 230, overflow: "hidden", textOverflow: "ellipsis" }}>
                  {String(permitReqObj.token_address ?? permitReqObj.tokenAddress ?? "missing")}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Spender</span>
                <span className="hp-mono" style={{ maxWidth: 230, overflow: "hidden", textOverflow: "ellipsis" }}>
                  {String(permitReqObj.spender_address ?? permitReqObj.spenderAddress ?? "missing")}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Max Amount (raw)</span>
                <span className="hp-mono" style={{ fontWeight: 700 }}>
                  {String(permitReqObj.max_amount ?? permitReqObj.maxAmount ?? "0")}
                </span>
              </div>
              {permitReqObj.amount !== undefined && (
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Exact Amount (raw)</span>
                  <span className="hp-mono">{String(permitReqObj.amount)}</span>
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Expires</span>
                <span className="hp-mono">
                  {permitReqObj.expiry_ms ?? permitReqObj.expiryMs
                    ? new Date(Number(permitReqObj.expiry_ms ?? permitReqObj.expiryMs)).toLocaleString()
                    : "default (+30 min)"}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 6 }}>
                <span className="hp-muted">Execution</span>
                <span className="hp-badge green">
                  {permitReqObj.submit === true ? "Prove & Submit On-Chain" : "Sign Permit Locally"}
                </span>
              </div>
              {(() => {
                const cbPreview = decodePermitCallbackPreview(
                  String(permitReqObj.callback_data_hex ?? permitReqObj.callbackDataHex ?? "")
                );
                if (!cbPreview) return null;
                return (
                  <div
                    style={{
                      marginBottom: 8,
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "rgba(147, 64, 255, 0.08)",
                      border: "1px solid rgba(147, 64, 255, 0.25)",
                      fontSize: "0.72rem",
                    }}
                  >
                    <div style={{ fontWeight: 700, marginBottom: 3 }}>
                      Decoded Bound Callback ({cbPreview.byteLength}B)
                    </div>
                    <div>{cbPreview.summary}</div>
                    {cbPreview.beneficiaryTagHex && (
                      <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                        Beneficiary: 0x{cbPreview.beneficiaryTagHex}
                      </div>
                    )}
                    {cbPreview.tokenOutTagHex && (
                      <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                        Token Out: 0x{cbPreview.tokenOutTagHex}
                      </div>
                    )}
                    {cbPreview.recipientTagHex && (
                      <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                        Recipient: 0x{cbPreview.recipientTagHex}
                      </div>
                    )}
                    {cbPreview.amountOutMin !== undefined && (
                      <div className="hp-mono" style={{ marginTop: 2 }}>
                        Min Output: {cbPreview.amountOutMin}
                        {cbPreview.deadlineMs
                          ? ` · Deadline: ${new Date(cbPreview.deadlineMs).toLocaleString()}`
                          : ""}
                      </div>
                    )}
                    {cbPreview.heuristicWarning && (
                      <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 4, fontSize: "0.7rem" }}>
                        {cbPreview.heuristicWarning}
                      </div>
                    )}
                    <details style={{ marginTop: 4 }}>
                      <summary style={{ cursor: "pointer", fontSize: "0.7rem" }}>
                        Raw callback hex ({cbPreview.byteLength}B)
                      </summary>
                      <div className="hp-mono" style={{ marginTop: 4, wordBreak: "break-all", maxHeight: 90, overflowY: "auto" }}>
                        {cbPreview.rawHexPreview}
                      </div>
                    </details>
                  </div>
                );
              })()}
              {Array.isArray(permitReqObj.derived_slots ?? permitReqObj.derivedSlots) &&
                ((permitReqObj.derived_slots ?? permitReqObj.derivedSlots) as any[]).length > 0 && (
                  <div
                    style={{
                      marginBottom: 8,
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "rgba(147, 64, 255, 0.08)",
                      border: "1px solid rgba(147, 64, 255, 0.25)",
                      fontSize: "0.71rem",
                    }}
                  >
                    <div style={{ fontWeight: 700, marginBottom: 3 }}>
                      Callback Derived Claim / Tag Slots ({((permitReqObj.derived_slots ?? permitReqObj.derivedSlots) as any[]).length})
                    </div>
                    {((permitReqObj.derived_slots ?? permitReqObj.derivedSlots) as any[]).map((s, idx) => (
                      <div key={idx} className="hp-mono" style={{ wordBreak: "break-all" }}>
                        offset {String(s.byte_offset)}:{" "}
                        {s.claim
                          ? `claim("${String(s.claim.claim_label)}") @ ${String(s.claim.contract_address)}`
                          : `scopedTag(${String(s.scoped_tag_contract)})`}
                      </div>
                    ))}
                  </div>
                )}
              {Array.isArray(permitReqObj.payout_slots ?? permitReqObj.payoutSlots) &&
                ((permitReqObj.payout_slots ?? permitReqObj.payoutSlots) as any[]).length > 0 && (
                  <div
                    style={{
                      marginBottom: 8,
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "rgba(16, 185, 129, 0.1)",
                      border: "1px solid rgba(16, 185, 129, 0.3)",
                      fontSize: "0.71rem",
                    }}
                  >
                    <div style={{ fontWeight: 700, marginBottom: 3 }}>
                      Callback Native FORT Payout Slots ({((permitReqObj.payout_slots ?? permitReqObj.payoutSlots) as any[]).length})
                    </div>
                    {((permitReqObj.payout_slots ?? permitReqObj.payoutSlots) as any[]).map((s, idx) => (
                      <div key={idx} className="hp-mono" style={{ wordBreak: "break-all" }}>
                        offset {String(s.byte_offset)}: {String(s.amount_base_units ?? "0")} raw &rarr; sealed to your wallet (FIP-115)
                      </div>
                    ))}
                  </div>
                )}
              <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.73rem" }}>
                <strong>Public FRC-20 Notice:</strong> FRC-20 balances and swap amounts are public.
                This single-use STARK permit binds token, spender, amount cap, operation, and expiry
                while keeping your wallet&apos;s spend key in local RAM.
              </div>
            </div>
          )}

          {isFortClaimCommitment && claimCommReqObj && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Derive Wallet Claim Commitment (B2)</div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Contract</span>
                <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                  {String(claimCommReqObj.contract_address ?? claimCommReqObj.contractAddress ?? "missing")}
                </span>
              </div>
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Claim Label</span>
                <span className="hp-mono" style={{ fontWeight: 700 }}>
                  {String(claimCommReqObj.claim_label ?? claimCommReqObj.claimLabel ?? "missing")}
                </span>
              </div>
              {typeof (claimCommReqObj.claim_nonce_hex ?? claimCommReqObj.claimNonceHex) === "string" && (
                <div style={{ marginBottom: 4 }}>
                  <div className="hp-muted">Explicit Nonce</div>
                  <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                    {String(claimCommReqObj.claim_nonce_hex ?? claimCommReqObj.claimNonceHex)}
                  </div>
                </div>
              )}
              <div className="hp-alert" style={{ marginBottom: 0, marginTop: 6, fontSize: "0.73rem" }}>
                <ShieldCheck size={12} style={{ display: "inline", marginRight: 5 }} />
                Only the public 32-byte commitment and nonce are returned. Your claim secret stays
                in Honeypot RAM and the label is namespaced to <code>{request.peer.url || request.peer.name}</code>.
              </div>
            </div>
          )}

          {isFortShieldedBalance && parsedBalanceReq && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">
                Consent-Gated Shielded Balance Read ({parsedBalanceReq.mode === "sufficient" ? "Sufficiency Check Only" : "Balance Disclosure"})
              </div>
              <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 8 }}>
                Select ONLY the contracts you want <strong>{request.peer.name}</strong> to read for
                this session. All items default to <strong>off</strong>. Zero note IDs or nullifiers are shared.
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {parsedBalanceReq.requests.map((item, idx) => {
                  const k = shieldedBalanceConsentKey(item);
                  return (
                    <label
                      key={`${k}-${idx}`}
                      style={{
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 8,
                        cursor: "pointer",
                        padding: "6px 8px",
                        borderRadius: 6,
                        background: "rgba(147, 64, 255, 0.06)",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(selectedBalanceKeys[k])}
                        onChange={(e) =>
                          setSelectedBalanceKeys((prev) => ({ ...prev, [k]: e.target.checked }))
                        }
                        style={{ accentColor: "#9340ff", marginTop: 2 }}
                      />
                      <div style={{ flex: 1 }}>
                        <div style={{ fontWeight: 700, fontSize: "0.74rem" }}>
                          {item.kind === "native_fort"
                            ? "Native Shielded FORT"
                            : item.kind === "fortswap_vault"
                              ? "FortSwap ShieldedAssetVault Notes"
                              : "Private FRC-34 Token"}
                        </div>
                        {item.contract_address && (
                          <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            Contract: {item.contract_address}
                          </div>
                        )}
                        {item.asset && (
                          <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            Asset: {item.asset}
                          </div>
                        )}
                        {parsedBalanceReq.mode === "sufficient" && item.amount_base_units && (
                          <div className="hp-mono" style={{ fontSize: "0.69rem" }}>
                            Check &ge; {item.amount_base_units} raw
                          </div>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          {isFortProveL2 && proveL2ReqObj && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Verified Shielded L2 Proving Request</div>
              {typeof proveL2ReqObj.description === "string" && proveL2ReqObj.description && (
                <div className="hp-muted" style={{ marginBottom: 6 }}>
                  {proveL2ReqObj.description}
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Action Type</span>
                <span className="hp-badge purple">
                  {String(proveL2ReqObj.action_type ?? proveL2ReqObj.actionType ?? "unknown")}
                </span>
              </div>
              <div style={{ marginBottom: 4 }}>
                <div className="hp-muted">Contract</div>
                <div className="hp-mono" style={{ wordBreak: "break-all", marginTop: 1 }}>
                  {String(proveL2ReqObj.contract_address ?? proveL2ReqObj.contractAddress ?? "missing")}
                </div>
              </div>
              {(() => {
                const actionType = String(proveL2ReqObj.action_type ?? proveL2ReqObj.actionType ?? "");
                const sp = (proveL2ReqObj.params ?? {}) as Record<string, any>;
                const fnName = sp.function_name ?? sp.functionName;
                const pubs = (sp.public_bytes32 ?? sp.publicBytes32 ?? {}) as Record<string, string>;
                const pubU128 = (sp.public_u128s ?? sp.publicU128s ?? {}) as Record<string, string>;
                const pubU64 = (sp.public_u64s ?? sp.publicU64s ?? {}) as Record<string, string | number>;
                const abiArgs = (sp.args ?? {}) as Record<string, unknown>;
                const authCheck = inspectL2RequestForSpendAuthority(sp);
                const pubEntries: Array<[string, string]> = [
                  ...Object.entries(abiArgs).map(([k, v]): [string, string] => [`arg.${k}`, String(v)]),
                  ...Object.entries(pubU128).map(([k, v]): [string, string] => [k, String(v)]),
                  ...Object.entries(pubU64).map(([k, v]): [string, string] => [k, String(v)]),
                  ...Object.entries(pubs).map(([k, v]): [string, string] => [k, String(v)]),
                ];
                return (
                  <>
                    {actionType === "frc34_mint" && (
                      <div style={{ marginBottom: 6 }}>
                        {sp.amount_base_units && (
                          <div className="hp-row" style={{ marginBottom: 3 }}>
                            <span className="hp-muted">Mint Amount (raw)</span>
                            <span className="hp-mono" style={{ fontWeight: 700 }}>{String(sp.amount_base_units)}</span>
                          </div>
                        )}
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Recipient</span>
                          <span className="hp-mono">{sp.recipient ? String(sp.recipient) : "Self (this wallet)"}</span>
                        </div>
                        {sp.testnet_minter_seed_hex && (
                          <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.71rem" }}>
                            Testnet-only public minter seed supplied (enforced chain 4314 only).
                          </div>
                        )}
                      </div>
                    )}
                    {(actionType === "fortswap_claim_to_vault_note" ||
                      actionType === "fortswap_redeem_claim") && (
                      <div style={{ marginBottom: 6 }}>
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Claim Label</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>{String(sp.claim_label ?? sp.claimLabel ?? "")}</span>
                        </div>
                        {actionType === "fortswap_redeem_claim" && (
                          <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                            Single-approval resumable exit: Vault Claim &rarr; Vault Note &rarr; Withdraw (and FRC-34 Escrow Claim if needed), using ephemeral callers.
                          </div>
                        )}
                      </div>
                    )}
                    {actionType === "frc34_transfer" && (
                      <div style={{ marginBottom: 6 }}>
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Transfer Amount (raw)</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>
                            {String(sp.amount_base_units ?? sp.amountBaseUnits ?? "0")}
                          </span>
                        </div>
                        <div style={{ marginBottom: 3 }}>
                          <div className="hp-muted">Recipient</div>
                          <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                            {String(sp.recipient ?? sp.recipient_shielded_address ?? "missing")}
                          </div>
                        </div>
                      </div>
                    )}
                    {actionType === "frc34_deposit_to_escrow" && (
                      <div style={{ marginBottom: 6 }}>
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Deposit Amount (raw)</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>
                            {String(sp.amount_base_units ?? sp.amountBaseUnits ?? "0")}
                          </span>
                        </div>
                        <div style={{ marginBottom: 3 }}>
                          <div className="hp-muted">Target Escrow Contract</div>
                          <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                            {String(sp.target_contract ?? sp.targetContract ?? "missing")}
                          </div>
                        </div>
                        {(sp.deposit_commitment_hex ?? sp.depositCommitmentHex) && (
                          <div style={{ marginBottom: 3 }}>
                            <div className="hp-muted">Deposit Commitment</div>
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              {String(sp.deposit_commitment_hex ?? sp.depositCommitmentHex)}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                    {actionType === "frc34_claim_from_escrow" && (
                      <div style={{ marginBottom: 6 }}>
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Claim Amount (raw)</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>
                            {String(sp.amount_base_units ?? sp.amountBaseUnits ?? "0")}
                          </span>
                        </div>
                        <div className="hp-row" style={{ marginBottom: 3 }}>
                          <span className="hp-muted">Claim Label</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>
                            {String(sp.claim_label ?? sp.claimLabel ?? "missing")}
                          </span>
                        </div>
                        {(sp.claim_nonce_hex ?? sp.claimNonceHex) && (
                          <div style={{ marginBottom: 3 }}>
                            <div className="hp-muted">Claim Nonce</div>
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              {String(sp.claim_nonce_hex ?? sp.claimNonceHex)}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                    {actionType === "fortswap_vault_withdraw" && (
                      <div style={{ marginBottom: 6 }}>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                          Asset: {String(sp.asset ?? "")}
                        </div>
                        <div className="hp-row" style={{ marginTop: 3 }}>
                          <span className="hp-muted">Amount (raw)</span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>{String(sp.amount_base_units ?? "")}</span>
                        </div>
                        <div className="hp-row" style={{ marginTop: 3 }}>
                          <span className="hp-muted">Auto-Settle FRC-34</span>
                          <span className="hp-mono">{sp.settle_to_wallet ? "Yes (2nd tx)" : "No"}</span>
                        </div>
                        {(sp.recipient_or_claim_hex ?? sp.recipientOrClaimHex) && (
                          <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 0, fontSize: "0.72rem" }}>
                            <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                            <strong>EXTERNAL RECIPIENT OVERRIDE:</strong> This withdrawal directs funds to{" "}
                            <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                              {String(sp.recipient_or_claim_hex ?? sp.recipientOrClaimHex)}
                            </span>{" "}
                            instead of your own wallet tag/claim!
                          </div>
                        )}
                      </div>
                    )}
                    {(() => {
                      const rawAttached = sp.attached_value_base_units ?? sp.attachedValueBaseUnits;
                      if (!rawAttached || String(rawAttached) === "0") return null;
                      let fmt = String(rawAttached);
                      try {
                        fmt = `${formatTokenBalance(BigInt(fmt), 18, 6)} FORT (${fmt} raw)`;
                      } catch {}
                      return (
                        <div className="hp-alert error" style={{ marginBottom: 6, fontSize: "0.72rem" }}>
                          <strong>Attached Native FORT Value:</strong> <span className="hp-mono">{fmt}</span>
                        </div>
                      );
                    })()}
                    {typeof (sp.calldata_prefix_hex ?? sp.calldataPrefixHex) === "string" &&
                      String(sp.calldata_prefix_hex ?? sp.calldataPrefixHex).trim().length > 0 && (
                        <div style={{ marginBottom: 6, fontSize: "0.71rem" }}>
                          <div className="hp-muted">Raw Calldata Prefix Hex</div>
                          <div
                            className="hp-mono"
                            style={{
                              marginTop: 3,
                              padding: "6px 8px",
                              borderRadius: 6,
                              background: "rgba(147, 64, 255, 0.06)",
                              wordBreak: "break-all",
                              maxHeight: 110,
                              overflowY: "auto",
                            }}
                          >
                            {String(sp.calldata_prefix_hex ?? sp.calldataPrefixHex)}
                          </div>
                        </div>
                      )}
                    {fnName && (
                      <div className="hp-row" style={{ marginBottom: 4 }}>
                        <span className="hp-muted">Circuit Function</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>{String(fnName)}</span>
                      </div>
                    )}
                    {actionType === "verified_l2_call" && (
                      <div className="hp-row" style={{ marginBottom: 4 }}>
                        <span className="hp-muted">Caller Identity</span>
                        <span className="hp-mono">
                          {sp.scoped === false ? "Ephemeral (unscoped)" : "Scoped contract tag"}
                        </span>
                      </div>
                    )}
                    {pubEntries.length > 0 && (
                      <div style={{ marginBottom: 6, fontSize: "0.71rem" }}>
                        <div className="hp-muted">Full Call &amp; Public Circuit Inputs ({pubEntries.length})</div>
                        <div
                          style={{
                            marginTop: 4,
                            display: "flex",
                            flexDirection: "column",
                            gap: 4,
                            maxHeight: 170,
                            overflowY: "auto",
                            padding: "6px 8px",
                            borderRadius: 6,
                            background: "rgba(147, 64, 255, 0.06)",
                          }}
                        >
                          {pubEntries.map(([k, v]) => (
                            <div key={k} className="hp-mono" style={{ wordBreak: "break-all" }}>
                              <strong>{k}</strong>: {v}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                    {authCheck.touchesSpendAuthority && (
                      <div className="hp-alert error" style={{ marginBottom: 6, fontSize: "0.72rem" }}>
                        <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                        <strong>Spend-Key / Secret Authority Warning:</strong> This circuit derives
                        values from your wallet secrets ({authCheck.reasons.join("; ")}). Derived
                        public values become visible on-chain. Only approve contracts you trust.
                        {requiresGlobalSpendSkConsent && (
                          <label
                            style={{
                              display: "flex",
                              alignItems: "flex-start",
                              gap: 8,
                              marginTop: 8,
                              cursor: "pointer",
                            }}
                          >
                            <input
                              type="checkbox"
                              checked={globalSpendSkConfirmed}
                              onChange={(e) => setGlobalSpendSkConfirmed(e.target.checked)}
                              style={{ marginTop: 2 }}
                            />
                            <span>
                              I explicitly authorize this contract to prove with my global wallet{" "}
                              <code>$wallet.spendSk</code> (prefer <code>$wallet.contractSpendSk</code>{" "}
                              for third-party apps).
                            </span>
                          </label>
                        )}
                      </div>
                    )}
                    {proveL2CrossTagTargets.length > 0 && (
                      <div className="hp-alert error" style={{ marginBottom: 6, fontSize: "0.72rem" }}>
                        <div style={{ fontWeight: 700, marginBottom: 4 }}>
                          Cross-Contract Tag Linking Consent Required
                        </div>
                        <div style={{ marginBottom: 6 }}>
                          This call requests your scoped wallet tag for another contract(s), which
                          can correlate your activity across contracts. Check each contract to allow:
                        </div>
                        {proveL2CrossTagTargets.map((target) => (
                          <label
                            key={target}
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: 8,
                              marginBottom: 4,
                              cursor: "pointer",
                            }}
                          >
                            <input
                              type="checkbox"
                              checked={Boolean(consentedCrossTags[target])}
                              onChange={(e) =>
                                setConsentedCrossTags((prev) => ({
                                  ...prev,
                                  [target]: e.target.checked,
                                }))
                              }
                            />
                            <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                              {target}
                            </span>
                          </label>
                        ))}
                      </div>
                    )}
                  </>
                );
              })()}
              <div className="hp-row" style={{ marginBottom: 6 }}>
                <span className="hp-muted">Gas Limit</span>
                <span className="hp-mono">
                  {String(proveL2ReqObj.gas_limit ?? proveL2ReqObj.gasLimit ?? 6000000)}
                </span>
              </div>
              <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.73rem" }}>
                <ShieldCheck size={12} style={{ display: "inline", marginRight: 5 }} />
                Honeypot verifies the Fortscan circuit against live on-chain <code>code_hash</code>{" "}
                and generates the Plonky3 STARK proof strictly inside local browser RAM.
              </div>
            </div>
          )}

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
                    <span className="hp-muted">
                      {fortHasAttachedValue ? "Attached Value" : "Value"}
                    </span>
                    <span className="hp-mono" style={{ fontWeight: 700 }}>
                      {fortValueDisplay ?? String(txObj.value ?? 0)}
                    </span>
                  </div>
                  <div className="hp-row" style={{ marginBottom: 6 }}>
                    <span className="hp-muted">Gas Limit</span>
                    <span className="hp-mono">{String(txObj.gas_limit ?? 5000000)}</span>
                  </div>
                  {Array.isArray(txObj.derived_slots ?? txObj.derivedSlots) &&
                    ((txObj.derived_slots ?? txObj.derivedSlots) as any[]).length > 0 && (
                      <div
                        style={{
                          marginBottom: 8,
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.08)",
                          border: "1px solid rgba(147, 64, 255, 0.25)",
                          fontSize: "0.71rem",
                        }}
                      >
                        <div style={{ fontWeight: 700, marginBottom: 3 }}>
                          Wallet-Derived Claim / Tag Slots ({((txObj.derived_slots ?? txObj.derivedSlots) as any[]).length})
                        </div>
                        {((txObj.derived_slots ?? txObj.derivedSlots) as any[]).map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ wordBreak: "break-all" }}>
                            offset {String(s.byte_offset)}:{" "}
                            {s.claim
                              ? `claim("${String(s.claim.claim_label)}") @ ${String(s.claim.contract_address)}`
                              : `scopedTag(${String(s.scoped_tag_contract)})`}
                          </div>
                        ))}
                      </div>
                    )}
                  {Array.isArray(txObj.payout_slots ?? txObj.payoutSlots) &&
                    ((txObj.payout_slots ?? txObj.payoutSlots) as any[]).length > 0 && (
                      <div
                        style={{
                          marginBottom: 8,
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(16, 185, 129, 0.1)",
                          border: "1px solid rgba(16, 185, 129, 0.3)",
                          fontSize: "0.71rem",
                        }}
                      >
                        <div style={{ fontWeight: 700, marginBottom: 3 }}>
                          Wallet-Sealed Native FORT Payout Slots ({((txObj.payout_slots ?? txObj.payoutSlots) as any[]).length})
                        </div>
                        {((txObj.payout_slots ?? txObj.payoutSlots) as any[]).map((s, idx) => {
                          let amtFmt = String(s.amount_base_units ?? "0");
                          try {
                            amtFmt = `${formatTokenBalance(BigInt(amtFmt), 18, 6)} FORT (${amtFmt} raw)`;
                          } catch {}
                          return (
                            <div key={idx} className="hp-mono" style={{ wordBreak: "break-all" }}>
                              offset {String(s.byte_offset)}: {amtFmt} &rarr; sealed to your wallet (FIP-115)
                            </div>
                          );
                        })}
                      </div>
                    )}
                  {txObj.sponsored === true && typeof (txObj.sponsor_url ?? txObj.sponsorUrl) === "string" && (
                    <div
                      className="hp-row"
                      style={{
                        marginBottom: 8,
                        padding: "6px 8px",
                        borderRadius: 6,
                        background: "rgba(16, 185, 129, 0.12)",
                        border: "1px solid rgba(16, 185, 129, 0.35)",
                      }}
                    >
                      <span style={{ color: "#10b981", fontWeight: 600 }}>
                        Network Fee (FIP-103)
                      </span>
                      <span className="hp-mono" style={{ color: "#10b981", fontWeight: 700 }}>
                        0 FORT · Gas Sponsored
                      </span>
                    </div>
                  )}
                  {decodedFrc20 && (
                    <>
                      <div className="hp-row" style={{ marginBottom: 4 }}>
                        <span className="hp-muted">Decoded Call</span>
                        <span className="hp-badge" style={{ color: decodedFrc20.isUnlimited ? "#f87171" : undefined }}>
                          {decodedFrc20.action}
                        </span>
                      </div>
                      {decodedFrc20.fromTagHex && (
                        <div className="hp-row" style={{ marginBottom: 4 }}>
                          <span className="hp-muted">From Tag</span>
                          <span className="hp-mono">
                            {decodedFrc20.fromTagHex.slice(0, 14)}…{decodedFrc20.fromTagHex.slice(-8)}
                          </span>
                        </div>
                      )}
                      {decodedFrc20.tagHex && (
                        <div className="hp-row" style={{ marginBottom: 4 }}>
                          <span className="hp-muted">Target Tag</span>
                          <span className="hp-mono">
                            {decodedFrc20.tagHex.slice(0, 14)}…{decodedFrc20.tagHex.slice(-8)}
                          </span>
                        </div>
                      )}
                      {decodedFrc20.rawAmount !== undefined && (
                        <div className="hp-row" style={{ marginBottom: 4 }}>
                          <span className="hp-muted">Token Amount</span>
                          <span className="hp-mono">
                            {decodedFrc20.isUnlimited
                              ? "UNLIMITED (MAX_UINT256)"
                              : `${formatTokenBalance(decodedFrc20.rawAmount, 18, 6)} (${decodedFrc20.rawAmount.toString()} raw)`}
                          </span>
                        </div>
                      )}
                      {decodedFrc20.trailingBytes > 0 && (
                        <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 6, fontSize: "0.72rem" }}>
                          Warning: FRC-20 calldata includes {decodedFrc20.trailingBytes} unexpected
                          trailing byte{decodedFrc20.trailingBytes === 1 ? "" : "s"} beyond standard
                          ABI arguments.
                        </div>
                      )}
                    </>
                  )}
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
                color: "var(--text)",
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
              disabled={
                busy ||
                (requiresGlobalSpendSkConsent && !globalSpendSkConfirmed) ||
                missingCrossTagConsent
              }
              onClick={async () => {
                setBusy(true);
                setErr(null);
                try {
                  if (isFortShieldedBalance) {
                    const consented = Object.entries(selectedBalanceKeys)
                      .filter(([, checked]) => checked)
                      .map(([k]) => k);
                    await onConfirm({ consentedBalanceKeys: consented });
                  } else if (isFortProveL2 && proveL2ActionType === "verified_l2_call") {
                    const allowedTags = proveL2CrossTagTargets.filter(
                      (t) => Boolean(consentedCrossTags[t])
                    );
                    await onConfirm({
                      allowGlobalSpendSk: globalSpendSkConfirmed,
                      allowedScopedTagContracts: allowedTags,
                    });
                  } else {
                    await onConfirm();
                  }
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
