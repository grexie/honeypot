import React, { useEffect, useState } from "react";
import { AlertTriangle, Check, ExternalLink, Link2, Lock, ShieldCheck, Trash2, X } from "lucide-react";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { formatTokenBalance, isValidEvmAddress } from "../crypto/evm";
import {
  getFortShieldedContractTag40,
  type DerivedContractTag40,
} from "../crypto/fortitude";
import {
  decodeEvmCalldata,
  decodeFrc20Calldata,
  inspectTypedDataRequest,
  parseEvmHexQuantity,
} from "../services/calldataDecoders";
import {
  assertDisclosureVerifiedForSigning,
  verifyGithubRationaleDisclosure,
  type RationaleVerificationResult,
} from "../services/githubRationale";
import { RationaleVerificationCard } from "./RationaleVerificationCard";
import {
  EVM_GAS_LIMIT_CAPS,
  formatGwei,
  formatNativeWei,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";
import { fetchSpotUsdPrices, getEvmTxParams, type EvmTxParamsResult } from "../services/rpc";
import {
  tryParseScopedPermitRequest,
  tryParseShieldedL2ActionRequest,
  type NormalizedActionRequest,
  type NormalizedScopedPermitRequest,
} from "../services/actionIntentParser";
import { decodePermitCallbackPreview } from "../services/l2Prover";
import { fetchVerifiedContractCircuits } from "../services/verifiedCircuits";
import {
  normalizeShieldedBalanceRequests,
  shieldedBalanceConsentKey,
} from "../services/shieldedActions";
import type { NetworkConfig } from "../services/networks";
import { getKnownFortitudeContract } from "../services/tokens";
import {
  describeSessionAccounts,
  formatAccountOptionLabel,
} from "../services/accountSelection";
import {
  normalizeGenesisHash,
  parseFortitudeCaip2,
  validateFortGetTag40Request,
} from "../services/wcGuard";
import type {
  WcActiveSession,
  WcPendingRequest,
  WcSessionProposal,
} from "../services/walletConnect";

interface WalletConnectModalProps {
  sessions: WcActiveSession[];
  accounts?: DerivedWalletAccount[];
  onPairUri: (uri: string) => Promise<void>;
  onDisconnect: (sessionTopic: string) => Promise<void>;
  onClose: () => void;
}

export const WalletConnectModal: React.FC<WalletConnectModalProps> = ({
  sessions,
  accounts,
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
      <div className="hp-modal ph-no-capture" data-pii="true" onClick={(e) => e.stopPropagation()}>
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
            <strong>Hybrid X25519 + ML-KEM-1024 (Post-Quantum) + AES-256-GCM</strong>. dApps route
            transaction confirmations E2E-encrypted directly here.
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
            sessions.map((s) => {
              const sessionAcctLabels = accounts ? describeSessionAccounts(s, accounts) : [];
              return (
              <div key={s.sessionTopic} className="hp-card-box">
                <div className="hp-row" style={{ marginBottom: 6 }}>
                  <div>
                    <strong style={{ fontSize: "0.9rem" }}>{s.peer.name}</strong>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      {s.peer.url}
                    </div>
                    {sessionAcctLabels.length > 0 && (
                      <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 2 }}>
                        Account: <strong>{sessionAcctLabels.join(", ")}</strong>
                      </div>
                    )}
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
                    {s.e2eSuite === "x25519-mlkem1024" ? "PQ X25519+ML-KEM-1024" : "X25519"}
                  </span>
                  <span className="hp-muted">{s.chains.length} chains</span>
                </div>
              </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};

interface WcProposalModalProps {
  proposal: WcSessionProposal;
  account: DerivedWalletAccount;
  accounts?: DerivedWalletAccount[];
  allNetworks?: NetworkConfig[];
  onApprove: (
    approvedContractTagTargets: string[],
    selectedAccount: DerivedWalletAccount
  ) => Promise<void>;
  onReject: () => Promise<void>;
}

export const WcProposalModal: React.FC<WcProposalModalProps> = ({
  proposal,
  account,
  accounts,
  allNetworks,
  onApprove,
  onReject,
}) => {
  const [busy, setBusy] = useState(false);
  // Local account choice — NEVER mutates Honeypot's globally selected active account!
  const [selectedAccountId, setSelectedAccountId] = useState<string>(() => account.id);
  const availableAccounts = accounts && accounts.length > 0 ? accounts : [account];
  const selectedAccount =
    availableAccounts.find((a) => a.id === selectedAccountId) ?? account;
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
  const hasAnySupportedKey = proposal.requiredChains.some((c) => {
    if (c.startsWith("fortitude:")) {
      return !isUnsupportedFortChain(c) && Boolean(selectedAccount.fortitude);
    }
    if (c.startsWith("eip155:")) {
      const supported = !allNetworks || allNetworks.some((n) => n.kind === "evm" && n.caip2 === c);
      return supported && Boolean(selectedAccount.evmAddress);
    }
    return false;
  });

  return (
    <div className="hp-modal-backdrop">
      <div className="hp-modal ph-no-capture" data-pii="true">
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Link2 size={18} color="#f5a623" />
            Approve WalletConnect Session
          </div>
          <span className="hp-badge green">
            <Lock size={11} /> {proposal.proposerMlKemEk ? "PQ X25519+ML-KEM-1024" : "X25519 E2E"}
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
            <div style={{ marginBottom: 8 }}>
              <label className="hp-label" style={{ marginBottom: 4 }}>
                Account to Connect
              </label>
              {availableAccounts.length > 1 ? (
                <select
                  aria-label="Select account to connect"
                  value={selectedAccount.id}
                  onChange={(e) => setSelectedAccountId(e.target.value)}
                  disabled={busy}
                  className="hp-select"
                  style={{
                    width: "100%",
                    padding: "6px 10px",
                    fontSize: "0.77rem",
                  }}
                >
                  {availableAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {formatAccountOptionLabel(a, account.id, "all")}
                    </option>
                  ))}
                </select>
              ) : (
                <div className="hp-mono" style={{ fontWeight: 600 }}>
                  {formatAccountOptionLabel(selectedAccount, account.id, "all")}
                </div>
              )}
              {selectedAccount.id !== account.id && (
                <div className="hp-muted" style={{ fontSize: "0.71rem", marginTop: 4 }}>
                  Connecting <strong>{selectedAccount.label}</strong> to this dApp — your currently active Honeypot account ({account.label}) stays unchanged.
                </div>
              )}
            </div>
            {selectedAccount.evmAddress && (
              <div className="hp-mono" style={{ marginBottom: 4 }}>
                EVM: {selectedAccount.evmAddress}
              </div>
            )}
            {selectedAccount.fortitude && (
              <>
                <div className="hp-mono" style={{ color: "var(--fortitude-addr)" }}>
                  FORT: {selectedAccount.fortitude.address}
                </div>
                {proposal.requiredChains.some((c) => c.startsWith("fortitude:")) && (
                  <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 6 }}>
                    Connecting on Fortitude also shares your shielded display ID, recipient hash,
                    and public key with this dApp (private spend/viewing keys never leave Honeypot).
                  </div>
                )}
              </>
            )}
            {!hasAnySupportedKey && (
              <div className="hp-alert error" style={{ fontSize: "0.73rem", marginTop: 8, marginBottom: 0 }}>
                Account &ldquo;{selectedAccount.label}&rdquo; has no key matching the requested supported networks. Choose another account above.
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
                Scoped Contract Tag40 Access ({requestedTagTargets.length} requested)
              </div>
              <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 8 }}>
                Uncheck any contract you do not want this dApp to read balances or receive your
                contract-scoped <code>ft1…</code> tag40 for:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {requestedTagTargets.map((target) => {
                  const known = getKnownFortitudeContract(target);
                  return (
                    <label
                      key={target}
                      style={{
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 8,
                        cursor: "pointer",
                        padding: "5px 7px",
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
                        style={{ accentColor: "#9340ff", marginTop: 2 }}
                      />
                      <div style={{ flex: 1 }}>
                        {known && (
                          <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 2 }}>
                            <strong style={{ fontSize: "0.73rem" }}>{known.name}</strong>
                            <span className="hp-badge green" style={{ fontSize: "0.66rem", padding: "1px 6px" }}>
                              {known.badge}
                            </span>
                          </div>
                        )}
                        <span className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                          {target}
                        </span>
                      </div>
                    </label>
                  );
                })}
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
              disabled={busy || !hasAnySupportedKey}
              onClick={async () => {
                setBusy(true);
                const consented = requestedTagTargets.filter(
                  (t) => selectedTagTargets[t] !== false
                );
                await onApprove(consented, selectedAccount);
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
  isNonActiveSessionAccount?: boolean;
  activeNetwork?: NetworkConfig;
  allNetworks?: NetworkConfig[];
  initialGrantedBalanceKeys?: string[];
  onConfirm: (options?: {
    consentedBalanceKeys?: string[];
    normalizedAction?: NormalizedActionRequest;
    normalizedPermit?: NormalizedScopedPermitRequest;
    evmFeeConfirmation?: EvmFeeConfirmation;
    evmRevertAck?: boolean;
  }) => Promise<void>;
  onReject: () => Promise<void>;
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
  isNonActiveSessionAccount,
  activeNetwork,
  allNetworks,
  initialGrantedBalanceKeys,
  onConfirm,
  onReject,
}) => {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [typedDataRiskAck, setTypedDataRiskAck] = useState(false);
  const [evmRevertAck, setEvmRevertAck] = useState(false);
  const [evmFeePreview, setEvmFeePreview] = useState<EvmTxParamsResult | null>(null);
  const [evmFeeLoading, setEvmFeeLoading] = useState(false);
  const [evmFeeErr, setEvmFeeErr] = useState<string | null>(null);
  const [evmNativeUsdPrice, setEvmNativeUsdPrice] = useState<number | undefined>(undefined);
  const [evmFeeRefreshTick, setEvmFeeRefreshTick] = useState(0);

  const isFortSignTx = request.method === "fort_signTransaction";
  const isFortGetTag40 =
    request.method === "fort_getTag40" || request.method === "fort_getContractTag";
  const isEvmSendTx = request.method === "eth_sendTransaction";
  const isPersonalSign = request.method === "personal_sign";
  const isTypedData =
    request.method === "eth_signTypedData_v4" || request.method === "eth_signTypedData";
  const isFortSignMsg = request.method === "fort_signMessage";
  const isFortScopedPermit = request.method === "fort_signScopedPermit";
  const isFortProveL2 = request.method === "fort_proveAndCallL2";
  const isFortClaimCommitment = request.method === "fort_getClaimCommitment";
  const isFortShieldedBalance = request.method === "fort_getShieldedBalance";

  const parsedTag40Req = isFortGetTag40
    ? validateFortGetTag40Request({
        reqChainId: request.chainId,
        paramObj: request.params[0],
      })
    : null;
  const [tag40Preview, setTag40Preview] = useState<DerivedContractTag40 | null>(null);
  const [tag40PreviewErr, setTag40PreviewErr] = useState<string | null>(null);
  useEffect(() => {
    setTag40Preview(null);
    setTag40PreviewErr(null);
    if (!isFortGetTag40 || !parsedTag40Req?.ok) return;
    if (!account.fortitude) {
      setTag40PreviewErr("Active account does not have a Fortitude key.");
      return;
    }
    let cancelled = false;
    void getFortShieldedContractTag40(
      account.fortitude,
      parsedTag40Req.contract,
      parsedTag40Req.chainId
    )
      .then((res) => {
        if (!cancelled) setTag40Preview(res);
      })
      .catch((e: any) => {
        if (!cancelled) {
          setTag40PreviewErr(e instanceof Error ? e.message : "Failed to derive contract tag40.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [
    isFortGetTag40,
    parsedTag40Req?.ok,
    parsedTag40Req?.ok ? parsedTag40Req.contract : "",
    parsedTag40Req?.ok ? parsedTag40Req.chainId : 0,
    account.fortitude,
  ]);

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
  const parsedPermit = isFortScopedPermit
    ? tryParseScopedPermitRequest(request.params[0], { defaultSubmit: false })
    : null;
  const [verifiedPermitSpenderName, setVerifiedPermitSpenderName] = useState<string | null>(null);
  useEffect(() => {
    setVerifiedPermitSpenderName(null);
    if (!isFortScopedPermit || !parsedPermit?.ok || !activeNetwork || activeNetwork.kind !== "fortitude") {
      return;
    }
    let cancelled = false;
    void fetchVerifiedContractCircuits(activeNetwork, parsedPermit.value.spenderAddress)
      .then((v) => {
        if (!cancelled && v?.contractName) setVerifiedPermitSpenderName(v.contractName);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isFortScopedPermit, parsedPermit?.ok, parsedPermit?.ok ? parsedPermit.value.spenderAddress : "", activeNetwork]);
  const parsedL2Action = isFortProveL2
    ? tryParseShieldedL2ActionRequest(request.params[0])
    : null;
  const invalidCanonicalRequest = Boolean(
    (isFortScopedPermit && parsedPermit && !parsedPermit.ok) ||
      (isFortProveL2 && parsedL2Action && !parsedL2Action.ok) ||
      (isFortGetTag40 && (!parsedTag40Req?.ok || !account.fortitude || Boolean(tag40PreviewErr)))
  );
  const evmTxObj =
    isEvmSendTx && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const evmNet =
    isEvmSendTx && allNetworks
      ? allNetworks.find((n) => n.kind === "evm" && n.caip2 === request.chainId)
      : undefined;
  let evmValueFormatted: string | null = null;
  let evmValueWei: bigint | null = null;
  let evmGasDisplay: string | null = null;
  let evmTxInvalidReason: string | null = null;
  let evmIsContractCreation = false;
  if (evmTxObj) {
    const rawTo = evmTxObj.to;
    if (rawTo === undefined || rawTo === null || String(rawTo).trim() === "") {
      evmIsContractCreation = true;
    } else if (typeof rawTo !== "string" || !isValidEvmAddress(rawTo)) {
      evmTxInvalidReason = `Invalid EVM recipient address (${String(rawTo)}).`;
    }
    try {
      evmValueWei = parseEvmHexQuantity(evmTxObj.value, "value");
      evmValueFormatted = `${formatTokenBalance(evmValueWei, 18, 6)} ${evmNet?.symbol ?? "ETH"}`;
    } catch (e: any) {
      evmValueFormatted = String(evmTxObj.value ?? "0");
      evmTxInvalidReason = evmTxInvalidReason || (e?.message ?? "Malformed EVM transaction value.");
    }
    if (evmTxObj.gas !== undefined && evmTxObj.gas !== null && String(evmTxObj.gas).trim() !== "") {
      try {
        const g = parseEvmHexQuantity(evmTxObj.gas, "gas");
        evmGasDisplay = g.toLocaleString();
        if (g <= 0n || g > EVM_GAS_LIMIT_CAPS.wc_contract_call) {
          evmTxInvalidReason =
            evmTxInvalidReason ||
            `Requested gas limit (${g.toLocaleString()}) exceeds safe ceiling (${EVM_GAS_LIMIT_CAPS.wc_contract_call.toLocaleString()}).`;
        }
      } catch (e: any) {
        evmGasDisplay = String(evmTxObj.gas);
        evmTxInvalidReason = evmTxInvalidReason || (e?.message ?? "Malformed EVM gas limit.");
      }
    }
  }

  // H2 / P1-5: Pre-sign EVM fee preview for WalletConnect `eth_sendTransaction`
  useEffect(() => {
    setEvmFeePreview(null);
    setEvmFeeErr(null);
    setEvmRevertAck(false);
    if (!isEvmSendTx || !evmTxObj || !evmNet || !account.evmAddress || evmTxInvalidReason) {
      return;
    }
    let cancelled = false;
    setEvmFeeLoading(true);
    void (async () => {
      try {
        const to =
          typeof evmTxObj.to === "string" && evmTxObj.to.trim()
            ? (evmTxObj.to.trim() as `0x${string}`)
            : undefined;
        const val = evmValueWei ?? 0n;
        const data = (typeof evmTxObj.data === "string" && evmTxObj.data.trim() ? evmTxObj.data.trim() : "0x") as `0x${string}`;
        const gasOverride =
          evmTxObj.gas !== undefined && evmTxObj.gas !== null && String(evmTxObj.gas).trim() !== ""
            ? parseEvmHexQuantity(evmTxObj.gas, "gas")
            : undefined;
        const [params, prices] = await Promise.all([
          getEvmTxParams(
            evmNet,
            account.evmAddress!,
            { to, value: val, data },
            {
              txType: "wc_contract_call",
              gasOverride: gasOverride && gasOverride > 0n ? gasOverride : undefined,
              transferValueWei: val > 0n ? val : undefined,
              throwOnCapExceeded: false,
              allowRevertFallback: true,
            }
          ),
          evmNet.llamaPriceKey
            ? fetchSpotUsdPrices([evmNet.llamaPriceKey]).catch(() => ({} as Record<string, number>))
            : Promise.resolve({} as Record<string, number>),
        ]);
        if (!cancelled) {
          setEvmFeePreview(params);
          setEvmNativeUsdPrice(evmNet.llamaPriceKey ? prices[evmNet.llamaPriceKey] : undefined);
        }
      } catch (e: any) {
        if (!cancelled) setEvmFeeErr(e?.message || "Failed to estimate EVM network fee.");
      } finally {
        if (!cancelled) setEvmFeeLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [isEvmSendTx, evmTxObj, evmNet, account.evmAddress, evmTxInvalidReason, evmFeeRefreshTick]);

  const decodedEvmCall = evmTxObj ? decodeEvmCalldata(evmTxObj.data) : null;
  const typedDataSummary = isTypedData
    ? inspectTypedDataRequest(request.params, request.chainId)
    : null;
  const typedDataBlocked = Boolean(
    isTypedData &&
      (!typedDataSummary ||
        typedDataSummary.missingChainId ||
        typedDataSummary.invalidChainId ||
        typedDataSummary.chainIdMismatch ||
        typedDataSummary.malformedPermit ||
        typedDataSummary.blockReasons.length > 0)
  );
  const typedDataNeedsAck = Boolean(
    isTypedData &&
      typedDataSummary &&
      !typedDataBlocked &&
      (typedDataSummary.isPermit || typedDataSummary.isHighRisk || typedDataSummary.isUnlimited)
  );
  const evmSendBlocked = Boolean(
    isEvmSendTx &&
      (Boolean(evmTxInvalidReason) ||
        evmFeeLoading ||
        !evmFeePreview ||
        !evmFeePreview.feeCheck.ok ||
        (evmFeePreview.simulationReverted && !evmRevertAck))
  );
  const personalSignText = isPersonalSign ? decodePersonalSignPreview(request.params[0]) : null;
  const reqFortChain = isFortSignTx ? parseFortitudeCaip2(request.chainId) : null;
  const txObj =
    isFortSignTx && request.params[0] && typeof request.params[0] === "object"
      ? (request.params[0] as Record<string, unknown>)
      : null;
  const decodedFrc20 = txObj
    ? decodeFrc20Calldata(txObj.data, {
        chainId: reqFortChain ?? activeNetwork?.chainId,
        contractAddress: typeof txObj.to === "string" ? txObj.to : undefined,
      })
    : null;
  const fortDisclosure = decodedFrc20?.disclosure;
  const fortDisclosureKey = fortDisclosure
    ? `${fortDisclosure.rationaleUrl}|${fortDisclosure.rationaleHashHex}|${fortDisclosure.malformed ? "1" : "0"}`
    : "";
  const [rationaleLoading, setRationaleLoading] = useState(false);
  const [rationaleResult, setRationaleResult] = useState<RationaleVerificationResult | null>(null);
  const [rationaleRefreshTick, setRationaleRefreshTick] = useState(0);
  useEffect(() => {
    setRationaleResult(null);
    if (!fortDisclosure) {
      setRationaleLoading(false);
      return;
    }
    let cancelled = false;
    setRationaleLoading(true);
    void verifyGithubRationaleDisclosure(fortDisclosure)
      .then((res) => {
        if (!cancelled) setRationaleResult(res);
      })
      .finally(() => {
        if (!cancelled) setRationaleLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [fortDisclosureKey, rationaleRefreshTick]);
  const rationaleBlocked = Boolean(
    fortDisclosure && (rationaleLoading || !rationaleResult || !rationaleResult.ok)
  );
  const knownFortSignTarget =
    txObj && typeof txObj.to === "string"
      ? getKnownFortitudeContract(txObj.to, reqFortChain ?? activeNetwork?.chainId)
      : null;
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
      <div className="hp-modal ph-no-capture" data-pii="true">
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
            <div className="hp-muted" style={{ fontSize: "0.76rem", marginTop: 4, display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
              <span>
                Session Account: <strong>{account.label}</strong> ({(account.evmAddress ?? account.fortitude?.address ?? "").slice(0, 10)}…)
              </span>
              {isNonActiveSessionAccount && (
                <span className="hp-badge" style={{ fontSize: "0.66rem" }}>
                  Connected Account (Not Active)
                </span>
              )}
            </div>
          </div>

          {isEvmSendTx && evmTxObj && (
            <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
              <div className="hp-label">Decoded EVM Transaction Summary</div>
              <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                <span className="hp-muted" style={{ flexShrink: 0 }}>To</span>
                <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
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
                  {evmGasDisplay ??
                    (evmFeePreview
                      ? `${evmFeePreview.gas.toLocaleString()} (bounded ≤ ${EVM_GAS_LIMIT_CAPS.wc_contract_call.toLocaleString()})`
                      : `Auto-estimated (bounded ≤ ${EVM_GAS_LIMIT_CAPS.wc_contract_call.toLocaleString()})`)}
                </span>
              </div>
              {evmIsContractCreation && (
                <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 6, fontSize: "0.72rem" }}>
                  <strong>Contract Creation Transaction (`to` omitted):</strong> This transaction
                  deploys raw bytecode onto {evmNet?.shortName ?? request.chainId}. Verify you
                  intended to deploy a contract.
                </div>
              )}
              {evmTxInvalidReason && (
                <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 6, fontSize: "0.72rem" }}>
                  <strong>Blocked Invalid Transaction:</strong> {evmTxInvalidReason}
                </div>
              )}
              <div
                style={{
                  marginTop: 6,
                  marginBottom: 6,
                  padding: "7px 9px",
                  borderRadius: 6,
                  background: "var(--bg-surface-soft)",
                  border: "1px solid var(--border)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 3,
                }}
              >
                <div className="hp-row">
                  <strong>Pre-Sign Network Fee ({evmNet?.shortName ?? request.chainId})</strong>
                  <button
                    type="button"
                    style={{
                      background: "none",
                      border: "none",
                      color: "var(--honey-bright)",
                      fontSize: "0.7rem",
                      cursor: "pointer",
                      fontWeight: 600,
                    }}
                    onClick={() => setEvmFeeRefreshTick((n) => n + 1)}
                    disabled={evmFeeLoading}
                  >
                    {evmFeeLoading ? "Estimating…" : "Refresh"}
                  </button>
                </div>
                {evmFeeErr && <div style={{ color: "#f87171" }}>{evmFeeErr}</div>}
                {evmFeePreview && (() => {
                  const sym = evmNet?.symbol ?? "ETH";
                  const fmtUsd = (w: bigint) => {
                    if (!evmNativeUsdPrice || evmNativeUsdPrice <= 0) return "";
                    const u = (Number(w) / 1e18) * evmNativeUsdPrice;
                    return u < 0.01 && w > 0n ? " (<$0.01)" : ` (~$${u.toFixed(2)})`;
                  };
                  return (
                    <>
                      <div className="hp-row hp-muted">
                        <span>Estimated Fee</span>
                        <span className="hp-mono">
                          {formatNativeWei(evmFeePreview.estimatedFeeWei, sym)}
                          {fmtUsd(evmFeePreview.estimatedFeeWei)}
                        </span>
                      </div>
                      <div className="hp-row">
                        <span className="hp-muted">Max Fee</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {formatNativeWei(evmFeePreview.maxFeeWei, sym)}
                          {fmtUsd(evmFeePreview.maxFeeWei)}
                        </span>
                      </div>
                      <div className="hp-row hp-muted">
                        <span>Max Gas Rate</span>
                        <span className="hp-mono">{formatGwei(evmFeePreview.maxFeePerGas)}</span>
                      </div>
                      {evmFeePreview.l1DataFeeNote && (
                        <div className="hp-muted" style={{ fontSize: "0.69rem" }}>
                          {evmFeePreview.l1DataFeeNote}
                        </div>
                      )}
                      {evmFeePreview.feeCheck.warnings.map((w, idx) => (
                        <div key={idx} className="hp-alert" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                          {w}
                        </div>
                      ))}
                      {evmFeePreview.simulationReverted && (
                        <div className="hp-alert error" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                          <div>
                            <strong>Dry-Run Simulation Reverted:</strong>{" "}
                            {evmFeePreview.revertReason || "eth_estimateGas failed."}
                          </div>
                          <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 4, cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={evmRevertAck}
                              onChange={(e) => setEvmRevertAck(e.target.checked)}
                            />
                            I understand this transaction may revert on-chain and still want to sign
                          </label>
                        </div>
                      )}
                      {!evmFeePreview.feeCheck.ok && (
                        <div className="hp-alert error" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                          <strong>Blocked by EVM Fee Policy:</strong>{" "}
                          {evmFeePreview.feeCheck.violations.join(" ")}
                        </div>
                      )}
                    </>
                  );
                })()}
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
                  {decodedEvmCall.target && (
                    <div className="hp-row" style={{ marginBottom: 4 }}>
                      <span className="hp-muted">
                        {decodedEvmCall.action === "approve" ||
                        decodedEvmCall.action === "increaseAllowance" ||
                        decodedEvmCall.action.startsWith("permit")
                          ? "Spender"
                          : decodedEvmCall.action === "setApprovalForAll"
                            ? "Operator"
                            : "Recipient"}
                      </span>
                      <span className="hp-mono">{decodedEvmCall.target}</span>
                    </div>
                  )}
                  {decodedEvmCall.permitEntries && decodedEvmCall.permitEntries.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, marginBottom: 4 }}>
                      <div className="hp-muted">Permit2 Entries ({decodedEvmCall.permitEntries.length})</div>
                      {decodedEvmCall.permitEntries.map((ent, idx) => (
                        <div
                          key={idx}
                          className="hp-mono"
                          style={{
                            padding: "4px 6px",
                            borderRadius: 5,
                            background: ent.isUnlimited
                              ? "rgba(248,113,113,0.14)"
                              : "rgba(147,64,255,0.08)",
                            fontSize: "0.7rem",
                            wordBreak: "break-all",
                          }}
                        >
                          #{idx + 1} Token: {ent.token ?? "n/a"} · Amount:{" "}
                          {ent.isUnlimited ? "UNLIMITED (MAX_UINT160)" : ent.amount}
                          {ent.expirationHuman ? ` · Exp: ${ent.expirationHuman}` : ""}
                          {ent.from ? ` · From: ${ent.from}` : ""}
                          {ent.to ? ` → To: ${ent.to}` : ""}
                        </div>
                      ))}
                    </div>
                  )}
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
                  {typedDataSummary.permitKind ? ` (${typedDataSummary.permitKind})` : ""}
                </span>
              </div>
              {typedDataSummary.domainName && (
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Domain</span>
                  <span className="hp-mono">{typedDataSummary.domainName}</span>
                </div>
              )}
              {typedDataSummary.verifyingContract && (
                <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                  <span className="hp-muted" style={{ flexShrink: 0 }}>Verifying Contract</span>
                  <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                    {typedDataSummary.verifyingContract}
                    {typedDataSummary.isCanonicalPermit2 ? " (Canonical Permit2)" : ""}
                  </span>
                </div>
              )}
              <div className="hp-row" style={{ marginBottom: 4 }}>
                <span className="hp-muted">Domain Chain ID</span>
                <span
                  className="hp-mono"
                  style={{
                    color:
                      typedDataSummary.missingChainId ||
                      typedDataSummary.invalidChainId ||
                      typedDataSummary.chainIdMismatch
                        ? "#f87171"
                        : undefined,
                    fontWeight:
                      typedDataSummary.missingChainId ||
                      typedDataSummary.invalidChainId ||
                      typedDataSummary.chainIdMismatch
                        ? 700
                        : undefined,
                  }}
                >
                  {typedDataSummary.missingChainId
                    ? "MISSING (cross-chain replay risk)"
                    : typedDataSummary.invalidChainId
                      ? `INVALID (${typedDataSummary.domainChainId})`
                      : typedDataSummary.chainIdMismatch
                        ? `${typedDataSummary.domainChainId} (MISMATCH: expected ${typedDataSummary.requestedChainId})`
                        : typedDataSummary.domainChainId}
                </span>
              </div>

              {typedDataSummary.isPermit && (
                <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
                  <strong>
                    {typedDataSummary.isCanonicalPermit2
                      ? "Permit2 Off-Chain Token Allowance Signature Detected!"
                      : "Token Permit Signature Detected!"}
                  </strong>{" "}
                  This off-chain signature authorizes spending your tokens without an on-chain
                  approve() transaction.
                  {typedDataSummary.spender && (
                    <div className="hp-mono" style={{ marginTop: 4, wordBreak: "break-all" }}>
                      Spender: {typedDataSummary.spender}
                    </div>
                  )}
                  {typedDataSummary.deadline && (
                    <div className="hp-mono" style={{ marginTop: 2 }}>
                      Sig Deadline: {typedDataSummary.deadlineHuman ?? typedDataSummary.deadline}
                    </div>
                  )}
                  {typedDataSummary.permitEntries.length > 0 && (
                    <div style={{ marginTop: 6, display: "flex", flexDirection: "column", gap: 4 }}>
                      <div style={{ fontWeight: 700 }}>
                        Authorized Token Allowances ({typedDataSummary.permitEntries.length}):
                      </div>
                      {typedDataSummary.permitEntries.map((entry, idx) => (
                        <div
                          key={idx}
                          className="hp-mono"
                          style={{
                            padding: "5px 7px",
                            borderRadius: 5,
                            background: entry.isUnlimited
                              ? "rgba(239, 68, 68, 0.22)"
                              : "rgba(0, 0, 0, 0.18)",
                            fontSize: "0.7rem",
                            wordBreak: "break-all",
                          }}
                        >
                          <div>
                            <strong>#{idx + 1} Token:</strong> {entry.token ?? "Verifying contract"}
                          </div>
                          <div>
                            <strong>Amount:</strong>{" "}
                            {entry.isUnlimited ? (
                              <span style={{ color: "#fca5a5", fontWeight: 700 }}>
                                UNLIMITED ({entry.amount})
                              </span>
                            ) : (
                              entry.amount
                            )}
                          </div>
                          {entry.expirationHuman && (
                            <div>
                              <strong>Expiration:</strong> {entry.expirationHuman}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {typedDataSummary.riskWarnings.length > 0 && (
                <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.72rem" }}>
                  {typedDataSummary.riskWarnings.map((w, idx) => (
                    <div key={idx} style={{ marginTop: idx > 0 ? 4 : 0 }}>
                      {w}
                    </div>
                  ))}
                </div>
              )}

              {typedDataSummary.blockReasons.length > 0 && (
                <div className="hp-alert error" style={{ marginTop: 8, marginBottom: 0, fontSize: "0.73rem" }}>
                  <strong>Signing Blocked:</strong>
                  {typedDataSummary.blockReasons.map((r, idx) => (
                    <div key={idx} style={{ marginTop: 3 }}>
                      • {r}
                    </div>
                  ))}
                </div>
              )}

              {typedDataNeedsAck && (
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 6,
                    marginTop: 8,
                    fontSize: "0.73rem",
                    color: "#f87171",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={typedDataRiskAck}
                    onChange={(e) => setTypedDataRiskAck(e.target.checked)}
                  />
                  I have verified every token, spender, amount, and expiration above and want to sign this permit
                </label>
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

          {isFortGetTag40 && parsedTag40Req && !parsedTag40Req.ok && (
            <div className="hp-alert error" style={{ fontSize: "0.76rem" }}>
              <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
              <strong>Invalid Tag40 Request:</strong> {parsedTag40Req.error}
            </div>
          )}

          {isFortGetTag40 && parsedTag40Req && parsedTag40Req.ok && (() => {
            const knownTarget = getKnownFortitudeContract(
              parsedTag40Req.contract,
              parsedTag40Req.chainId
            );
            return (
              <div className="hp-card-box" style={{ fontSize: "0.76rem", display: "flex", flexDirection: "column", gap: 6 }}>
                <div className="hp-label" style={{ marginBottom: 0 }}>
                  Contract-Scoped Tag40 Request (<code>ft1…</code>)
                </div>
                {parsedTag40Req.label && (
                  <div style={{ fontWeight: 600, fontSize: "0.82rem" }}>
                    {parsedTag40Req.label}
                  </div>
                )}
                <div className="hp-row">
                  <span className="hp-muted">Requesting dApp</span>
                  <span style={{ fontWeight: 600, textAlign: "right" }}>
                    {request.peer.name} ({request.peer.url || "no origin"})
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted">Network</span>
                  <span className="hp-mono" style={{ fontWeight: 600 }}>
                    {parsedTag40Req.chainId === 4134
                      ? "Fortitude Mainnet (4134)"
                      : "Fortitude Maranaia Testnet (4314)"}
                  </span>
                </div>
                <div>
                  <div className="hp-row" style={{ marginBottom: 2 }}>
                    <span className="hp-muted">Target Contract</span>
                    {knownTarget ? (
                      <span className="hp-badge green">
                        <ShieldCheck size={11} /> {knownTarget.badge}
                      </span>
                    ) : (
                      <span className="hp-badge">Custom Contract</span>
                    )}
                  </div>
                  {knownTarget && (
                    <div style={{ fontWeight: 600, marginBottom: 2 }}>{knownTarget.name}</div>
                  )}
                  <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                    {parsedTag40Req.contract}
                  </div>
                </div>
                <div>
                  <div className="hp-muted" style={{ marginBottom: 2 }}>
                    Derived <code>ft1…</code> Tag40 Preview ({account.label})
                  </div>
                  <div
                    className="hp-mono"
                    style={{
                      fontSize: "0.73rem",
                      wordBreak: "break-all",
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "rgba(147, 64, 255, 0.06)",
                      color: tag40PreviewErr ? "#f87171" : "var(--addr-text)",
                    }}
                  >
                    {tag40Preview?.tag40 || tag40PreviewErr || "Deriving ft1… tag40…"}
                  </div>
                </div>
                <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.72rem" }}>
                  <ShieldCheck size={12} style={{ display: "inline", marginRight: 5 }} />
                  This <code>tag40</code> is scoped exclusively to{" "}
                  <strong>{knownTarget?.name || "this target contract"}</strong> on Chain{" "}
                  {parsedTag40Req.chainId}. It cannot be correlated across other contracts and does
                  not authorize spending funds.
                </div>
              </div>
            );
          })()}

          {isFortScopedPermit && parsedPermit && !parsedPermit.ok && (
            <div className="hp-alert error" style={{ fontSize: "0.76rem" }}>
              <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
              <strong>Rejected Scoped Permit Request:</strong> {parsedPermit.error}
            </div>
          )}

          {isFortScopedPermit && parsedPermit && parsedPermit.ok && (() => {
            const p = parsedPermit.value;
            const cbPreview = p.callbackDataHex
              ? decodePermitCallbackPreview(p.callbackDataHex, verifiedPermitSpenderName)
              : null;
            return (
              <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
                <div className="hp-label">FRC-2634 Scoped Cross-Contract Permit</div>
                {p.description && (
                  <div className="hp-muted" style={{ marginBottom: 6 }}>
                    {p.description}
                  </div>
                )}
                <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                  <span className="hp-muted" style={{ flexShrink: 0 }}>Token</span>
                  <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                    {p.tokenAddress}
                  </span>
                </div>
                <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                  <span className="hp-muted" style={{ flexShrink: 0 }}>Spender</span>
                  <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                    {p.spenderAddress}
                  </span>
                </div>
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Max Amount (raw)</span>
                  <span className="hp-mono" style={{ fontWeight: 700 }}>
                    {p.maxAmount.toString()}
                  </span>
                </div>
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Exact Amount (raw)</span>
                  <span className="hp-mono">{p.amount.toString()}</span>
                </div>
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Expires</span>
                  <span className="hp-mono">
                    {p.expiryMs ? new Date(p.expiryMs).toLocaleString() : "default (+30 min)"}
                  </span>
                </div>
                <div className="hp-row" style={{ marginBottom: 6 }}>
                  <span className="hp-muted">Execution</span>
                  <span className="hp-badge green">
                    {p.submit ? "Prove & Submit On-Chain" : "Sign Permit Locally"}
                  </span>
                </div>
                {cbPreview && (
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
                )}
                {p.derivedSlots && p.derivedSlots.length > 0 && (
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
                      Callback Derived Claim / Tag Slots ({p.derivedSlots.length})
                    </div>
                    {(p.derivedSlots as any[]).map((s, idx) => (
                      <div key={idx} className="hp-mono" style={{ wordBreak: "break-all" }}>
                        offset {String(s.byte_offset)}:{" "}
                        {s.claim
                          ? `claim("${String(s.claim.claim_label)}") @ ${String(s.claim.contract_address)}`
                          : `scopedTag(${String(s.scoped_tag_contract)})`}
                      </div>
                    ))}
                  </div>
                )}
                {p.payoutSlots && p.payoutSlots.length > 0 && (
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
                      Callback Native FORT Payout Slots ({p.payoutSlots.length})
                    </div>
                    {(p.payoutSlots as any[]).map((s, idx) => (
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
            );
          })()}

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

          {isFortProveL2 && parsedL2Action && !parsedL2Action.ok && (
            <div className="hp-alert error" style={{ fontSize: "0.76rem" }}>
              <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
              <strong>Rejected Shielded L2 Request:</strong> {parsedL2Action.error}
            </div>
          )}

          {isFortProveL2 && parsedL2Action && parsedL2Action.ok && (() => {
            const act = parsedL2Action.value;
            const pubEntries: Array<[string, string]> =
              act.actionType === "verified_l2_call"
                ? [
                    ...Object.entries(act.args ?? {}).map(([k, v]): [string, string] => [
                      `arg.${k}`,
                      typeof v === "object" && v !== null ? JSON.stringify(v) : String(v),
                    ]),
                    ...Object.entries(act.publicU128s ?? {}).map(([k, v]): [string, string] => [
                      k,
                      typeof v === "object" && v !== null ? JSON.stringify(v) : String(v),
                    ]),
                    ...Object.entries(act.publicU64s ?? {}).map(([k, v]): [string, string] => [
                      k,
                      typeof v === "object" && v !== null ? JSON.stringify(v) : String(v),
                    ]),
                    ...Object.entries(act.publicBytes32 ?? {}).map(([k, v]): [string, string] => [
                      k,
                      typeof v === "object" && v !== null ? JSON.stringify(v) : String(v),
                    ]),
                  ]
                : [];
            return (
              <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
                <div className="hp-label">Verified Shielded L2 Proving Request</div>
                {act.description && (
                  <div className="hp-muted" style={{ marginBottom: 6 }}>
                    {act.description}
                  </div>
                )}
                <div className="hp-row" style={{ marginBottom: 4 }}>
                  <span className="hp-muted">Action Type</span>
                  <span className="hp-badge purple">{act.actionType}</span>
                </div>
                <div style={{ marginBottom: 4 }}>
                  <div className="hp-muted">Contract</div>
                  <div className="hp-mono" style={{ wordBreak: "break-all", marginTop: 1 }}>
                    {act.contractAddress}
                  </div>
                </div>

                {act.actionType === "frc34_mint" && (
                  <div style={{ marginBottom: 6 }}>
                    {act.amount !== null && (
                      <div className="hp-row" style={{ marginBottom: 3 }}>
                        <span className="hp-muted">Mint Amount (raw)</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {act.amount.toString()}
                        </span>
                      </div>
                    )}
                    <div className="hp-row" style={{ marginBottom: 3 }}>
                      <span className="hp-muted">Recipient</span>
                      <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {act.recipient ?? "Self (this wallet)"}
                      </span>
                    </div>
                    {act.testnetMinterSeedHex && (
                      <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.71rem" }}>
                        Testnet-only public minter seed supplied (enforced chain 4314 only).
                      </div>
                    )}
                  </div>
                )}

                {(act.actionType === "fortswap_claim_to_vault_note" ||
                  act.actionType === "fortswap_redeem_claim") && (
                  <div style={{ marginBottom: 6 }}>
                    <div style={{ marginBottom: 3 }}>
                      <div className="hp-muted">From Pool</div>
                      <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {act.fromPool}
                      </div>
                    </div>
                    {act.claimLabel && (
                      <div className="hp-row" style={{ marginBottom: 3 }}>
                        <span className="hp-muted">Claim Label</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {act.claimLabel}
                        </span>
                      </div>
                    )}
                    {act.actionType === "fortswap_redeem_claim" && (
                      <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                        Single-approval resumable exit: Vault Claim &rarr; Vault Note &rarr; Withdraw (and FRC-34 Escrow Claim if needed), using ephemeral callers.
                      </div>
                    )}
                  </div>
                )}

                {act.actionType === "frc34_transfer" && (
                  <div style={{ marginBottom: 6 }}>
                    <div className="hp-row" style={{ marginBottom: 3 }}>
                      <span className="hp-muted">Transfer Amount (raw)</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {act.amount.toString()}
                      </span>
                    </div>
                    <div style={{ marginBottom: 3 }}>
                      <div className="hp-muted">Recipient</div>
                      <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {act.recipient}
                      </div>
                    </div>
                  </div>
                )}

                {act.actionType === "frc34_deposit_to_escrow" && (
                  <div style={{ marginBottom: 6 }}>
                    <div className="hp-row" style={{ marginBottom: 3 }}>
                      <span className="hp-muted">Deposit Amount (raw)</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {act.amount.toString()}
                      </span>
                    </div>
                    <div style={{ marginBottom: 3 }}>
                      <div className="hp-muted">Target Escrow Contract</div>
                      <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {act.targetContract}
                      </div>
                    </div>
                    <div style={{ marginBottom: 3 }}>
                      <div className="hp-muted">Deposit Commitment</div>
                      <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                        0x{act.depositCommitmentHex}
                      </div>
                    </div>
                  </div>
                )}

                {act.actionType === "frc34_claim_from_escrow" && (
                  <div style={{ marginBottom: 6 }}>
                    <div style={{ marginBottom: 3 }}>
                      <div className="hp-muted">From Contract</div>
                      <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {act.fromContract}
                      </div>
                    </div>
                    {act.amount !== null && (
                      <div className="hp-row" style={{ marginBottom: 3 }}>
                        <span className="hp-muted">Claim Amount (raw)</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {act.amount.toString()}
                        </span>
                      </div>
                    )}
                    {act.claimLabel && (
                      <div className="hp-row" style={{ marginBottom: 3 }}>
                        <span className="hp-muted">Claim Label</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {act.claimLabel}
                        </span>
                      </div>
                    )}
                    {act.claimNonceHex && (
                      <div style={{ marginBottom: 3 }}>
                        <div className="hp-muted">Claim Nonce</div>
                        <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                          0x{act.claimNonceHex}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {act.actionType === "fortswap_vault_withdraw" && (
                  <div style={{ marginBottom: 6 }}>
                    <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                      Asset: {act.asset}
                    </div>
                    <div className="hp-row" style={{ marginTop: 3 }}>
                      <span className="hp-muted">Amount (raw)</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {act.amount.toString()}
                      </span>
                    </div>
                    <div className="hp-row" style={{ marginTop: 3 }}>
                      <span className="hp-muted">Auto-Settle FRC-34</span>
                      <span className="hp-mono">
                        {act.settleToWallet ? "Yes (2nd tx)" : "No"}
                      </span>
                    </div>
                    {act.recipientOrClaimHex && (
                      <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 0, fontSize: "0.72rem" }}>
                        <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                        <strong>EXTERNAL RECIPIENT OVERRIDE:</strong> This withdrawal directs funds to{" "}
                        <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                          0x{act.recipientOrClaimHex}
                        </span>{" "}
                        instead of your own wallet tag/claim!
                      </div>
                    )}
                  </div>
                )}

                {act.attachedValue > 0n && (
                  <div className="hp-alert error" style={{ marginBottom: 6, fontSize: "0.72rem" }}>
                    <strong>Attached Native FORT Value:</strong>{" "}
                    <span className="hp-mono">
                      {formatTokenBalance(act.attachedValue, 18, 6)} FORT ({act.attachedValue.toString()} raw)
                    </span>
                  </div>
                )}

                {act.calldata && (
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
                      {act.calldata}
                    </div>
                  </div>
                )}

                {act.actionType === "verified_l2_call" && (
                  <>
                    <div className="hp-row" style={{ marginBottom: 4 }}>
                      <span className="hp-muted">Circuit Function</span>
                      <span className="hp-mono" style={{ fontWeight: 700 }}>
                        {act.functionName}
                      </span>
                    </div>
                    <div className="hp-row" style={{ marginBottom: 4 }}>
                      <span className="hp-muted">Caller Identity</span>
                      <span className="hp-mono">
                        {act.scoped ? "Scoped contract tag" : "Ephemeral (unscoped)"}
                      </span>
                    </div>
                    {pubEntries.length > 0 && (
                      <div style={{ marginBottom: 6, fontSize: "0.71rem" }}>
                        <div className="hp-muted">
                          Full Call &amp; Public Circuit Inputs ({pubEntries.length})
                        </div>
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
                    {act.spendAuthorityReasons.length > 0 && (
                      <div className="hp-alert warn" style={{ marginBottom: 6, fontSize: "0.72rem" }}>
                        <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                        <strong>Contract-Scoped Secret Derivation Notice:</strong> This circuit uses
                        isolated per-contract wallet derivations ({act.spendAuthorityReasons.join("; ")}).
                        Your global shielded spend key is NEVER exposed to generic L2 circuits.
                      </div>
                    )}
                  </>
                )}

                <div className="hp-row" style={{ marginBottom: 6 }}>
                  <span className="hp-muted">Gas Limit</span>
                  <span className="hp-mono">{act.gasLimit}</span>
                </div>
                <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.73rem" }}>
                  <ShieldCheck size={12} style={{ display: "inline", marginRight: 5 }} />
                  Honeypot verifies the Fortscan circuit against live on-chain <code>code_hash</code>{" "}
                  and contract-bound <code>FTL2ST02</code>, proving locally in browser RAM.
                </div>
              </div>
            );
          })()}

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
                <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                  <span className="hp-muted" style={{ flexShrink: 0 }}>Active RPC</span>
                  <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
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
                  <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                    <span className="hp-muted" style={{ flexShrink: 0 }}>Target (to)</span>
                    <span style={{ textAlign: "right" }}>
                      {knownFortSignTarget && (
                        <div style={{ marginBottom: 2 }}>
                          <span className="hp-badge green" style={{ fontSize: "0.66rem", padding: "1px 6px" }}>
                            {knownFortSignTarget.name}
                          </span>
                        </div>
                      )}
                      <span className="hp-mono" style={{ wordBreak: "break-all" }}>
                        {typeof txObj.to === "string" && txObj.to.trim() ? txObj.to : "missing"}
                      </span>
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
                      {decodedFrc20.criticalBanner && (
                        <div
                          className="hp-alert error"
                          style={{
                            marginTop: 4,
                            marginBottom: 8,
                            fontSize: "0.75rem",
                            fontWeight: 700,
                            border: "2px solid #ef4444",
                            background: "rgba(239, 68, 68, 0.18)",
                          }}
                        >
                          <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                          {decodedFrc20.criticalBanner}
                        </div>
                      )}
                      <div className="hp-row" style={{ marginBottom: 4 }}>
                        <span className="hp-muted">Decoded Call</span>
                        <span
                          className="hp-badge"
                          style={{
                            color:
                              decodedFrc20.isHighRisk || decodedFrc20.isUnlimited
                                ? "#f87171"
                                : undefined,
                          }}
                        >
                          {decodedFrc20.action}
                        </span>
                      </div>
                      {decodedFrc20.summary && (
                        <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 4 }}>
                          {decodedFrc20.summary}
                        </div>
                      )}
                      {decodedFrc20.fromTag40 ? (
                        <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                          <span className="hp-muted" style={{ flexShrink: 0 }}>From Tag40</span>
                          <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                            {decodedFrc20.fromTag40}
                          </span>
                        </div>
                      ) : decodedFrc20.fromTagHex ? (
                        <div className="hp-row" style={{ marginBottom: 4 }}>
                          <span className="hp-muted">From Tag</span>
                          <span className="hp-mono">
                            {decodedFrc20.fromTagHex.slice(0, 14)}…{decodedFrc20.fromTagHex.slice(-8)}
                          </span>
                        </div>
                      ) : null}
                      {decodedFrc20.tag40 ? (
                        <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                          <span className="hp-muted" style={{ flexShrink: 0 }}>Target Tag40</span>
                          <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                            {decodedFrc20.tag40}
                          </span>
                        </div>
                      ) : decodedFrc20.tagHex ? (
                        <div className="hp-row" style={{ marginBottom: 4 }}>
                          <span className="hp-muted">Target Tag</span>
                          <span className="hp-mono">
                            {decodedFrc20.tagHex.slice(0, 14)}…{decodedFrc20.tagHex.slice(-8)}
                          </span>
                        </div>
                      ) : null}
                      {decodedFrc20.targetAddress && (
                        <div className="hp-row" style={{ marginBottom: 4, alignItems: "flex-start", gap: 8 }}>
                          <span className="hp-muted" style={{ flexShrink: 0 }}>Target Address</span>
                          <span className="hp-mono" style={{ wordBreak: "break-all", textAlign: "right" }}>
                            {decodedFrc20.targetAddress}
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
                      {decodedFrc20.disclosure && (
                        <RationaleVerificationCard
                          disclosure={decodedFrc20.disclosure}
                          loading={rationaleLoading}
                          result={rationaleResult}
                          onRetry={() => setRationaleRefreshTick((n) => n + 1)}
                        />
                      )}
                      {decodedFrc20.riskMessage && (
                        <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 6, fontSize: "0.72rem" }}>
                          {decodedFrc20.riskMessage}
                        </div>
                      )}
                      {!decodedFrc20.riskMessage && decodedFrc20.trailingBytes > 0 && (
                        <div className="hp-alert error" style={{ marginTop: 6, marginBottom: 6, fontSize: "0.72rem" }}>
                          Warning: Calldata includes {decodedFrc20.trailingBytes} unexpected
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

          <details className="hp-card-box" open>
            <summary className="hp-label" style={{ cursor: "pointer", marginBottom: 6 }}>
              Raw JSON Request Payload ({request.method})
            </summary>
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
              {JSON.stringify(
                {
                  method: request.method,
                  chainId: request.chainId,
                  params: request.params,
                },
                null,
                2
              )}
            </pre>
          </details>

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
                invalidCanonicalRequest ||
                typedDataBlocked ||
                Boolean(typedDataNeedsAck && !typedDataRiskAck) ||
                evmSendBlocked ||
                rationaleBlocked
              }
              onClick={async () => {
                setBusy(true);
                setErr(null);
                try {
                  if (fortDisclosure) {
                    assertDisclosureVerifiedForSigning(fortDisclosure, rationaleResult);
                  }
                  if (isFortShieldedBalance) {
                    const consented = Object.entries(selectedBalanceKeys)
                      .filter(([, checked]) => checked)
                      .map(([k]) => k);
                    await onConfirm({ consentedBalanceKeys: consented });
                  } else if (isFortProveL2) {
                    if (!parsedL2Action || !parsedL2Action.ok) {
                      throw new Error(
                        parsedL2Action && !parsedL2Action.ok
                          ? parsedL2Action.error
                          : "Invalid shielded L2 request."
                      );
                    }
                    await onConfirm({ normalizedAction: parsedL2Action.value });
                  } else if (isFortScopedPermit) {
                    if (!parsedPermit || !parsedPermit.ok) {
                      throw new Error(
                        parsedPermit && !parsedPermit.ok
                          ? parsedPermit.error
                          : "Invalid scoped permit request."
                      );
                    }
                    await onConfirm({ normalizedPermit: parsedPermit.value });
                  } else if (isEvmSendTx) {
                    if (!evmFeePreview || !evmNet || !evmFeePreview.feeCheck.ok) {
                      throw new Error("Valid EVM fee preview within chain caps is required before signing.");
                    }
                    await onConfirm({
                      evmFeeConfirmation: {
                        confirmedMaxFeeWei: evmFeePreview.maxFeeWei,
                        chainId: evmNet.chainId,
                        confirmedAtMs: Date.now(),
                        txType: "wc_contract_call",
                        overrideAllowed: evmFeePreview.feeCheck.overrideUsed,
                      },
                      evmRevertAck,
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
