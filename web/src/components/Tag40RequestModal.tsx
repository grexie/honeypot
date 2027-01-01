import React, { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, Copy, Globe, Send, ShieldCheck, X } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import {
  getFortShieldedContractTag40,
  type DerivedContractTag40,
} from "../crypto/fortitude";
import { formatAccountOptionLabel } from "../services/accountSelection";
import {
  deliverTag40ViaServer,
  type PendingTag40Request,
} from "../services/tag40Request";
import { getKnownFortitudeContract } from "../services/tokens";

export interface Tag40RequestModalProps {
  request: PendingTag40Request;
  account: DerivedWalletAccount;
  accounts: DerivedWalletAccount[];
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onClose: () => void;
  onApproved?: (info: {
    tag40: string;
    contract: string;
    chainId: number;
    accountId: string;
    accountLabel: string;
    webhookHost?: string;
    deliveredViaWebhook: boolean;
  }) => void;
}

function formatUserDataPreview(raw: string): string {
  const trimmed = raw.trim();
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return raw;
    }
  }
  return raw;
}

export const Tag40RequestModal: React.FC<Tag40RequestModalProps> = ({
  request,
  account,
  accounts,
  onAuthorizeAction,
  onClose,
  onApproved,
}) => {
  // Local account choice — NEVER mutates Honeypot's globally selected active account!
  const [selectedAccountId, setSelectedAccountId] = useState<string>(() => account.id);
  const selectedAccount = useMemo(
    () => accounts.find((a) => a.id === selectedAccountId) ?? account,
    [accounts, selectedAccountId, account]
  );

  const [derived, setDerived] = useState<DerivedContractTag40 | null>(null);
  const [deriveErr, setDeriveErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [deliveryState, setDeliveryState] = useState<
    | { kind: "idle" }
    | { kind: "copied" }
    | { kind: "delivered"; status: number }
    | { kind: "webhook_failed"; status?: number; error: string }
  >({ kind: "idle" });
  const [copiedBackup, setCopiedBackup] = useState(false);

  const knownContract = useMemo(
    () => getKnownFortitudeContract(request.contract, request.chainId),
    [request.contract, request.chainId]
  );

  const networkLabel =
    request.chainId === 4134
      ? "Fortitude Mainnet (Chain 4134)"
      : "Fortitude Maranaia Testnet (Chain 4314)";

  const userDataPretty = useMemo(
    () => (request.userData !== undefined ? formatUserDataPreview(request.userData) : null),
    [request.userData]
  );

  useEffect(() => {
    setDerived(null);
    setDeriveErr(null);
    if (!selectedAccount.fortitude) {
      setDeriveErr(
        `Account "${selectedAccount.label}" does not have a Fortitude key. Choose a Fortitude account above.`
      );
      return;
    }
    let cancelled = false;
    getFortShieldedContractTag40(selectedAccount.fortitude, request.contract, request.chainId)
      .then((res) => {
        if (!cancelled) setDerived(res);
      })
      .catch((err: any) => {
        if (!cancelled) {
          setDeriveErr(err instanceof Error ? err.message : "Failed to derive contract tag40.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [selectedAccount, request.contract, request.chainId]);

  const handleCopyTag40 = async () => {
    if (!derived) return;
    try {
      await navigator.clipboard.writeText(derived.tag40);
      setCopiedBackup(true);
      setTimeout(() => setCopiedBackup(false), 1800);
    } catch {
      setActionErr("Clipboard access denied: please copy the ft1… tag40 manually.");
    }
  };

  const handleApprove = async () => {
    if (!derived || !selectedAccount.fortitude) return;
    setBusy(true);
    setActionErr(null);
    try {
      const targetDesc = knownContract?.name || `${request.contract.slice(0, 12)}…`;
      const actionLabel = request.webhookUrl
        ? `Share ${selectedAccount.label} tag40 for ${targetDesc} to ${request.webhookHost ?? "webhook"}`
        : `Approve & copy ${selectedAccount.label} tag40 for ${targetDesc}`;
      await onAuthorizeAction(actionLabel);

      if (request.webhookUrl) {
        const res = await deliverTag40ViaServer({
          webhookUrl: request.webhookUrl,
          chainId: request.chainId,
          contract: request.contract,
          tag40: derived.tag40,
          tag40Hex: derived.tag40Hex,
          userData: request.userData,
        });
        if (res.ok) {
          setDeliveryState({ kind: "delivered", status: res.status ?? 200 });
          onApproved?.({
            tag40: derived.tag40,
            contract: request.contract,
            chainId: request.chainId,
            accountId: selectedAccount.id,
            accountLabel: selectedAccount.label,
            webhookHost: request.webhookHost,
            deliveredViaWebhook: true,
          });
        } else {
          setDeliveryState({
            kind: "webhook_failed",
            status: res.status,
            error: res.error || "Webhook delivery failed.",
          });
        }
      } else {
        try {
          await navigator.clipboard.writeText(derived.tag40);
        } catch {
          // User can still copy manually from the confirmation view
        }
        setDeliveryState({ kind: "copied" });
        onApproved?.({
          tag40: derived.tag40,
          contract: request.contract,
          chainId: request.chainId,
          accountId: selectedAccount.id,
          accountLabel: selectedAccount.label,
          deliveredViaWebhook: false,
        });
      }
    } catch (err: any) {
      setActionErr(err?.message || "Authorization cancelled or failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleRetryWebhook = async () => {
    if (!derived || !request.webhookUrl) return;
    setBusy(true);
    setActionErr(null);
    try {
      const res = await deliverTag40ViaServer({
        webhookUrl: request.webhookUrl,
        chainId: request.chainId,
        contract: request.contract,
        tag40: derived.tag40,
        tag40Hex: derived.tag40Hex,
        userData: request.userData,
      });
      if (res.ok) {
        setDeliveryState({ kind: "delivered", status: res.status ?? 200 });
        onApproved?.({
          tag40: derived.tag40,
          contract: request.contract,
          chainId: request.chainId,
          accountId: selectedAccount.id,
          accountLabel: selectedAccount.label,
          webhookHost: request.webhookHost,
          deliveredViaWebhook: true,
        });
      } else {
        setDeliveryState({
          kind: "webhook_failed",
          status: res.status,
          error: res.error || "Webhook delivery failed.",
        });
      }
    } finally {
      setBusy(false);
    }
  };

  const completed = deliveryState.kind === "delivered" || deliveryState.kind === "copied";

  return (
    <div className="hp-modal-backdrop" onClick={busy ? undefined : onClose}>
      <div
        className="hp-modal ph-no-capture"
        data-pii="true"
        role="dialog"
        aria-modal="true"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <ShieldCheck size={18} color="var(--honey)" />
            Approve Contract Tag40 Request
          </div>
          <button className="hp-icon-btn" onClick={onClose} disabled={busy} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {actionErr && (
            <div className="hp-alert error" style={{ marginBottom: 0 }}>
              <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              {actionErr}
            </div>
          )}

          {deliveryState.kind === "delivered" && (
            <div className="hp-alert success" style={{ marginBottom: 0 }}>
              <Check size={14} style={{ display: "inline", marginRight: 6 }} />
              <strong>Tag40 Delivered via Honeypot Relay!</strong>{" "}
              <span className="hp-mono">{request.webhookHost}</span> responded with HTTP{" "}
              {deliveryState.status}.
            </div>
          )}

          {deliveryState.kind === "copied" && (
            <div className="hp-alert success" style={{ marginBottom: 0 }}>
              <Check size={14} style={{ display: "inline", marginRight: 6 }} />
              <strong>Tag40 Approved &amp; Copied!</strong> Your contract-scoped{" "}
              <code>ft1…</code> tag40 for <strong>{selectedAccount.label}</strong> is on your clipboard.
            </div>
          )}

          {deliveryState.kind === "webhook_failed" && (
            <div className="hp-alert error" style={{ marginBottom: 0 }}>
              <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              <strong>Webhook Delivery Failed:</strong> {deliveryState.error} You can retry below or
              copy your <code>ft1…</code> tag40 directly as a backup.
            </div>
          )}

          <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 7, fontSize: "0.78rem" }}>
            {request.label && (
              <div>
                <div className="hp-muted" style={{ fontSize: "0.72rem" }}>Request Label</div>
                <div style={{ fontWeight: 700, fontSize: "0.92rem", marginTop: 2 }}>{request.label}</div>
              </div>
            )}

            <div className="hp-row">
              <span className="hp-muted">Network</span>
              <span className="hp-mono" style={{ fontWeight: 600 }}>{networkLabel}</span>
            </div>

            <div>
              <div className="hp-row" style={{ marginBottom: 3 }}>
                <span className="hp-muted">Target Contract</span>
                {knownContract ? (
                  <span className="hp-badge green">
                    <ShieldCheck size={11} /> {knownContract.badge}
                  </span>
                ) : (
                  <span className="hp-badge">Custom Contract</span>
                )}
              </div>
              {knownContract && (
                <div style={{ fontWeight: 600, fontSize: "0.8rem", marginBottom: 2 }}>
                  {knownContract.name}
                </div>
              )}
              <div className="hp-mono" style={{ fontSize: "0.72rem", wordBreak: "break-all" }}>
                {request.contract}
              </div>
            </div>
          </div>

          <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: "0.78rem" }}>
            <div>
              <label className="hp-label" style={{ marginBottom: 4 }}>
                Account to Share
              </label>
              {accounts.length > 1 && !completed ? (
                <select
                  className="hp-select"
                  aria-label="Select Fortitude account for tag40"
                  value={selectedAccount.id}
                  onChange={(e) => setSelectedAccountId(e.target.value)}
                  disabled={busy}
                  style={{ width: "100%", padding: "6px 10px", fontSize: "0.78rem" }}
                >
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {formatAccountOptionLabel(a, account.id, "fortitude")}
                    </option>
                  ))}
                </select>
              ) : (
                <div className="hp-mono" style={{ fontWeight: 600 }}>
                  {formatAccountOptionLabel(selectedAccount, account.id, "fortitude")}
                </div>
              )}
              {selectedAccount.id !== account.id && (
                <div className="hp-muted" style={{ fontSize: "0.71rem", marginTop: 4 }}>
                  Sharing from <strong>{selectedAccount.label}</strong> — your currently active Honeypot account ({account.label}) stays unchanged.
                </div>
              )}
            </div>

            <div>
              <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 3 }}>
                Derived Contract-Scoped Tag40 Preview (<code>ft1…</code>)
              </div>
              <div
                className="hp-mono"
                style={{
                  fontSize: "0.76rem",
                  wordBreak: "break-all",
                  color: deriveErr ? "#f87171" : "var(--addr-text)",
                  padding: "6px 8px",
                  borderRadius: 6,
                  background: "rgba(147, 64, 255, 0.06)",
                }}
              >
                {derived?.tag40 || deriveErr || "Deriving ft1… tag40 in local WASM…"}
              </div>
              {derived && (
                <details style={{ marginTop: 6 }}>
                  <summary className="hp-muted" style={{ cursor: "pointer", fontSize: "0.71rem" }}>
                    Hex details (tag40_hex &amp; raw_tag_hex)
                  </summary>
                  <div className="hp-mono hp-muted" style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 4 }}>
                    <div><strong>tag40_hex:</strong> {derived.tag40Hex}</div>
                    <div style={{ marginTop: 3 }}><strong>raw_tag_hex:</strong> {derived.rawTagHex}</div>
                  </div>
                </details>
              )}
            </div>

            <div className="hp-muted" style={{ fontSize: "0.72rem" }}>
              This <code>tag40</code> is scoped exclusively to this contract and network. It cannot
              spend funds, sign transactions, or link your identity across other contracts.
            </div>
          </div>

          {request.webhookUrl && (
            <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 7, fontSize: "0.77rem" }}>
              <div className="hp-row">
                <span className="hp-label" style={{ marginBottom: 0, display: "inline-flex", alignItems: "center", gap: 5 }}>
                  <Globe size={13} /> Server-Side Webhook Destination
                </span>
                <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.75rem" }}>
                  {request.webhookHost}
                </span>
              </div>
              <div className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all", opacity: 0.9 }}>
                {request.webhookUrl}
              </div>
              <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                Delivered server-side by Honeypot (<code>POST /api/tag40/deliver</code>) so your
                browser IP is never exposed directly to the webhook receiver.
              </div>

              {request.isThirdPartyWebhook && (
                <div className="hp-alert warn" style={{ marginBottom: 0, marginTop: 2, fontSize: "0.72rem" }}>
                  <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                  <strong>Third-Party Webhook Host:</strong>{" "}
                  <code>{request.webhookHost}</code> is outside <code>grexie.com</code>. Verify you
                  trust this destination before sending your contract-scoped tag40.
                </div>
              )}

              {userDataPretty !== null && (
                <div style={{ marginTop: 2 }}>
                  <div className="hp-muted" style={{ fontSize: "0.72rem", marginBottom: 3 }}>
                    Supplied <code>user_data</code> / <code>state</code> (echoed to webhook):
                  </div>
                  <pre
                    className="hp-mono"
                    style={{
                      margin: 0,
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "rgba(0,0,0,0.16)",
                      fontSize: "0.7rem",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                      maxHeight: 110,
                      overflowY: "auto",
                    }}
                  >
                    {userDataPretty}
                  </pre>
                </div>
              )}
            </div>
          )}

          {completed ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <button
                type="button"
                className="hp-btn-secondary"
                onClick={() => void handleCopyTag40()}
                disabled={!derived}
              >
                {copiedBackup ? <Check size={15} /> : <Copy size={15} />}
                {copiedBackup ? "Copied ft1… Tag40!" : "Copy ft1… Tag40 (Backup)"}
              </button>
              <button type="button" className="hp-btn-primary" onClick={onClose}>
                Done
              </button>
            </div>
          ) : deliveryState.kind === "webhook_failed" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <button
                type="button"
                className="hp-btn-primary"
                onClick={() => void handleRetryWebhook()}
                disabled={busy || !derived}
              >
                <Send size={15} />
                {busy ? "Retrying Webhook Relay…" : "Retry Webhook Delivery"}
              </button>
              <button
                type="button"
                className="hp-btn-secondary"
                onClick={() => void handleCopyTag40()}
                disabled={!derived}
              >
                {copiedBackup ? <Check size={15} /> : <Copy size={15} />}
                {copiedBackup ? "Copied ft1… Tag40!" : "Copy ft1… Tag40 (Backup)"}
              </button>
              <button type="button" className="hp-btn-secondary" onClick={onClose} disabled={busy}>
                Close
              </button>
            </div>
          ) : (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1.4fr", gap: 10 }}>
              <button
                type="button"
                className="hp-btn-secondary"
                onClick={onClose}
                disabled={busy}
              >
                Decline
              </button>
              <button
                type="button"
                className="hp-btn-primary"
                onClick={() => void handleApprove()}
                disabled={busy || !derived || Boolean(deriveErr)}
              >
                {request.webhookUrl ? <Send size={15} /> : <Copy size={15} />}
                {busy
                  ? request.webhookUrl
                    ? "Delivering Tag40…"
                    : "Approving…"
                  : request.webhookUrl
                    ? "Approve & Send to Webhook"
                    : "Approve & Copy Tag40"}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
