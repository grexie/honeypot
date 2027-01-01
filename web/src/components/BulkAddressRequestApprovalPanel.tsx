import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Fingerprint,
  Lock,
  Mail,
  Send,
  ShieldCheck,
  Users,
} from "lucide-react";
import type {
  AddressRequestItem,
  VaultContact,
  VaultContactInboxKey,
  VerifiedEmailRecord,
} from "../crypto/passkey";
import {
  buildBulkExportTsv,
  buildShareableRequestMessage,
  buildTelegramShareUrl,
  buildXShareUrl,
  createConnectBatchApi,
  describeAddressRequestItem,
  normalizeContactName,
  sendRequestEmailBatchApi,
} from "../services/contacts";
import { getKnownFortitudeContract } from "../services/tokens";

interface StagedRecipient {
  contact_name: string;
  recipient_email?: string;
  channel: "email" | "social" | "link";
  note?: string;
  items: AddressRequestItem[];
}

interface StagedBatchAction {
  action_id: string;
  kind: string;
  label: string;
  description?: string;
  status: string;
  payload?: {
    recipients?: StagedRecipient[];
    recipient_count?: number;
  };
  created_requests?: Array<{
    contact_name: string;
    recipient_email?: string;
    token: string;
    url: string;
    expires_at_ms?: number;
    email_sent?: boolean;
  }>;
}

export interface BulkAddressRequestApprovalPanelProps {
  batchId: string;
  unlocked: boolean;
  vaultId?: string;
  authToken?: string;
  requesterName: string;
  verifiedEmail?: VerifiedEmailRecord;
  verifiedEmails?: VerifiedEmailRecord[];
  existingContacts: VaultContact[];
  onEnsureInboxKey: () => Promise<VaultContactInboxKey>;
  onRecordCreatedRequests: (
    created: Array<{
      token: string;
      contactName: string;
      recipientEmail?: string;
      channel: "email" | "social" | "link";
      note?: string;
      items: AddressRequestItem[];
      expiresAt: number;
    }>
  ) => Promise<void>;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  children?: React.ReactNode;
}

export const BulkAddressRequestApprovalPanel: React.FC<BulkAddressRequestApprovalPanelProps> = ({
  batchId,
  unlocked,
  vaultId,
  authToken,
  requesterName,
  verifiedEmail,
  verifiedEmails,
  existingContacts,
  onEnsureInboxKey,
  onRecordCreatedRequests,
  onAuthorizeAction,
  onLock,
  children,
}) => {
  const senderEmails = useMemo(() => {
    const map = new Map<string, VerifiedEmailRecord>();
    if (verifiedEmail?.email) map.set(verifiedEmail.email.trim().toLowerCase(), verifiedEmail);
    for (const e of verifiedEmails ?? []) {
      const k = e.email.trim().toLowerCase();
      if (!map.has(k)) map.set(k, e);
    }
    return Array.from(map.values());
  }, [verifiedEmail, verifiedEmails]);

  const [action, setAction] = useState<StagedBatchAction | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [checkedIdx, setCheckedIdx] = useState<Record<number, boolean>>({});
  const [alsoSendEmail, setAlsoSendEmail] = useState(senderEmails.length > 0);
  const [selectedSenderEmail, setSelectedSenderEmail] = useState<string>(
    senderEmails[0]?.email ?? ""
  );
  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState("Creating Links…");
  const [createdRows, setCreatedRows] = useState<
    Array<{
      contactName: string;
      recipientEmail?: string;
      token: string;
      url: string;
      message: string;
      emailSent?: boolean;
      emailError?: string;
    }>
  | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setAlsoSendEmail(senderEmails.length > 0);
    setSelectedSenderEmail((prev) =>
      prev && senderEmails.some((e) => e.email === prev) ? prev : (senderEmails[0]?.email ?? "")
    );
  }, [senderEmails]);

  const activeSender = useMemo(
    () => senderEmails.find((e) => e.email === selectedSenderEmail) ?? senderEmails[0],
    [senderEmails, selectedSenderEmail]
  );

  const existingNameSet = useMemo(
    () => new Set(existingContacts.map((c) => normalizeContactName(c.name))),
    [existingContacts]
  );

  useEffect(() => {
    if (!unlocked || !vaultId || !authToken) {
      setLoading(false);
      return;
    }
    if (!batchId || !/^act_[0-9a-fA-F]{16,48}$/.test(batchId)) {
      setError("Invalid or missing address request batch ID (?batch=act_...).");
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    void fetch(`/api/mcp/action/${encodeURIComponent(batchId)}`, {
      headers: {
        accept: "application/json",
        "X-Honeypot-Vault-Id": vaultId,
        "X-Honeypot-Auth-Token": authToken,
      },
    })
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `Failed to load batch (HTTP ${res.status})`);
        if (!active) return;
        setAction(data);
        const recs: StagedRecipient[] = Array.isArray(data.payload?.recipients)
          ? data.payload.recipients
          : [];
        const init: Record<number, boolean> = {};
        recs.forEach((_r, idx) => {
          init[idx] = true;
        });
        setCheckedIdx(init);
        if (data.status === "completed" && Array.isArray(data.created_requests)) {
          setCreatedRows(
            data.created_requests.map((cr: any) => ({
              contactName: String(cr.contact_name || ""),
              recipientEmail: cr.recipient_email ? String(cr.recipient_email) : undefined,
              token: String(cr.token || ""),
              url: String(cr.url || ""),
              message: String(cr.url || ""),
              emailSent: Boolean(cr.email_sent),
            }))
          );
        }
      })
      .catch((err: any) => {
        if (active) setError(err?.message || "Failed to load staged batch.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [batchId, unlocked, vaultId, authToken]);

  if (!unlocked) {
    return <>{children}</>;
  }

  const recipients: StagedRecipient[] = Array.isArray(action?.payload?.recipients)
    ? action!.payload!.recipients!
    : [];
  const selectedEntries = recipients
    .map((r, idx) => ({ r, idx }))
    .filter(({ idx }) => checkedIdx[idx]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1800);
    } catch {}
  };

  const handleApproveBatch = async () => {
    if (!action || !vaultId || !authToken || selectedEntries.length === 0) return;
    setBusy(true);
    setError(null);
    setBusyLabel("Authorizing with Passkey…");
    try {
      await onAuthorizeAction(
        `Create ${selectedEntries.length} Honeypot /connect address request link(s)`
      );
      setBusyLabel("Preparing Encrypted Inbox Key…");
      const inboxKey = await onEnsureInboxKey();

      setBusyLabel(`Generating ${selectedEntries.length} Short /connect Links…`);
      const senderDisplayName = activeSender?.displayName || requesterName || "Honeypot User";
      const created = await createConnectBatchApi({
        vaultId,
        authToken,
        inboxPubKeyJwk: inboxKey.publicJwk,
        requesterName: senderDisplayName,
        requesterEmail: activeSender?.email,
        requests: selectedEntries.map(({ r }) => ({
          contactName: r.contact_name,
          note: r.note,
          items: r.items,
        })),
      });

      const emailStatusMap = new Map<string, { ok: boolean; error?: string }>();
      if (alsoSendEmail && activeSender?.email) {
        const emailTargets = created.requests
          .map((cr, i) => ({
            token: cr.token,
            recipientEmail: selectedEntries[i]?.r.recipient_email || "",
          }))
          .filter((t) => Boolean(t.recipientEmail));
        if (emailTargets.length > 0) {
          setBusyLabel(`Sending ${emailTargets.length} Email(s) via noreply@grexie.com…`);
          const sent = await sendRequestEmailBatchApi({
            vaultId,
            authToken,
            senderEmail: activeSender.email,
            senderName: senderDisplayName,
            requests: emailTargets,
          });
          for (const r of sent.results) {
            emailStatusMap.set(r.token, { ok: r.ok, error: r.error });
          }
        }
      }

      setBusyLabel("Saving Pending Contacts to Encrypted Vault…");
      await onRecordCreatedRequests(
        created.requests.map((cr, i) => {
          const src = selectedEntries[i].r;
          return {
            token: cr.token,
            contactName: src.contact_name,
            recipientEmail: src.recipient_email,
            channel: src.channel,
            note: src.note,
            items: src.items,
            expiresAt: cr.expiresAtMs,
          };
        })
      );

      const rowsOut = created.requests.map((cr, i) => {
        const src = selectedEntries[i].r;
        const em = emailStatusMap.get(cr.token);
        return {
          contactName: src.contact_name,
          recipientEmail: src.recipient_email,
          token: cr.token,
          url: cr.url,
          message: buildShareableRequestMessage({
            contactName: src.contact_name,
            requesterName: verifiedEmail?.displayName || requesterName,
            items: src.items,
            url: cr.url,
            note: src.note,
          }),
          emailSent: em?.ok,
          emailError: em?.error,
        };
      });

      await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "X-Honeypot-Vault-Id": vaultId,
          "X-Honeypot-Auth-Token": authToken,
        },
        body: JSON.stringify({
          vaultId,
          authToken,
          created_requests: rowsOut.map((r, i) => ({
            contact_name: r.contactName,
            ...(r.recipientEmail ? { recipient_email: r.recipientEmail } : {}),
            token: r.token,
            url: r.url,
            expires_at_ms: created.requests[i]?.expiresAtMs,
            ...(r.emailSent !== undefined ? { email_sent: r.emailSent } : {}),
          })),
        }),
      }).catch(() => {});

      setCreatedRows(rowsOut);
    } catch (err: any) {
      setError(err?.message || "Failed to approve address request batch.");
    } finally {
      setBusy(false);
    }
  };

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
        <div
          className="hp-wallet-card ph-no-capture"
          data-pii="true"
          style={{ padding: 22, maxWidth: 640, width: "100%" }}
        >
          <div className="hp-row" style={{ marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.04rem" }}>
              <Users size={18} color="#9340ff" />
              Approve Bulk Address Requests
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
            <div className="hp-muted" style={{ textAlign: "center", padding: "28px 0" }}>
              Loading staged address request batch…
            </div>
          ) : createdRows ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert success" style={{ marginBottom: 0 }}>
                <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                <strong>Created {createdRows.length} Short Expiring /connect Link(s)!</strong>{" "}
                Contacts have been added to your encrypted Address Book as <strong>Pending</strong>.
              </div>

              <button
                type="button"
                className="hp-btn-primary"
                onClick={() =>
                  void copyText(
                    "all-tsv",
                    buildBulkExportTsv(
                      createdRows.map((r) => ({
                        contactName: r.contactName,
                        recipientEmail: r.recipientEmail,
                        url: r.url,
                        message: r.message,
                      }))
                    )
                  )
                }
              >
                {copiedKey === "all-tsv" ? <Check size={15} /> : <Copy size={15} />}
                {copiedKey === "all-tsv" ? "Copied TSV to Clipboard!" : "Copy All as TSV (Sheets/Excel)"}
              </button>

              <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 380, overflowY: "auto" }}>
                {createdRows.map((r) => (
                  <div key={r.token} className="hp-card-box" style={{ fontSize: "0.77rem", display: "flex", flexDirection: "column", gap: 6 }}>
                    <div className="hp-row">
                      <strong>{r.contactName}</strong>
                      <div style={{ display: "flex", gap: 5, alignItems: "center" }}>
                        {r.emailSent && (
                          <span className="hp-badge green">
                            <Mail size={10} /> Emailed
                          </span>
                        )}
                        {r.emailError && (
                          <span className="hp-badge" style={{ color: "#f87171" }}>
                            Email failed: {r.emailError}
                          </span>
                        )}
                        <span className="hp-badge">Pending</span>
                      </div>
                    </div>
                    <div className="hp-mono" style={{ fontSize: "0.72rem", wordBreak: "break-all" }}>
                      {r.url}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      <button
                        type="button"
                        className="hp-btn-secondary"
                        style={{ padding: "5px 10px", fontSize: "0.72rem" }}
                        onClick={() => void copyText(`link:${r.token}`, r.url)}
                      >
                        {copiedKey === `link:${r.token}` ? "Copied!" : "Copy Link"}
                      </button>
                      <button
                        type="button"
                        className="hp-btn-secondary"
                        style={{ padding: "5px 10px", fontSize: "0.72rem" }}
                        onClick={() => void copyText(`msg:${r.token}`, r.message)}
                      >
                        {copiedKey === `msg:${r.token}` ? "Copied!" : "Copy Message"}
                      </button>
                      <a
                        className="hp-btn-secondary"
                        style={{ padding: "5px 10px", fontSize: "0.72rem", textDecoration: "none" }}
                        href={buildXShareUrl(r.message)}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Share X
                      </a>
                      <a
                        className="hp-btn-secondary"
                        style={{ padding: "5px 10px", fontSize: "0.72rem", textDecoration: "none" }}
                        href={buildTelegramShareUrl(r.url, r.message)}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Telegram
                      </a>
                    </div>
                  </div>
                ))}
              </div>
              <a className="hp-btn-secondary" href="/" style={{ textDecoration: "none" }}>
                Return to Honeypot Wallet
              </a>
            </div>
          ) : !action ? (
            <div className="hp-muted" style={{ textAlign: "center", padding: "20px 0" }}>
              Batch not found or expired.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-card-box" style={{ fontSize: "0.8rem" }}>
                <div style={{ fontWeight: 700, marginBottom: 4 }}>{action.label}</div>
                {action.description && <div className="hp-muted">{action.description}</div>}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 340, overflowY: "auto" }}>
                {recipients.map((rec, idx) => {
                  const isExisting = existingNameSet.has(normalizeContactName(rec.contact_name));
                  return (
                    <label
                      key={idx}
                      className="hp-card-box"
                      style={{
                        marginBottom: 0,
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 10,
                        cursor: "pointer",
                        fontSize: "0.77rem",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(checkedIdx[idx])}
                        onChange={(e) =>
                          setCheckedIdx((prev) => ({ ...prev, [idx]: e.target.checked }))
                        }
                        disabled={busy}
                        style={{ accentColor: "#9340ff", marginTop: 3 }}
                      />
                      <div style={{ flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6, marginBottom: 4 }}>
                          <strong>{rec.contact_name}</strong>
                          <span className="hp-badge">{rec.channel}</span>
                          {isExisting ? (
                            <span className="hp-badge green">Existing contact (will merge)</span>
                          ) : (
                            <span className="hp-badge">New contact (Pending)</span>
                          )}
                        </div>
                        {rec.recipient_email && (
                          <div className="hp-muted hp-mono" style={{ fontSize: "0.71rem", marginBottom: 4 }}>
                            {rec.recipient_email}
                          </div>
                        )}
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          {rec.items.map((it, j) => {
                            const known =
                              it.kind === "fortitude_tag40" && it.contract
                                ? getKnownFortitudeContract(it.contract, it.chainId)
                                : null;
                            return (
                              <div key={j} style={{ fontSize: "0.73rem" }}>
                                • {describeAddressRequestItem(it)}
                                {known && (
                                  <span className="hp-badge green" style={{ marginLeft: 5, fontSize: "0.64rem" }}>
                                    {known.badge}
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                        {rec.note && (
                          <div className="hp-muted" style={{ fontSize: "0.71rem", marginTop: 4 }}>
                            Note: {rec.note}
                          </div>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>

              {senderEmails.length > 0 ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <label
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      fontSize: "0.79rem",
                      cursor: "pointer",
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={alsoSendEmail}
                      onChange={(e) => setAlsoSendEmail(e.target.checked)}
                      disabled={busy}
                      style={{ accentColor: "#9340ff" }}
                    />
                    <span>
                      <Send size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />
                      Send email invites via <code>noreply@grexie.com</code> for checked recipients with emails
                    </span>
                  </label>
                  {alsoSendEmail && (
                    <div>
                      <label className="hp-label">Send From (Reply-To &amp; Display Name)</label>
                      <select
                        className="hp-select"
                        value={activeSender?.email ?? ""}
                        onChange={(e) => setSelectedSenderEmail(e.target.value)}
                        disabled={busy}
                      >
                        {senderEmails.map((em, idx) => (
                          <option key={em.email} value={em.email}>
                            {em.displayName ? `${em.displayName} <${em.email}>` : em.email}
                            {idx === 0 ? " (Default)" : ""}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
              ) : (
                <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.74rem" }}>
                  Email sending is skipped because you haven&apos;t verified a sender email yet. You
                  will still receive ready-to-share short links &amp; TSV export!
                </div>
              )}

              <button
                type="button"
                className="hp-btn-primary"
                disabled={busy || selectedEntries.length === 0}
                onClick={() => void handleApproveBatch()}
              >
                <Fingerprint size={16} />
                {busy
                  ? busyLabel
                  : `Confirm with Passkey & Create ${selectedEntries.length} Link(s)`}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
