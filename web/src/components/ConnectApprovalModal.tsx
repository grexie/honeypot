import React, { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, Globe, Mail, ShieldCheck, X } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import {
  encryptConnectResponse,
  type ConnectApprovedAddressItem,
} from "../crypto/contactCrypto";
import {
  getFortShieldedAddressString,
  getFortShieldedContractTag40,
} from "../crypto/fortitude";
import type { AddressRequestItem } from "../crypto/passkey";
import { formatAccountOptionLabel } from "../services/accountSelection";
import {
  fetchConnectRequestApi,
  respondConnectRequestApi,
  type PublicConnectDescriptor,
} from "../services/contacts";
import { isThirdPartyWebhookHost } from "../services/tag40Request";
import { getKnownFortitudeContract } from "../services/tokens";

export interface ConnectApprovalModalProps {
  token: string;
  account: DerivedWalletAccount;
  accounts: DerivedWalletAccount[];
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onClose: () => void;
  onCompleted?: (info: {
    token: string;
    action: "approved" | "rejected";
    requesterName: string;
    sharedCount: number;
    accountLabel?: string;
  }) => void;
}

interface DerivedItemPreview {
  ready: boolean;
  value?: string;
  tag40Hex?: string;
  accountId?: string;
  accountLabel?: string;
  error?: string;
}

export const ConnectApprovalModal: React.FC<ConnectApprovalModalProps> = ({
  token,
  account,
  accounts,
  onAuthorizeAction,
  onClose,
  onCompleted,
}) => {
  const [loading, setLoading] = useState(true);
  const [descriptor, setDescriptor] = useState<PublicConnectDescriptor | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);

  // Local account choice — NEVER mutates Honeypot's globally selected active account!
  const [selectedAccountId, setSelectedAccountId] = useState<string>(() => account.id);
  const [itemAccountOverrides, setItemAccountOverrides] = useState<Record<string, string>>({});

  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});
  const [previews, setPreviews] = useState<Record<string, DerivedItemPreview>>({});
  const [busy, setBusy] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);
  const [doneState, setDoneState] = useState<
    | null
    | {
        action: "approved" | "rejected";
        sharedCount: number;
        webhookDelivered?: boolean;
        webhookError?: string;
      }
  >(null);

  const accountById = useMemo(() => {
    const map = new Map<string, DerivedWalletAccount>();
    for (const a of accounts) map.set(a.id, a);
    if (!map.has(account.id)) map.set(account.id, account);
    return map;
  }, [accounts, account]);

  const selectedAccount = useMemo(
    () => accountById.get(selectedAccountId) ?? account,
    [accountById, selectedAccountId, account]
  );

  const getAccountForItem = (itemId: string): DerivedWalletAccount => {
    const overrideId = itemAccountOverrides[itemId];
    return (overrideId ? accountById.get(overrideId) : undefined) ?? selectedAccount;
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadErr(null);
    setExpired(false);
    setItemAccountOverrides({});
    void fetchConnectRequestApi(token)
      .then((res) => {
        if (cancelled) return;
        if (res.expired) {
          setExpired(true);
          setLoadErr(res.error || "This address request link has expired (90-day limit).");
          return;
        }
        if (!res.data) {
          setLoadErr(res.error || "Address request link not found.");
          return;
        }
        setDescriptor(res.data);
        const initSel: Record<string, boolean> = {};
        for (const it of res.data.items) {
          initSel[it.id] = true;
        }
        setSelectedIds(initSel);
      })
      .catch((err: any) => {
        if (!cancelled) setLoadErr(err?.message || "Failed to load address request.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  useEffect(() => {
    if (!descriptor) return;
    let cancelled = false;
    const init: Record<string, DerivedItemPreview> = {};
    for (const it of descriptor.items) {
      init[it.id] = { ready: false };
    }
    setPreviews(init);

    void (async () => {
      const next: Record<string, DerivedItemPreview> = {};
      const forts3Cache = new Map<string, { value?: string; error?: string }>();

      for (const it of descriptor.items) {
        const itemAcct =
          (itemAccountOverrides[it.id] ? accountById.get(itemAccountOverrides[it.id]) : undefined) ??
          selectedAccount;

        if (it.kind === "evm") {
          if (itemAcct.evmAddress) {
            next[it.id] = {
              ready: true,
              value: itemAcct.evmAddress,
              accountId: itemAcct.id,
              accountLabel: itemAcct.label,
            };
          } else {
            next[it.id] = {
              ready: false,
              accountId: itemAcct.id,
              accountLabel: itemAcct.label,
              error: `Account "${itemAcct.label}" has no EVM address — choose an EVM/dual-chain account.`,
            };
          }
        } else if (it.kind === "fortitude_native") {
          if (!itemAcct.fortitude) {
            next[it.id] = {
              ready: false,
              accountId: itemAcct.id,
              accountLabel: itemAcct.label,
              error: `Account "${itemAcct.label}" has no Fortitude key — choose a Fortitude account.`,
            };
          } else {
            let cached = forts3Cache.get(itemAcct.id);
            if (!cached) {
              try {
                const v = await getFortShieldedAddressString(itemAcct.fortitude);
                cached = { value: v };
              } catch (e: any) {
                cached = { error: e?.message || "Failed to derive forts3 address." };
              }
              forts3Cache.set(itemAcct.id, cached);
            }
            next[it.id] = cached.value
              ? {
                  ready: true,
                  value: cached.value,
                  accountId: itemAcct.id,
                  accountLabel: itemAcct.label,
                }
              : {
                  ready: false,
                  accountId: itemAcct.id,
                  accountLabel: itemAcct.label,
                  error: cached.error || "Failed to derive forts3 address.",
                };
          }
        } else if (it.kind === "fortitude_tag40") {
          if (!itemAcct.fortitude) {
            next[it.id] = {
              ready: false,
              accountId: itemAcct.id,
              accountLabel: itemAcct.label,
              error: `Account "${itemAcct.label}" has no Fortitude key — choose a Fortitude account.`,
            };
          } else if (!it.contract || (it.chainId !== 4314 && it.chainId !== 4134)) {
            next[it.id] = {
              ready: false,
              accountId: itemAcct.id,
              accountLabel: itemAcct.label,
              error: "Invalid contract or chainId.",
            };
          } else {
            try {
              const d = await getFortShieldedContractTag40(
                itemAcct.fortitude,
                it.contract,
                it.chainId
              );
              next[it.id] = {
                ready: true,
                value: d.tag40,
                tag40Hex: d.tag40Hex,
                accountId: itemAcct.id,
                accountLabel: itemAcct.label,
              };
            } catch (e: any) {
              next[it.id] = {
                ready: false,
                accountId: itemAcct.id,
                accountLabel: itemAcct.label,
                error: e?.message || "Failed to derive contract tag40.",
              };
            }
          }
        }
      }
      if (!cancelled) setPreviews(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [descriptor, selectedAccount, itemAccountOverrides, accountById]);

  const checkedReadyItems = useMemo(() => {
    if (!descriptor) return [];
    return descriptor.items.filter((it) => selectedIds[it.id] && previews[it.id]?.ready);
  }, [descriptor, selectedIds, previews]);

  const usedAccountLabels = useMemo(() => {
    const labels: string[] = [];
    for (const it of checkedReadyItems) {
      const lbl = previews[it.id]?.accountLabel ?? selectedAccount.label;
      if (lbl && !labels.includes(lbl)) labels.push(lbl);
    }
    return labels.length > 0 ? labels : [selectedAccount.label];
  }, [checkedReadyItems, previews, selectedAccount.label]);

  const usesNonActiveAccount = useMemo(() => {
    if (selectedAccount.id !== account.id) return true;
    return Object.values(itemAccountOverrides).some((id) => id && id !== account.id);
  }, [selectedAccount.id, account.id, itemAccountOverrides]);

  const isThirdPartyWh = useMemo(
    () => (descriptor?.webhookHost ? isThirdPartyWebhookHost(descriptor.webhookHost) : false),
    [descriptor?.webhookHost]
  );

  const handleApprove = async () => {
    if (!descriptor || checkedReadyItems.length === 0) return;
    setBusy(true);
    setSubmitErr(null);
    try {
      const acctSummary = usedAccountLabels.join(", ");
      await onAuthorizeAction(
        `Share ${checkedReadyItems.length} address(es) from ${acctSummary} with ${descriptor.requesterName}`
      );
      const approvedItems: ConnectApprovedAddressItem[] = checkedReadyItems.map((it) => {
        const p = previews[it.id];
        if (it.kind === "evm") {
          return {
            id: it.id,
            kind: "evm",
            chainId: it.chainId,
            chainName: it.chainName,
            contract: it.contract,
            tokenSymbol: it.tokenSymbol,
            label: it.label,
            amount: it.amount,
            address: p.value,
          };
        }
        if (it.kind === "fortitude_native") {
          return {
            id: it.id,
            kind: "fortitude_native",
            chainId: it.chainId,
            chainName: it.chainName,
            tokenSymbol: it.tokenSymbol || "FORT",
            label: it.label,
            amount: it.amount,
            forts3: p.value,
          };
        }
        return {
          id: it.id,
          kind: "fortitude_tag40",
          chainId: it.chainId,
          chainName: it.chainName,
          contract: it.contract,
          tokenSymbol: it.tokenSymbol,
          label: it.label,
          amount: it.amount,
          tag40: p.value,
          tag40Hex: p.tag40Hex,
        };
      });

      const encryptedPayload = await encryptConnectResponse(
        descriptor.inboxPubKeyJwk,
        {
          v: 1,
          token: descriptor.token,
          responderLabel: acctSummary,
          approvedAt: Date.now(),
          items: approvedItems,
        },
        descriptor.token
      );

      const res = await respondConnectRequestApi(descriptor.token, {
        action: "approve",
        encryptedPayload,
        ...(descriptor.webhookUrl ? { webhookItems: approvedItems } : {}),
      });
      setDoneState({
        action: "approved",
        sharedCount: approvedItems.length,
        webhookDelivered: res.webhookDelivered,
        webhookError: res.webhookError,
      });
      onCompleted?.({
        token: descriptor.token,
        action: "approved",
        requesterName: descriptor.requesterName,
        sharedCount: approvedItems.length,
        accountLabel: acctSummary,
      });
    } catch (err: any) {
      setSubmitErr(err?.message || "Failed to encrypt and submit selected addresses.");
    } finally {
      setBusy(false);
    }
  };

  const handleReject = async () => {
    if (!descriptor) return;
    setBusy(true);
    setSubmitErr(null);
    try {
      await respondConnectRequestApi(descriptor.token, { action: "reject" });
      setDoneState({ action: "rejected", sharedCount: 0 });
      onCompleted?.({
        token: descriptor.token,
        action: "rejected",
        requesterName: descriptor.requesterName,
        sharedCount: 0,
      });
    } catch (err: any) {
      setSubmitErr(err?.message || "Failed to reject request.");
    } finally {
      setBusy(false);
    }
  };

  const renderItemTitle = (it: AddressRequestItem) => {
    const known =
      it.kind === "fortitude_tag40" && it.contract
        ? getKnownFortitudeContract(it.contract, it.chainId)
        : null;
    if (it.label) return it.label;
    if (known) return known.name;
    if (it.kind === "evm") return it.tokenSymbol ? `${it.tokenSymbol} (EVM Address)` : "EVM Address (0x…)";
    if (it.kind === "fortitude_native") return "Fortitude Native FORT (forts3:)";
    return "Fortitude Contract Tag40 (ft1…)";
  };

  const renderNetworkText = (it: AddressRequestItem) => {
    if (it.chainName) return it.chainName;
    if (it.chainId === 4314) return "Fortitude Maranaia (4314)";
    if (it.chainId === 4134) return "Fortitude Mainnet (4134)";
    if (it.chainId) return `Chain ${it.chainId}`;
    return it.kind === "evm" ? "All EVM Chains" : "Fortitude";
  };

  return (
    <div className="hp-modal-backdrop" onClick={busy ? undefined : onClose}>
      <div
        className="hp-modal ph-no-capture"
        data-pii="true"
        role="dialog"
        aria-modal="true"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 560 }}
      >
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <ShieldCheck size={18} color="var(--honey)" />
            Address Share Request
          </div>
          <button className="hp-icon-btn" onClick={onClose} disabled={busy} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {loading ? (
            <div className="hp-muted" style={{ textAlign: "center", padding: "24px 0" }}>
              Loading encrypted address request…
            </div>
          ) : loadErr ? (
            <>
              <div className="hp-alert error" style={{ marginBottom: 0 }}>
                <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                <strong>{expired ? "Link Expired:" : "Unable to Load Request:"}</strong> {loadErr}
              </div>
              <button type="button" className="hp-btn-primary" onClick={onClose}>
                Close
              </button>
            </>
          ) : !descriptor ? null : doneState ? (
            <>
              <div className={`hp-alert ${doneState.action === "approved" ? "success" : ""}`} style={{ marginBottom: 0 }}>
                <Check size={14} style={{ display: "inline", marginRight: 6 }} />
                {doneState.action === "approved" ? (
                  <>
                    <strong>Shared {doneState.sharedCount} Address(es) End-to-End Encrypted!</strong>{" "}
                    Only <strong>{descriptor.requesterName}</strong>&apos;s Passkey vault can decrypt
                    your response.
                    {doneState.webhookDelivered === true && (
                      <div style={{ marginTop: 4 }}>
                        Server-side webhook relay delivered cleanly to{" "}
                        <span className="hp-mono">{descriptor.webhookHost}</span>.
                      </div>
                    )}
                    {doneState.webhookDelivered === false && doneState.webhookError && (
                      <div style={{ marginTop: 4, color: "#f59e0b" }}>
                        Note: Webhook relay reported: {doneState.webhookError}
                      </div>
                    )}
                  </>
                ) : (
                  <>
                    <strong>Request Rejected.</strong> Zero addresses were shared with{" "}
                    <strong>{descriptor.requesterName}</strong>.
                  </>
                )}
              </div>
              <button type="button" className="hp-btn-primary" onClick={onClose}>
                Done
              </button>
            </>
          ) : descriptor.status !== "pending" ? (
            <>
              <div className="hp-alert" style={{ marginBottom: 0 }}>
                This address request link has already been <strong>{descriptor.status}</strong>.
              </div>
              <button type="button" className="hp-btn-primary" onClick={onClose}>
                Close
              </button>
            </>
          ) : (
            <>
              {submitErr && (
                <div className="hp-alert error" style={{ marginBottom: 0 }}>
                  <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                  {submitErr}
                </div>
              )}

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: "0.79rem" }}>
                <div className="hp-row">
                  <div>
                    <div className="hp-muted" style={{ fontSize: "0.71rem" }}>Requested By</div>
                    <div style={{ fontWeight: 700, fontSize: "0.96rem", display: "flex", alignItems: "center", gap: 6 }}>
                      {descriptor.requesterName}
                      {descriptor.requesterEmailVerified && (
                        <span className="hp-badge green" style={{ fontSize: "0.66rem" }}>
                          <Mail size={10} /> Verified Email
                        </span>
                      )}
                    </div>
                  </div>
                  <span className="hp-mono hp-muted" style={{ fontSize: "0.71rem" }}>
                    Expires {new Date(descriptor.expiresAtMs).toLocaleDateString()}
                  </span>
                </div>
                {descriptor.contactName && (
                  <div className="hp-muted" style={{ fontSize: "0.75rem" }}>
                    For: <strong>{descriptor.contactName}</strong>
                  </div>
                )}
                {descriptor.note && (
                  <div
                    style={{
                      padding: "6px 9px",
                      borderRadius: 6,
                      background: "rgba(147, 64, 255, 0.08)",
                      fontSize: "0.77rem",
                    }}
                  >
                    {descriptor.note}
                  </div>
                )}
              </div>

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: "0.78rem" }}>
                <div>
                  <label className="hp-label" style={{ marginBottom: 4 }}>
                    Account to Share
                  </label>
                  {accounts.length > 1 ? (
                    <select
                      className="hp-select"
                      aria-label="Select wallet account to share from"
                      value={selectedAccount.id}
                      onChange={(e) => {
                        setSelectedAccountId(e.target.value);
                        setItemAccountOverrides({});
                      }}
                      disabled={busy}
                      style={{ width: "100%", padding: "6px 10px", fontSize: "0.78rem" }}
                    >
                      {accounts.map((a) => (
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
                  {usesNonActiveAccount && (
                    <div className="hp-muted" style={{ fontSize: "0.71rem", marginTop: 4 }}>
                      Sharing from a different account does not change your currently active Honeypot account ({account.label}).
                    </div>
                  )}
                </div>

                <div className="hp-muted" style={{ fontSize: "0.73rem" }}>
                  Choose exactly which addresses to share. Uncheck any item you do not want to send:
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 320, overflowY: "auto" }}>
                  {descriptor.items.map((it) => {
                    const prev = previews[it.id];
                    const itemAcct = getAccountForItem(it.id);
                    const known =
                      it.kind === "fortitude_tag40" && it.contract
                        ? getKnownFortitudeContract(it.contract, it.chainId)
                        : null;
                    const checked = Boolean(selectedIds[it.id]);
                    const optMode = it.kind === "evm" ? "evm" : "fortitude";
                    return (
                      <div
                        key={it.id}
                        style={{
                          display: "flex",
                          alignItems: "flex-start",
                          gap: 9,
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: checked ? "rgba(147, 64, 255, 0.08)" : "rgba(0, 0, 0, 0.08)",
                          border: checked
                            ? "1px solid rgba(147, 64, 255, 0.35)"
                            : "1px solid var(--border)",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          aria-label={`Include ${renderItemTitle(it)}`}
                          onChange={(e) =>
                            setSelectedIds((cur) => ({ ...cur, [it.id]: e.target.checked }))
                          }
                          disabled={busy}
                          style={{ accentColor: "#9340ff", marginTop: 3, cursor: "pointer" }}
                        />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                            <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                              <strong style={{ fontSize: "0.81rem" }}>{renderItemTitle(it)}</strong>
                              {it.amount && (
                                <span className="hp-badge" style={{ fontSize: "0.68rem" }}>
                                  {it.amount}
                                </span>
                              )}
                              {known && (
                                <span className="hp-badge green" style={{ fontSize: "0.66rem" }}>
                                  <ShieldCheck size={10} /> {known.badge}
                                </span>
                              )}
                            </div>
                            {accounts.length > 1 && descriptor.items.length > 1 && (
                              <select
                                className="hp-select"
                                aria-label={`Account for ${renderItemTitle(it)}`}
                                value={itemAcct.id}
                                onChange={(e) =>
                                  setItemAccountOverrides((cur) => ({
                                    ...cur,
                                    [it.id]: e.target.value,
                                  }))
                                }
                                disabled={busy || !checked}
                                style={{
                                  width: "auto",
                                  maxWidth: 190,
                                  padding: "2px 6px",
                                  fontSize: "0.69rem",
                                }}
                              >
                                {accounts.map((a) => (
                                  <option key={a.id} value={a.id}>
                                    {formatAccountOptionLabel(a, account.id, optMode)}
                                  </option>
                                ))}
                              </select>
                            )}
                          </div>
                          <div className="hp-muted" style={{ fontSize: "0.7rem", marginTop: 2 }}>
                            {renderNetworkText(it)}
                            {it.contract ? ` · ${it.contract.slice(0, 14)}…${it.contract.slice(-6)}` : ""}
                          </div>
                          <div
                            className="hp-mono"
                            style={{
                              fontSize: "0.7rem",
                              marginTop: 4,
                              wordBreak: "break-all",
                              color: prev?.error ? "#f87171" : "var(--addr-text)",
                            }}
                          >
                            {prev?.ready
                              ? prev.value
                              : prev?.error || "Deriving address preview…"}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {descriptor.webhookUrl && (
                <div className="hp-card-box" style={{ fontSize: "0.74rem", display: "flex", flexDirection: "column", gap: 5 }}>
                  <div className="hp-row">
                    <span style={{ fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 5 }}>
                      <Globe size={13} /> Also Relayed to Webhook
                    </span>
                    <span className="hp-mono" style={{ fontWeight: 700 }}>{descriptor.webhookHost}</span>
                  </div>
                  <div className="hp-mono hp-muted" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                    {descriptor.webhookUrl}
                  </div>
                  {isThirdPartyWh && (
                    <div className="hp-alert warn" style={{ margin: 0, fontSize: "0.71rem" }}>
                      <AlertTriangle size={12} style={{ display: "inline", marginRight: 4 }} />
                      Third-party webhook host outside <code>grexie.com</code>. Delivered server-side via Honeypot.
                    </div>
                  )}
                </div>
              )}

              <div className="hp-muted" style={{ fontSize: "0.72rem" }}>
                Your checked addresses are end-to-end encrypted (ECDH P-256 + AES-256-GCM) directly
                to {descriptor.requesterName}&apos;s Passkey vault. Honeypot servers never see plaintext addresses.
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1.5fr", gap: 10 }}>
                <button
                  type="button"
                  className="hp-btn-secondary"
                  onClick={() => void handleReject()}
                  disabled={busy}
                >
                  Reject Request
                </button>
                <button
                  type="button"
                  className="hp-btn-primary"
                  onClick={() => void handleApprove()}
                  disabled={busy || checkedReadyItems.length === 0}
                >
                  <Check size={15} />
                  {busy
                    ? "Encrypting & Sending…"
                    : `Approve Selected (${checkedReadyItems.length}/${descriptor.items.length})`}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
