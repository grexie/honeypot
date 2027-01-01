import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Edit3,
  Mail,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import {
  type AddressRequestItem,
  type PendingAddressRequest,
  type PendingEmailVerificationRecord,
  type VaultContact,
  type VaultContactInboxKey,
  type VerifiedEmailRecord,
} from "../crypto/passkey";
import { isValidFortAddress } from "../crypto/fortitude";
import {
  buildBulkExportTsv,
  buildShareableRequestMessage,
  buildTelegramShareUrl,
  buildXShareUrl,
  confirmEmailVerifyApi,
  createConnectBatchApi,
  deriveContactDisplayStatus,
  describeAddressRequestItem,
  fetchEmailStatusApi,
  getPendingRequestsForContact,
  isValidEmailClient,
  parseBulkRecipientsCsvTsv,
  removeContactAddress,
  sendRequestEmailApi,
  sendRequestEmailBatchApi,
  sha256EmailHex,
  startEmailVerifyApi,
  unlinkEmailApi,
  upsertContactManual,
} from "../services/contacts";
import {
  getKnownFortitudeContract,
  type TokenConfig,
} from "../services/tokens";
import { IosSwitch } from "./IosSwitch";

export interface WalletFortitudeTokenPreset {
  chainId: number;
  chainName: string;
  token: TokenConfig;
}

export interface ContactsModalProps {
  vaultId: string;
  authToken: string;
  requesterName: string;
  contacts: VaultContact[];
  pendingRequests: PendingAddressRequest[];
  verifiedEmail?: VerifiedEmailRecord;
  verifiedEmails?: VerifiedEmailRecord[];
  pendingEmailVerification?: PendingEmailVerificationRecord;
  walletFortitudeTokens?: WalletFortitudeTokenPreset[];
  mcpShareContacts: boolean;
  remoteUpdateAvailable?: boolean;
  initialTab?: "book" | "request" | "bulk" | "email";
  initialRequestPreset?: AddressRequestItem;
  onUpdateContacts: (contacts: VaultContact[]) => Promise<void>;
  onUpdatePendingRequests: (reqs: PendingAddressRequest[]) => Promise<void>;
  onRecordCreatedRequests: (
    created: Array<{
      token: string;
      contactId?: string;
      contactName: string;
      recipientEmail?: string;
      channel: "email" | "social" | "link";
      note?: string;
      items: AddressRequestItem[];
      expiresAt: number;
    }>
  ) => Promise<void>;
  onUpdateVerifiedEmail: (rec: VerifiedEmailRecord | undefined) => Promise<void>;
  onAddOrUpdateVerifiedEmail?: (rec: VerifiedEmailRecord, makeDefault?: boolean) => Promise<void>;
  onRemoveVerifiedEmail?: (email?: string) => Promise<void>;
  onSetDefaultVerifiedEmail?: (email: string) => Promise<void>;
  onUpdatePendingEmailVerification: (
    rec: PendingEmailVerificationRecord | undefined
  ) => Promise<void>;
  onToggleMcpShareContacts: (enabled: boolean) => Promise<void>;
  onEnsureInboxKey: () => Promise<VaultContactInboxKey>;
  onSyncInbox: () => Promise<{ merged: number; rejected: number }>;
  onSyncCloudVault?: (opts?: { interactive?: boolean }) => Promise<{
    updated: boolean;
    needsUnlock?: boolean;
  }>;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onClose: () => void;
}

function makeItemId(prefix: string): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 8)}`;
}

export const ContactsModal: React.FC<ContactsModalProps> = ({
  vaultId,
  authToken,
  requesterName,
  contacts,
  pendingRequests,
  verifiedEmail,
  verifiedEmails,
  pendingEmailVerification,
  walletFortitudeTokens = [],
  mcpShareContacts,
  remoteUpdateAvailable = false,
  initialTab = "book",
  initialRequestPreset,
  onUpdateContacts,
  onUpdatePendingRequests,
  onRecordCreatedRequests,
  onUpdateVerifiedEmail,
  onAddOrUpdateVerifiedEmail,
  onRemoveVerifiedEmail,
  onSetDefaultVerifiedEmail,
  onUpdatePendingEmailVerification,
  onToggleMcpShareContacts,
  onEnsureInboxKey,
  onSyncInbox,
  onSyncCloudVault,
  onAuthorizeAction,
  onClose,
}) => {
  const allVerifiedEmails = useMemo<VerifiedEmailRecord[]>(() => {
    const map = new Map<string, VerifiedEmailRecord>();
    if (verifiedEmail?.email) {
      const k = verifiedEmail.email.trim().toLowerCase();
      map.set(k, { ...verifiedEmail, email: k });
    }
    for (const r of verifiedEmails ?? []) {
      if (!r?.email) continue;
      const k = r.email.trim().toLowerCase();
      if (!map.has(k)) map.set(k, { ...r, email: k });
    }
    return Array.from(map.values());
  }, [verifiedEmail, verifiedEmails]);

  const [selectedSenderEmail, setSelectedSenderEmail] = useState<string>(
    () => allVerifiedEmails[0]?.email ?? ""
  );

  useEffect(() => {
    setSelectedSenderEmail((prev) =>
      prev && allVerifiedEmails.some((e) => e.email === prev)
        ? prev
        : (allVerifiedEmails[0]?.email ?? "")
    );
  }, [allVerifiedEmails]);

  const activeSender = useMemo<VerifiedEmailRecord | undefined>(
    () => allVerifiedEmails.find((e) => e.email === selectedSenderEmail) ?? allVerifiedEmails[0],
    [allVerifiedEmails, selectedSenderEmail]
  );

  const [tab, setTab] = useState<"book" | "request" | "bulk" | "email">(initialTab);
  const [search, setSearch] = useState("");
  const [syncingInbox, setSyncingInbox] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Add/Edit contact state
  const [showAddForm, setShowAddForm] = useState(false);
  const [editId, setEditId] = useState<string | undefined>(undefined);
  const [formName, setFormName] = useState("");
  const [formEmail, setFormEmail] = useState("");
  const [formX, setFormX] = useState("");
  const [formTg, setFormTg] = useState("");
  const [formEvm, setFormEvm] = useState("");
  const [formForts3, setFormForts3] = useState("");
  const [formTagContract, setFormTagContract] = useState("");
  const [formTagChain, setFormTagChain] = useState<4314 | 4134>(4314);
  const [formTag40, setFormTag40] = useState("");

  // Single request builder state
  const [reqContactId, setReqContactId] = useState<string>("");
  const [reqContactName, setReqContactName] = useState("");
  const [reqEmail, setReqEmail] = useState("");
  const [reqChannel, setReqChannel] = useState<"email" | "social" | "link">("link");
  const [reqNote, setReqNote] = useState("");
  const [reqItems, setReqItems] = useState<AddressRequestItem[]>(() =>
    initialRequestPreset ? [initialRequestPreset] : []
  );
  const [customContractInput, setCustomContractInput] = useState("");
  const [customContractChain, setCustomContractChain] = useState<4314 | 4134>(4314);
  const [customContractLabel, setCustomContractLabel] = useState("");
  const [singleBusy, setSingleBusy] = useState(false);
  const [singleCreated, setSingleCreated] = useState<{
    token: string;
    url: string;
    message: string;
    contactName: string;
    recipientEmail?: string;
    emailSent?: boolean;
  } | null>(null);

  // Bulk request state
  const [bulkItems, setBulkItems] = useState<AddressRequestItem[]>(() =>
    initialRequestPreset ? [initialRequestPreset] : []
  );
  const [bulkCsv, setBulkCsv] = useState("");
  const [bulkNote, setBulkNote] = useState("");
  const [bulkSendEmail, setBulkSendEmail] = useState(allVerifiedEmails.length > 0);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkResults, setBulkResults] = useState<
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

  // Email verification state
  const [sesConfigured, setSesConfigured] = useState<boolean | null>(null);
  const [serverVerifiedHashes, setServerVerifiedHashes] = useState<
    Array<{ emailHash: string; verifiedAtMs: number }>
  >([]);
  const [verifyEmailInput, setVerifyEmailInput] = useState(
    pendingEmailVerification?.email || ""
  );
  const [verifyDisplayName, setVerifyDisplayName] = useState(
    pendingEmailVerification?.displayName || requesterName || ""
  );
  const [verifyCodeInput, setVerifyCodeInput] = useState("");
  const [verifyStepSent, setVerifyStepSent] = useState(
    Boolean(
      pendingEmailVerification &&
        pendingEmailVerification.expiresAt > Date.now() &&
        !allVerifiedEmails.some(
          (e) => e.email === pendingEmailVerification.email.trim().toLowerCase()
        )
    )
  );
  const [emailBusy, setEmailBusy] = useState(false);

  const saveVerifiedRecord = async (rec: VerifiedEmailRecord, makeDefault?: boolean) => {
    if (onAddOrUpdateVerifiedEmail) {
      await onAddOrUpdateVerifiedEmail(rec, makeDefault);
    } else {
      await onUpdateVerifiedEmail(rec);
    }
  };

  useEffect(() => {
    if (allVerifiedEmails.length > 0 && !bulkSendEmail) {
      setBulkSendEmail(true);
    }
  }, [allVerifiedEmails.length]);

  useEffect(() => {
    void onSyncCloudVault?.({ interactive: false }).catch(() => {});
  }, [vaultId]);

  useEffect(() => {
    void fetchEmailStatusApi({
      vaultId,
      authToken,
    })
      .then(async (st) => {
        setSesConfigured(st.sesConfigured);
        setServerVerifiedHashes(st.verifiedEmails);
        const serverHashSet = new Set(st.verifiedEmails.map((e) => e.emailHash));
        // Only prune unverified vault records when this tab is NOT behind a newer cloud revision
        if (!remoteUpdateAvailable && allVerifiedEmails.length > 0) {
          for (const rec of allVerifiedEmails) {
            const h = await sha256EmailHex(rec.email);
            if (!serverHashSet.has(h)) {
              if (onRemoveVerifiedEmail) {
                await onRemoveVerifiedEmail(rec.email);
              } else {
                await onUpdateVerifiedEmail(undefined);
              }
            }
          }
        }
        if (pendingEmailVerification?.email) {
          const norm = pendingEmailVerification.email.trim().toLowerCase();
          const alreadyInVault = allVerifiedEmails.some((e) => e.email === norm);
          if (!alreadyInVault) {
            const h = await sha256EmailHex(norm);
            const matched = st.verifiedEmails.find((e) => e.emailHash === h);
            if (matched) {
              await saveVerifiedRecord({
                email: norm,
                verifiedAt: matched.verifiedAtMs ?? Date.now(),
                displayName: pendingEmailVerification.displayName || undefined,
              });
              setVerifyStepSent(false);
              setVerifyCodeInput("");
              setVerifyEmailInput("");
              setBanner({
                kind: "ok",
                text: `Verified ${norm} and saved it in your Passkey-encrypted vault!`,
              });
            }
          }
        }
      })
      .catch(() => {});
  }, [vaultId, authToken]);

  const copyVal = async (key: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1800);
    } catch {}
  };

  const filteredContacts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        (c.email && c.email.toLowerCase().includes(q)) ||
        (c.evmAddress && c.evmAddress.toLowerCase().includes(q)) ||
        (c.fortitudeTags ?? []).some(
          (t) =>
            t.tag40.toLowerCase().includes(q) ||
            (t.label && t.label.toLowerCase().includes(q))
        )
    );
  }, [contacts, search]);

  const handleRefreshInbox = async () => {
    setSyncingInbox(true);
    setBanner(null);
    try {
      const cloudRes = onSyncCloudVault
        ? await onSyncCloudVault({ interactive: true })
        : { updated: false };
      const res = await onSyncInbox();
      if (res.merged > 0 || res.rejected > 0) {
        setBanner({
          kind: "ok",
          text: `Synced: ${res.merged} new address(es) merged${res.rejected ? `, ${res.rejected} rejected` : ""}.`,
        });
      } else if (cloudRes.updated) {
        setBanner({
          kind: "ok",
          text: "Synced latest encrypted contacts & vault changes from cloud!",
        });
      } else {
        setBanner({ kind: "ok", text: "Contacts & inbox are up to date." });
      }
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to sync contacts & inbox." });
    } finally {
      setSyncingInbox(false);
    }
  };

  const resetContactForm = () => {
    setEditId(undefined);
    setFormName("");
    setFormEmail("");
    setFormX("");
    setFormTg("");
    setFormEvm("");
    setFormForts3("");
    setFormTagContract("");
    setFormTagChain(4314);
    setFormTag40("");
    setShowAddForm(false);
  };

  const startEditContact = (c: VaultContact) => {
    setEditId(c.id);
    setFormName(c.name);
    setFormEmail(c.email || "");
    setFormX(c.social?.x || "");
    setFormTg(c.social?.telegram || "");
    setFormEvm(c.evmAddress || "");
    setFormForts3(c.fortitudeForts3 || "");
    setFormTagContract("");
    setFormTag40("");
    setShowAddForm(true);
  };

  const handleSaveManualContact = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    try {
      const addTag40 =
        formTagContract.trim() && formTag40.trim()
          ? {
              chainId: formTagChain,
              contract: formTagContract.trim().toLowerCase(),
              tag40: formTag40.trim(),
            }
          : undefined;
      const { contacts: next } = upsertContactManual(contacts, {
        id: editId,
        name: formName,
        email: formEmail,
        social: { x: formX, telegram: formTg },
        evmAddress: formEvm,
        fortitudeForts3: formForts3,
        addTag40,
      });
      await onUpdateContacts(next);
      resetContactForm();
      setBanner({ kind: "ok", text: "Contact saved in Passkey-encrypted vault." });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Invalid contact fields." });
    }
  };

  const handleRemoveAddr = async (
    contactId: string,
    target:
      | { kind: "evm" }
      | { kind: "forts3" }
      | { kind: "tag40"; chainId: number; contract: string }
  ) => {
    const next = removeContactAddress(contacts, contactId, target);
    await onUpdateContacts(next);
  };

  const handleDeleteContact = async (contactId: string) => {
    const next = contacts.filter((c) => c.id !== contactId);
    await onUpdateContacts(next);
  };

  const handleCancelPendingRequest = async (token: string) => {
    const next = pendingRequests.map((r) =>
      r.token === token ? { ...r, status: "expired" as const } : r
    );
    await onUpdatePendingRequests(next);
  };

  const handleResendEmailForReq = async (req: PendingAddressRequest) => {
    if (!activeSender?.email || !req.recipientEmail) return;
    setBanner(null);
    try {
      const senderName = activeSender.displayName || requesterName;
      await sendRequestEmailApi({
        vaultId,
        authToken,
        senderEmail: activeSender.email,
        senderName,
        token: req.token,
        recipientEmail: req.recipientEmail,
      });
      setBanner({
        kind: "ok",
        text: `Resent address request email to ${req.recipientEmail} from ${activeSender.email}.`,
      });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to resend email." });
    }
  };

  const appendPreset = (
    setter: React.Dispatch<React.SetStateAction<AddressRequestItem[]>>,
    item: AddressRequestItem
  ) => {
    setter((prev) => [...prev, item]);
  };

  const renderPresetBar = (
    setter: React.Dispatch<React.SetStateAction<AddressRequestItem[]>>
  ) => (
    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
      <button
        type="button"
        className="hp-btn-secondary"
        style={{ width: "auto", padding: "5px 10px", fontSize: "0.73rem" }}
        onClick={() =>
          appendPreset(setter, {
            id: makeItemId("evm"),
            kind: "evm",
            label: "EVM Address",
            amount: "",
          })
        }
      >
        + EVM Address
      </button>
      {walletFortitudeTokens.map(({ chainId, chainName, token }) => {
        if (token.kind === "native") {
          return (
            <button
              key={`native:${chainId}:${token.symbol}`}
              type="button"
              className="hp-btn-secondary"
              style={{ width: "auto", padding: "5px 10px", fontSize: "0.73rem" }}
              onClick={() =>
                appendPreset(setter, {
                  id: makeItemId("fort"),
                  kind: "fortitude_native",
                  chainId,
                  chainName,
                  tokenSymbol: token.symbol,
                  label: `Native ${token.symbol} (forts3:)`,
                  amount: "",
                })
              }
            >
              + Native {token.symbol}
            </button>
          );
        }
        if ((token.kind === "frc20" || token.kind === "frc34") && isValidFortAddress(token.address)) {
          return (
            <button
              key={`ft:${chainId}:${token.address}`}
              type="button"
              className="hp-btn-secondary"
              style={{ width: "auto", padding: "5px 10px", fontSize: "0.73rem" }}
              onClick={() =>
                appendPreset(setter, {
                  id: makeItemId("tok"),
                  kind: "fortitude_tag40",
                  chainId,
                  chainName,
                  contract: token.address,
                  tokenSymbol: token.symbol,
                  label: token.name || token.symbol,
                  amount: "",
                })
              }
            >
              + {token.symbol}
            </button>
          );
        }
        return null;
      })}
    </div>
  );

  const renderCustomContractAdder = (
    setter: React.Dispatch<React.SetStateAction<AddressRequestItem[]>>
  ) => (
    <div style={{ display: "grid", gridTemplateColumns: "1fr auto auto", gap: 6, marginTop: 8 }}>
      <input
        className="hp-input hp-mono"
        placeholder="Custom fort1… contract"
        value={customContractInput}
        onChange={(e) => setCustomContractInput(e.target.value)}
        style={{ fontSize: "0.74rem", padding: "6px 8px" }}
      />
      <select
        className="hp-select"
        value={String(customContractChain)}
        onChange={(e) => setCustomContractChain(e.target.value === "4134" ? 4134 : 4314)}
        style={{ width: "auto", minWidth: 82, fontSize: "0.74rem", padding: "6px 26px 6px 10px" }}
      >
        <option value="4314">4314</option>
        <option value="4134">4134</option>
      </select>
      <button
        type="button"
        className="hp-btn-secondary"
        style={{ width: "auto", padding: "6px 10px", fontSize: "0.74rem" }}
        onClick={() => {
          const clean = customContractInput.trim().toLowerCase();
          if (!isValidFortAddress(clean)) {
            setBanner({ kind: "err", text: "Enter a valid Bech32m fort1… contract address." });
            return;
          }
          const known = getKnownFortitudeContract(clean, customContractChain);
          appendPreset(setter, {
            id: makeItemId("c40"),
            kind: "fortitude_tag40",
            chainId: customContractChain,
            chainName:
              customContractChain === 4134 ? "Fortitude Mainnet" : "Fortitude Maranaia",
            contract: clean,
            label: customContractLabel.trim() || known?.name || "Custom Contract Tag40",
          });
          setCustomContractInput("");
          setCustomContractLabel("");
        }}
      >
        <Plus size={13} /> Add
      </button>
    </div>
  );

  const renderEditableItemsList = (
    items: AddressRequestItem[],
    setter: React.Dispatch<React.SetStateAction<AddressRequestItem[]>>
  ) => (
    <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
      {items.length === 0 ? (
        <div className="hp-muted" style={{ fontSize: "0.75rem" }}>
          Click one or more presets above to request multiple addresses in a single link.
        </div>
      ) : (
        items.map((it) => (
          <div
            key={it.id}
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 120px auto",
              gap: 6,
              alignItems: "center",
              padding: "6px 8px",
              borderRadius: 8,
              background: "rgba(147, 64, 255, 0.06)",
            }}
          >
            <div style={{ fontSize: "0.74rem" }}>
              <strong>{it.label || it.kind}</strong>
              <div className="hp-muted" style={{ fontSize: "0.68rem" }}>
                {it.chainName || (it.chainId ? `Chain ${it.chainId}` : "EVM")}
                {it.contract ? ` · ${it.contract.slice(0, 12)}…` : ""}
              </div>
            </div>
            <input
              className="hp-input"
              placeholder="Amount (opt)"
              value={it.amount || ""}
              onChange={(e) =>
                setter((prev) =>
                  prev.map((x) => (x.id === it.id ? { ...x, amount: e.target.value } : x))
                )
              }
              style={{ fontSize: "0.72rem", padding: "4px 6px" }}
            />
            <button
              type="button"
              className="hp-icon-btn"
              onClick={() => setter((prev) => prev.filter((x) => x.id !== it.id))}
              aria-label="Remove requested item"
            >
              <X size={13} />
            </button>
          </div>
        ))
      )}
    </div>
  );

  const handleCreateSingleRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    if (!reqContactName.trim()) {
      setBanner({ kind: "err", text: "Enter a contact name." });
      return;
    }
    if (reqItems.length === 0) {
      setBanner({ kind: "err", text: "Add at least one requested address item." });
      return;
    }
    if (reqEmail.trim() && !isValidEmailClient(reqEmail.trim())) {
      setBanner({ kind: "err", text: "Invalid recipient email address." });
      return;
    }
    setSingleBusy(true);
    try {
      await onAuthorizeAction(`Create address request link for ${reqContactName.trim()}`);
      const inboxKey = await onEnsureInboxKey();
      const senderDisplayName = activeSender?.displayName || requesterName || "Honeypot User";
      const created = await createConnectBatchApi({
        vaultId,
        authToken,
        inboxPubKeyJwk: inboxKey.publicJwk,
        requesterName: senderDisplayName,
        requesterEmail: activeSender?.email,
        requests: [
          {
            contactName: reqContactName.trim(),
            note: reqNote.trim() || undefined,
            items: reqItems,
          },
        ],
      });
      const rec = created.requests[0];
      let emailSent = false;
      if (reqChannel === "email" && reqEmail.trim() && activeSender?.email) {
        await sendRequestEmailApi({
          vaultId,
          authToken,
          senderEmail: activeSender.email,
          senderName: senderDisplayName,
          token: rec.token,
          recipientEmail: reqEmail.trim().toLowerCase(),
        });
        emailSent = true;
      }
      await onRecordCreatedRequests([
        {
          token: rec.token,
          contactId: reqContactId || undefined,
          contactName: reqContactName.trim(),
          recipientEmail: reqEmail.trim() ? reqEmail.trim().toLowerCase() : undefined,
          channel: reqChannel,
          note: reqNote.trim() || undefined,
          items: reqItems,
          expiresAt: rec.expiresAtMs,
        },
      ]);
      const msg = buildShareableRequestMessage({
        contactName: reqContactName.trim(),
        requesterName: senderDisplayName,
        items: reqItems,
        url: rec.url,
        note: reqNote.trim() || undefined,
      });
      setSingleCreated({
        token: rec.token,
        url: rec.url,
        message: msg,
        contactName: reqContactName.trim(),
        recipientEmail: reqEmail.trim() || undefined,
        emailSent,
      });
      setBanner({
        kind: "ok",
        text: emailSent
          ? `Created /connect/${rec.token} and emailed ${reqEmail.trim()} from ${activeSender?.email}!`
          : `Created /connect/${rec.token} (expires in 90 days)!`,
      });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to create address request." });
    } finally {
      setSingleBusy(false);
    }
  };

  const handleCreateBulkBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    if (bulkItems.length === 0) {
      setBanner({ kind: "err", text: "Add at least one requested address item for the batch." });
      return;
    }
    const parsedRows = parseBulkRecipientsCsvTsv(bulkCsv);
    if (parsedRows.length === 0) {
      setBanner({ kind: "err", text: "Paste at least one recipient row (Name, Email, Channel, Amount/Note)." });
      return;
    }
    if (parsedRows.length > 50) {
      setBanner({ kind: "err", text: "Maximum 50 recipients per bulk batch." });
      return;
    }
    setBulkBusy(true);
    try {
      await onAuthorizeAction(`Create ${parsedRows.length} bulk /connect address request links`);
      const inboxKey = await onEnsureInboxKey();
      const senderDisplayName = activeSender?.displayName || requesterName || "Honeypot User";
      const perRowItems = parsedRows.map((row) =>
        row.amountOrNote && bulkItems.length === 1 && !bulkItems[0].amount
          ? [{ ...bulkItems[0], amount: row.amountOrNote }]
          : bulkItems
      );
      const created = await createConnectBatchApi({
        vaultId,
        authToken,
        inboxPubKeyJwk: inboxKey.publicJwk,
        requesterName: senderDisplayName,
        requesterEmail: activeSender?.email,
        requests: parsedRows.map((row, i) => ({
          contactName: row.contactName,
          note:
            bulkNote.trim() ||
            (row.amountOrNote && bulkItems.length > 1 ? row.amountOrNote : undefined),
          items: perRowItems[i],
        })),
      });

      const emailResMap = new Map<string, { ok: boolean; error?: string }>();
      if (bulkSendEmail && activeSender?.email) {
        const emailTargets = created.requests
          .map((cr, i) => ({
            token: cr.token,
            recipientEmail: parsedRows[i].recipientEmail || "",
          }))
          .filter((x) => Boolean(x.recipientEmail));
        if (emailTargets.length > 0) {
          const sent = await sendRequestEmailBatchApi({
            vaultId,
            authToken,
            senderEmail: activeSender.email,
            senderName: senderDisplayName,
            requests: emailTargets,
          });
          for (const r of sent.results) {
            emailResMap.set(r.token, { ok: r.ok, error: r.error });
          }
        }
      }

      await onRecordCreatedRequests(
        created.requests.map((cr, i) => ({
          token: cr.token,
          contactName: parsedRows[i].contactName,
          recipientEmail: parsedRows[i].recipientEmail,
          channel: parsedRows[i].channel,
          note:
            bulkNote.trim() ||
            (parsedRows[i].amountOrNote && bulkItems.length > 1
              ? parsedRows[i].amountOrNote
              : undefined),
          items: perRowItems[i],
          expiresAt: cr.expiresAtMs,
        }))
      );

      setBulkResults(
        created.requests.map((cr, i) => {
          const row = parsedRows[i];
          const em = emailResMap.get(cr.token);
          return {
            contactName: row.contactName,
            recipientEmail: row.recipientEmail,
            token: cr.token,
            url: cr.url,
            message: buildShareableRequestMessage({
              contactName: row.contactName,
              requesterName: senderDisplayName,
              items: perRowItems[i],
              url: cr.url,
              note: bulkNote.trim() || undefined,
            }),
            emailSent: em?.ok,
            emailError: em?.error,
          };
        })
      );
      setBanner({
        kind: "ok",
        text: `Generated ${created.requests.length} short expiring /connect link(s)!`,
      });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Bulk batch creation failed." });
    } finally {
      setBulkBusy(false);
    }
  };

  const handleStartVerifyEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    if (!isValidEmailClient(verifyEmailInput)) {
      setBanner({ kind: "err", text: "Enter a valid email address." });
      return;
    }
    const normEmail = verifyEmailInput.trim().toLowerCase();
    const cleanName = verifyDisplayName.trim() || undefined;
    setEmailBusy(true);
    try {
      // If this exact email is already verified on the server for this vault (e.g. verified via
      // email link in another tab before vault sync), link it directly into the encrypted vault!
      const st = await fetchEmailStatusApi({
        vaultId,
        authToken,
        email: normEmail,
      });
      setServerVerifiedHashes(st.verifiedEmails);
      if (st.verified) {
        await saveVerifiedRecord({
          email: normEmail,
          verifiedAt: st.verifiedAtMs ?? Date.now(),
          displayName: cleanName,
        });
        setVerifyStepSent(false);
        setVerifyCodeInput("");
        setVerifyEmailInput("");
        setSelectedSenderEmail(normEmail);
        setBanner({
          kind: "ok",
          text: `${normEmail} is verified and saved in your Passkey-encrypted vault!`,
        });
        return;
      }

      const startRes = await startEmailVerifyApi({
        vaultId,
        authToken,
        email: normEmail,
        displayName: cleanName || requesterName,
      });
      await onUpdatePendingEmailVerification({
        email: normEmail,
        displayName: cleanName,
        requestedAt: Date.now(),
        expiresAt: startRes.expiresAtMs,
      });
      setVerifyStepSent(true);
      setBanner({
        kind: "ok",
        text: `Verification email sent from noreply@grexie.com to ${normEmail}. Click the link (unlocking your Passkey if prompted) or enter the 6-digit code below.`,
      });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to send verification email." });
    } finally {
      setEmailBusy(false);
    }
  };

  const handleConfirmVerifyCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    setEmailBusy(true);
    try {
      const normEmail = verifyEmailInput.trim().toLowerCase();
      const res = await confirmEmailVerifyApi({
        vaultId,
        authToken,
        email: normEmail,
        code: verifyCodeInput.trim(),
      });
      if (res.verifiedEmails) setServerVerifiedHashes(res.verifiedEmails);
      await saveVerifiedRecord({
        email: normEmail,
        verifiedAt: res.verifiedAtMs,
        displayName: verifyDisplayName.trim() || undefined,
      });
      setVerifyStepSent(false);
      setVerifyCodeInput("");
      setVerifyEmailInput("");
      setSelectedSenderEmail(normEmail);
      setBanner({ kind: "ok", text: `Verified ${normEmail} and saved in your Passkey-encrypted vault!` });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Verification code failed." });
    } finally {
      setEmailBusy(false);
    }
  };

  const handleUnlinkEmail = async (targetEmail?: string) => {
    setEmailBusy(true);
    setBanner(null);
    try {
      const res = await unlinkEmailApi({
        vaultId,
        authToken,
        ...(targetEmail ? { email: targetEmail } : {}),
      });
      setServerVerifiedHashes(res.verifiedEmails);
      if (onRemoveVerifiedEmail) {
        await onRemoveVerifiedEmail(targetEmail);
      } else {
        await onUpdateVerifiedEmail(undefined);
      }
      if (!targetEmail) {
        await onUpdatePendingEmailVerification(undefined);
        setVerifyStepSent(false);
        setVerifyCodeInput("");
      }
      setBanner({
        kind: "ok",
        text: targetEmail ? `Unlinked ${targetEmail}.` : "Unlinked all verified sender emails.",
      });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to unlink email." });
    } finally {
      setEmailBusy(false);
    }
  };

  const handleMakeDefaultEmail = async (email: string) => {
    setEmailBusy(true);
    setBanner(null);
    try {
      if (onSetDefaultVerifiedEmail) {
        await onSetDefaultVerifiedEmail(email);
      }
      setSelectedSenderEmail(email);
      setBanner({ kind: "ok", text: `${email} is now your default sender email.` });
    } catch (err: any) {
      setBanner({ kind: "err", text: err?.message || "Failed to set default sender email." });
    } finally {
      setEmailBusy(false);
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div
        className="hp-modal ph-no-capture"
        data-pii="true"
        role="dialog"
        aria-modal="true"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 620 }}
      >
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Users size={18} color="var(--honey)" />
            Contacts &amp; Address Requests
          </div>
          <button className="hp-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 6 }}>
            <button
              type="button"
              className={tab === "book" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "7px 4px", fontSize: "0.75rem" }}
              onClick={() => setTab("book")}
            >
              Book ({contacts.length})
            </button>
            <button
              type="button"
              className={tab === "request" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "7px 4px", fontSize: "0.75rem" }}
              onClick={() => setTab("request")}
            >
              Request
            </button>
            <button
              type="button"
              className={tab === "bulk" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "7px 4px", fontSize: "0.75rem" }}
              onClick={() => setTab("bulk")}
            >
              Bulk
            </button>
            <button
              type="button"
              className={tab === "email" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "7px 4px", fontSize: "0.75rem" }}
              onClick={() => setTab("email")}
            >
              Email &amp; Sent
            </button>
          </div>

          {remoteUpdateAvailable && (
            <div
              className="hp-alert"
              style={{
                marginBottom: 0,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <span style={{ fontSize: "0.76rem" }}>
                Newer contacts or vault updates exist from another tab or device.
              </span>
              <button
                type="button"
                className="hp-btn-primary"
                style={{ width: "auto", padding: "5px 10px", fontSize: "0.73rem", flexShrink: 0 }}
                disabled={syncingInbox}
                onClick={() => void handleRefreshInbox()}
              >
                <RefreshCw size={12} className={syncingInbox ? "hp-spin" : ""} />
                Sync Latest
              </button>
            </div>
          )}

          {banner && (
            <div className={`hp-alert ${banner.kind === "err" ? "error" : "success"}`} style={{ marginBottom: 0 }}>
              {banner.kind === "err" ? (
                <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              ) : (
                <Check size={14} style={{ display: "inline", marginRight: 6 }} />
              )}
              {banner.text}
            </div>
          )}

          {tab === "book" && (
            <>
              <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <div style={{ flex: 1, minWidth: 0, position: "relative" }}>
                  <Search
                    size={14}
                    style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", opacity: 0.6 }}
                  />
                  <input
                    className="hp-input"
                    placeholder="Search name, email, 0x…, ft1…"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    style={{ paddingLeft: 30, fontSize: "0.8rem" }}
                  />
                </div>
                <button
                  type="button"
                  className="hp-btn-secondary"
                  style={{ width: "auto", flexShrink: 0, padding: "8px 12px", fontSize: "0.76rem", whiteSpace: "nowrap" }}
                  onClick={() => void handleRefreshInbox()}
                  disabled={syncingInbox}
                >
                  <RefreshCw size={13} className={syncingInbox ? "hp-spin" : ""} />
                  {syncingInbox ? "Syncing…" : "Inbox"}
                </button>
                <button
                  type="button"
                  className="hp-btn-primary"
                  style={{ width: "auto", flexShrink: 0, padding: "8px 12px", fontSize: "0.76rem", whiteSpace: "nowrap" }}
                  onClick={() => {
                    resetContactForm();
                    setShowAddForm(true);
                  }}
                >
                  <UserPlus size={13} /> Add
                </button>
              </div>

              <div className="hp-card-box" style={{ padding: "8px 12px", marginBottom: 0 }}>
                <div className="hp-row">
                  <div style={{ fontSize: "0.76rem" }}>
                    <strong>Share Address Book with MCP</strong>
                    <div className="hp-muted" style={{ fontSize: "0.7rem" }}>
                      Opt-in: exposes non-secret contact names, collected addresses &amp; public inbox key to MCP agents.
                    </div>
                  </div>
                  <IosSwitch
                    checked={mcpShareContacts}
                    onChange={(v) => void onToggleMcpShareContacts(v)}
                    aria-label="Share Address Book with MCP"
                  />
                </div>
              </div>

              {showAddForm && (
                <form
                  onSubmit={(e) => void handleSaveManualContact(e)}
                  className="hp-card-box"
                  style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 0 }}
                >
                  <div className="hp-row">
                    <strong style={{ fontSize: "0.84rem" }}>
                      {editId ? "Edit Contact" : "Add Contact Manually"}
                    </strong>
                    <button type="button" className="hp-icon-btn" onClick={resetContactForm}>
                      <X size={14} />
                    </button>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                    <input
                      className="hp-input"
                      placeholder="Name *"
                      value={formName}
                      onChange={(e) => setFormName(e.target.value)}
                      required
                    />
                    <input
                      className="hp-input"
                      placeholder="Email (optional)"
                      value={formEmail}
                      onChange={(e) => setFormEmail(e.target.value)}
                    />
                    <input
                      className="hp-input"
                      placeholder="X / Twitter handle (opt)"
                      value={formX}
                      onChange={(e) => setFormX(e.target.value)}
                    />
                    <input
                      className="hp-input"
                      placeholder="Telegram handle (opt)"
                      value={formTg}
                      onChange={(e) => setFormTg(e.target.value)}
                    />
                  </div>
                  <input
                    className="hp-input hp-mono"
                    placeholder="EVM Address (0x… optional)"
                    value={formEvm}
                    onChange={(e) => setFormEvm(e.target.value)}
                  />
                  <input
                    className="hp-input hp-mono"
                    placeholder="Fortitude Native Address (forts3:… optional)"
                    value={formForts3}
                    onChange={(e) => setFormForts3(e.target.value)}
                  />
                  <div style={{ fontSize: "0.73rem" }} className="hp-muted">
                    Add Contract Tag40 (optional, checksum verified):
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 6 }}>
                    <input
                      className="hp-input hp-mono"
                      placeholder="Contract (fort1…)"
                      value={formTagContract}
                      onChange={(e) => setFormTagContract(e.target.value)}
                    />
                    <select
                      className="hp-select"
                      value={String(formTagChain)}
                      onChange={(e) => setFormTagChain(e.target.value === "4134" ? 4134 : 4314)}
                      style={{ width: "auto" }}
                    >
                      <option value="4314">4314</option>
                      <option value="4134">4134</option>
                    </select>
                  </div>
                  <input
                    className="hp-input hp-mono"
                    placeholder="ft1… tag40"
                    value={formTag40}
                    onChange={(e) => setFormTag40(e.target.value)}
                  />
                  <button type="submit" className="hp-btn-primary">
                    Save Contact
                  </button>
                </form>
              )}

              <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 350, overflowY: "auto" }}>
                {filteredContacts.length === 0 ? (
                  <div className="hp-card-box hp-muted" style={{ textAlign: "center", fontSize: "0.8rem" }}>
                    No contacts yet. Add one manually or send an address request link!
                  </div>
                ) : (
                  filteredContacts.map((c) => {
                    const st = deriveContactDisplayStatus(c, pendingRequests);
                    const openReqs = getPendingRequestsForContact(c, pendingRequests);
                    const latestReq = openReqs[0];
                    const latestUrl = latestReq
                      ? `https://honeypot.grexie.com/connect/${latestReq.token}`
                      : "";
                    const latestMsg = latestReq
                      ? buildShareableRequestMessage({
                          contactName: c.name,
                          requesterName: verifiedEmail?.displayName || requesterName,
                          items: latestReq.items,
                          url: latestUrl,
                          note: latestReq.note,
                        })
                      : "";

                    return (
                      <div key={c.id} className="hp-card-box" style={{ marginBottom: 0, fontSize: "0.77rem", display: "flex", flexDirection: "column", gap: 6 }}>
                        <div className="hp-row">
                          <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                            <strong style={{ fontSize: "0.88rem" }}>{c.name}</strong>
                            {st.status === "pending" && (
                              <span
                                className="hp-badge"
                                style={{
                                  background: "rgba(245, 166, 35, 0.16)",
                                  color: "var(--honey-bright)",
                                  border: "1px solid rgba(245, 166, 35, 0.4)",
                                }}
                              >
                                Pending
                              </span>
                            )}
                            {st.status === "active" && (
                              <span className="hp-badge green">Active</span>
                            )}
                            {st.status === "rejected" && (
                              <span className="hp-badge" style={{ color: "#f87171" }}>
                                Rejected
                              </span>
                            )}
                            {st.hasPendingUpdate && (
                              <span
                                className="hp-badge"
                                style={{
                                  background: "rgba(147, 64, 255, 0.16)",
                                  color: "#c084fc",
                                  border: "1px solid rgba(147, 64, 255, 0.4)",
                                }}
                              >
                                Pending update
                              </span>
                            )}
                          </div>
                          <div style={{ display: "flex", gap: 4 }}>
                            <button
                              type="button"
                              className="hp-icon-btn"
                              title="Request Addresses"
                              onClick={() => {
                                setReqContactId(c.id);
                                setReqContactName(c.name);
                                setReqEmail(c.email || "");
                                setReqChannel(c.email ? "email" : "link");
                                setSingleCreated(null);
                                setTab("request");
                              }}
                            >
                              <Send size={13} />
                            </button>
                            <button
                              type="button"
                              className="hp-icon-btn"
                              title="Edit Contact"
                              onClick={() => startEditContact(c)}
                            >
                              <Edit3 size={13} />
                            </button>
                            <button
                              type="button"
                              className="hp-icon-btn"
                              title="Delete Contact"
                              onClick={() => void handleDeleteContact(c.id)}
                            >
                              <Trash2 size={13} color="#f87171" />
                            </button>
                          </div>
                        </div>

                        {(c.email || c.social?.x || c.social?.telegram) && (
                          <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                            {[c.email, c.social?.x && `X: ${c.social.x}`, c.social?.telegram && `TG: ${c.social.telegram}`]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                        )}

                        {c.evmAddress && (
                          <div className="hp-row" style={{ gap: 6 }}>
                            <span className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                              <strong>EVM:</strong> {c.evmAddress}
                            </span>
                            <div style={{ display: "flex", gap: 3, flexShrink: 0 }}>
                              <button
                                type="button"
                                className="hp-icon-btn"
                                title="Copy EVM"
                                onClick={() => void copyVal(`evm:${c.id}`, c.evmAddress!)}
                              >
                                {copiedKey === `evm:${c.id}` ? <Check size={12} /> : <Copy size={12} />}
                              </button>
                              <button
                                type="button"
                                className="hp-icon-btn"
                                title="Remove EVM Address"
                                onClick={() => void handleRemoveAddr(c.id, { kind: "evm" })}
                              >
                                <X size={12} color="#f87171" />
                              </button>
                            </div>
                          </div>
                        )}

                        {c.fortitudeForts3 && (
                          <div className="hp-row" style={{ gap: 6 }}>
                            <span className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                              <strong>FORT:</strong> {c.fortitudeForts3.slice(0, 22)}…{c.fortitudeForts3.slice(-10)}
                            </span>
                            <div style={{ display: "flex", gap: 3, flexShrink: 0 }}>
                              <button
                                type="button"
                                className="hp-icon-btn"
                                title="Copy forts3"
                                onClick={() => void copyVal(`f3:${c.id}`, c.fortitudeForts3!)}
                              >
                                {copiedKey === `f3:${c.id}` ? <Check size={12} /> : <Copy size={12} />}
                              </button>
                              <button
                                type="button"
                                className="hp-icon-btn"
                                title="Remove forts3"
                                onClick={() => void handleRemoveAddr(c.id, { kind: "forts3" })}
                              >
                                <X size={12} color="#f87171" />
                              </button>
                            </div>
                          </div>
                        )}

                        {(c.fortitudeTags ?? []).map((t) => {
                          const known = getKnownFortitudeContract(t.contract, t.chainId);
                          const tagKey = `${c.id}:${t.chainId}:${t.contract}`;
                          return (
                            <div key={tagKey} className="hp-row" style={{ gap: 6, alignItems: "flex-start" }}>
                              <div style={{ minWidth: 0 }}>
                                <div style={{ fontSize: "0.71rem", display: "flex", gap: 5, alignItems: "center" }}>
                                  <strong>{t.label || known?.name || t.symbol || "Contract Tag40"}</strong>
                                  <span className="hp-muted">({t.chainId})</span>
                                </div>
                                <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                                  {t.tag40}
                                </div>
                              </div>
                              <div style={{ display: "flex", gap: 3, flexShrink: 0 }}>
                                <button
                                  type="button"
                                  className="hp-icon-btn"
                                  title="Copy ft1… tag40"
                                  onClick={() => void copyVal(`t40:${tagKey}`, t.tag40)}
                                >
                                  {copiedKey === `t40:${tagKey}` ? <Check size={12} /> : <Copy size={12} />}
                                </button>
                                <button
                                  type="button"
                                  className="hp-icon-btn"
                                  title="Remove Tag40"
                                  onClick={() =>
                                    void handleRemoveAddr(c.id, {
                                      kind: "tag40",
                                      chainId: t.chainId,
                                      contract: t.contract,
                                    })
                                  }
                                >
                                  <X size={12} color="#f87171" />
                                </button>
                              </div>
                            </div>
                          );
                        })}

                        {latestReq && (
                          <div
                            style={{
                              marginTop: 2,
                              paddingTop: 6,
                              borderTop: "1px solid var(--border)",
                              display: "flex",
                              flexWrap: "wrap",
                              gap: 5,
                              alignItems: "center",
                            }}
                          >
                            <button
                              type="button"
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem" }}
                              onClick={() => void copyVal(`plink:${latestReq.token}`, latestUrl)}
                            >
                              {copiedKey === `plink:${latestReq.token}` ? "Copied Link!" : "Copy Link"}
                            </button>
                            <button
                              type="button"
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem" }}
                              onClick={() => void copyVal(`pmsg:${latestReq.token}`, latestMsg)}
                            >
                              {copiedKey === `pmsg:${latestReq.token}` ? "Copied!" : "Copy Message"}
                            </button>
                            <a
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem", textDecoration: "none" }}
                              href={buildXShareUrl(latestMsg)}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              Share X
                            </a>
                            <a
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem", textDecoration: "none" }}
                              href={buildTelegramShareUrl(latestUrl, latestMsg)}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              Telegram
                            </a>
                            {latestReq.recipientEmail && allVerifiedEmails.length > 0 && (
                              <button
                                type="button"
                                className="hp-btn-secondary"
                                style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem" }}
                                onClick={() => void handleResendEmailForReq(latestReq)}
                              >
                                Resend Email
                              </button>
                            )}
                            <button
                              type="button"
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem", color: "#f87171" }}
                              onClick={() => void handleCancelPendingRequest(latestReq.token)}
                            >
                              Cancel
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}

          {tab === "request" && (
            <form onSubmit={(e) => void handleCreateSingleRequest(e)} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {contacts.length > 0 && (
                <div>
                  <label className="hp-label">Reuse Existing Contact (optional)</label>
                  <select
                    className="hp-select"
                    value={reqContactId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setReqContactId(id);
                      const found = contacts.find((c) => c.id === id);
                      if (found) {
                        setReqContactName(found.name);
                        setReqEmail(found.email || "");
                        if (found.email) setReqChannel("email");
                      }
                    }}
                  >
                    <option value="">— New or type contact name below —</option>
                    {contacts.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} {c.email ? `(${c.email})` : ""}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <div>
                  <label className="hp-label">Contact Name *</label>
                  <input
                    className="hp-input"
                    placeholder="e.g. Alice Smith"
                    value={reqContactName}
                    onChange={(e) => {
                      setReqContactName(e.target.value);
                      setReqContactId("");
                    }}
                    required
                  />
                </div>
                <div>
                  <label className="hp-label">Recipient Email (optional)</label>
                  <input
                    className="hp-input"
                    placeholder="alice@example.com"
                    value={reqEmail}
                    onChange={(e) => setReqEmail(e.target.value)}
                  />
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <div>
                  <label className="hp-label">Delivery Channel</label>
                  <select
                    className="hp-select"
                    value={reqChannel}
                    onChange={(e) => setReqChannel(e.target.value as "email" | "social" | "link")}
                  >
                    <option value="link">Short Link (Copy)</option>
                    <option value="social">Social / DM (X, Telegram)</option>
                    <option value="email" disabled={allVerifiedEmails.length === 0}>
                      Email via noreply@grexie.com{" "}
                      {allVerifiedEmails.length > 0 ? "" : "(verify email first)"}
                    </option>
                  </select>
                </div>
                <div>
                  <label className="hp-label">Note (optional)</label>
                  <input
                    className="hp-input"
                    placeholder="Optional note for recipient"
                    value={reqNote}
                    onChange={(e) => setReqNote(e.target.value)}
                  />
                </div>
              </div>

              {reqChannel === "email" && allVerifiedEmails.length > 0 && (
                <div>
                  <label className="hp-label">Send From (Display Name &amp; Reply-To)</label>
                  <select
                    className="hp-select"
                    value={activeSender?.email ?? ""}
                    onChange={(e) => setSelectedSenderEmail(e.target.value)}
                  >
                    {allVerifiedEmails.map((em, idx) => (
                      <option key={em.email} value={em.email}>
                        {em.displayName ? `${em.displayName} <${em.email}>` : em.email}
                        {idx === 0 ? " (Default)" : ""}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="hp-card-box" style={{ marginBottom: 0 }}>
                <div className="hp-label">Requested Addresses (combine multiple in one link!)</div>
                {renderPresetBar(setReqItems)}
                {renderCustomContractAdder(setReqItems)}
                {renderEditableItemsList(reqItems, setReqItems)}
              </div>

              <button type="submit" className="hp-btn-primary" disabled={singleBusy || reqItems.length === 0}>
                <ShieldCheck size={16} />
                {singleBusy ? "Approving & Creating Link…" : "Approve with Passkey & Create Short Link"}
              </button>

              {singleCreated && (
                <div className="hp-card-box" style={{ marginBottom: 0, display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="hp-row">
                    <strong style={{ fontSize: "0.84rem" }}>Ready to Share ({singleCreated.contactName})</strong>
                    {singleCreated.emailSent && (
                      <span className="hp-badge green">
                        <Mail size={10} /> Email Sent
                      </span>
                    )}
                  </div>
                  <div className="hp-mono" style={{ fontSize: "0.75rem", wordBreak: "break-all" }}>
                    {singleCreated.url}
                  </div>
                  <pre
                    className="hp-mono"
                    style={{
                      margin: 0,
                      padding: "8px 10px",
                      borderRadius: 6,
                      background: "rgba(0,0,0,0.14)",
                      fontSize: "0.7rem",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                    }}
                  >
                    {singleCreated.message}
                  </pre>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    <button
                      type="button"
                      className="hp-btn-primary"
                      style={{ width: "auto", padding: "6px 12px", fontSize: "0.75rem" }}
                      onClick={() => void copyVal("single-link", singleCreated.url)}
                    >
                      {copiedKey === "single-link" ? "Copied Link!" : "Copy Link"}
                    </button>
                    <button
                      type="button"
                      className="hp-btn-secondary"
                      style={{ width: "auto", padding: "6px 12px", fontSize: "0.75rem" }}
                      onClick={() => void copyVal("single-msg", singleCreated.message)}
                    >
                      {copiedKey === "single-msg" ? "Copied Message!" : "Copy Message"}
                    </button>
                    <a
                      className="hp-btn-secondary"
                      style={{ width: "auto", padding: "6px 12px", fontSize: "0.75rem", textDecoration: "none" }}
                      href={buildXShareUrl(singleCreated.message)}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Share on X
                    </a>
                    <a
                      className="hp-btn-secondary"
                      style={{ width: "auto", padding: "6px 12px", fontSize: "0.75rem", textDecoration: "none" }}
                      href={buildTelegramShareUrl(singleCreated.url, singleCreated.message)}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Share on Telegram
                    </a>
                  </div>
                </div>
              )}
            </form>
          )}

          {tab === "bulk" && (
            <form onSubmit={(e) => void handleCreateBulkBatch(e)} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="hp-card-box" style={{ marginBottom: 0 }}>
                <div className="hp-label">Addresses Requested from Each Recipient</div>
                {renderPresetBar(setBulkItems)}
                {renderCustomContractAdder(setBulkItems)}
                {renderEditableItemsList(bulkItems, setBulkItems)}
              </div>

              <div>
                <label className="hp-label">
                  Recipients CSV / TSV (up to 50: Name, Email, Channel, Amount/Note)
                </label>
                <textarea
                  className="hp-input hp-mono"
                  rows={5}
                  placeholder={"Alice Smith, alice@example.com, email, 100 USDC\nBob Jones, , social, 50 FORT"}
                  value={bulkCsv}
                  onChange={(e) => setBulkCsv(e.target.value)}
                  style={{ fontSize: "0.75rem", resize: "vertical" }}
                />
              </div>

              <div>
                <label className="hp-label">Shared Note (optional)</label>
                <input
                  className="hp-input"
                  placeholder="Optional message included on all links"
                  value={bulkNote}
                  onChange={(e) => setBulkNote(e.target.value)}
                />
              </div>

              {allVerifiedEmails.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: "0.78rem", cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={bulkSendEmail}
                      onChange={(e) => setBulkSendEmail(e.target.checked)}
                      style={{ accentColor: "#9340ff" }}
                    />
                    <span>
                      Send emails via <code>noreply@grexie.com</code> for rows with an email
                    </span>
                  </label>
                  {bulkSendEmail && (
                    <div>
                      <label className="hp-label">Send From (Display Name &amp; Reply-To)</label>
                      <select
                        className="hp-select"
                        value={activeSender?.email ?? ""}
                        onChange={(e) => setSelectedSenderEmail(e.target.value)}
                      >
                        {allVerifiedEmails.map((em, idx) => (
                          <option key={em.email} value={em.email}>
                            {em.displayName ? `${em.displayName} <${em.email}>` : em.email}
                            {idx === 0 ? " (Default)" : ""}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
              )}

              <button type="submit" className="hp-btn-primary" disabled={bulkBusy || bulkItems.length === 0}>
                <Users size={16} />
                {bulkBusy ? "Approving & Generating Batch…" : "Approve with Passkey & Generate Bulk Links"}
              </button>

              {bulkResults && (
                <div className="hp-card-box" style={{ marginBottom: 0, display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="hp-row">
                    <strong style={{ fontSize: "0.84rem" }}>
                      Generated {bulkResults.length} Link(s)
                    </strong>
                    <button
                      type="button"
                      className="hp-btn-primary"
                      style={{ width: "auto", flexShrink: 0, padding: "5px 10px", fontSize: "0.73rem" }}
                      onClick={() =>
                        void copyVal(
                          "bulk-tsv",
                          buildBulkExportTsv(
                            bulkResults.map((r) => ({
                              contactName: r.contactName,
                              recipientEmail: r.recipientEmail,
                              url: r.url,
                              message: r.message,
                            }))
                          )
                        )
                      }
                    >
                      {copiedKey === "bulk-tsv" ? "Copied TSV!" : "Copy All as TSV/CSV"}
                    </button>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 220, overflowY: "auto" }}>
                    {bulkResults.map((r) => (
                      <div
                        key={r.token}
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(0,0,0,0.1)",
                          fontSize: "0.73rem",
                        }}
                      >
                        <div className="hp-row">
                          <strong>{r.contactName}</strong>
                          {r.emailSent && <span className="hp-badge green">Emailed</span>}
                        </div>
                        <div className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all", margin: "3px 0" }}>
                          {r.url}
                        </div>
                        <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="hp-btn-secondary"
                            style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem" }}
                            onClick={() => void copyVal(`bl:${r.token}`, r.url)}
                          >
                            {copiedKey === `bl:${r.token}` ? "Copied!" : "Copy Link"}
                          </button>
                          <button
                            type="button"
                            className="hp-btn-secondary"
                            style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem" }}
                            onClick={() => void copyVal(`bm:${r.token}`, r.message)}
                          >
                            {copiedKey === `bm:${r.token}` ? "Copied!" : "Copy Message"}
                          </button>
                          <a
                            className="hp-btn-secondary"
                            style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem", textDecoration: "none" }}
                            href={buildXShareUrl(r.message)}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            X
                          </a>
                          <a
                            className="hp-btn-secondary"
                            style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem", textDecoration: "none" }}
                            href={buildTelegramShareUrl(r.url, r.message)}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            TG
                          </a>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </form>
          )}

          {tab === "email" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-card-box" style={{ marginBottom: 0, display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="hp-row">
                  <strong style={{ fontSize: "0.86rem", display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <Mail size={15} color="var(--honey)" /> Verified Sender Emails (noreply@grexie.com)
                  </strong>
                  {allVerifiedEmails.length > 0 ? (
                    <span className="hp-badge green">
                      {allVerifiedEmails.length} Verified
                    </span>
                  ) : serverVerifiedHashes.length > 0 ? (
                    <span className="hp-badge green">
                      {serverVerifiedHashes.length} Verified on server
                    </span>
                  ) : (
                    <span className="hp-badge">Not linked</span>
                  )}
                </div>

                {sesConfigured === false && (
                  <div className="hp-alert warn" style={{ marginBottom: 0, fontSize: "0.73rem" }}>
                    AWS SES credentials are not configured on this server instance yet; you can still create and share short links via copy/social/TSV.
                  </div>
                )}

                {serverVerifiedHashes.length > allVerifiedEmails.length && (
                  <div className="hp-alert" style={{ marginBottom: 0, fontSize: "0.74rem" }}>
                    <strong>Verified email(s) found on server:</strong> Because Honeypot only stores
                    SHA-256 hashes on the server, enter a previously verified email address below to
                    save it into your Passkey-encrypted vault without sending a new email.
                  </div>
                )}

                {allVerifiedEmails.length > 0 && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {allVerifiedEmails.map((em, idx) => (
                      <div
                        key={em.email}
                        style={{
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: "rgba(0,0,0,0.06)",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            {em.displayName && (
                              <strong style={{ fontSize: "0.8rem" }}>{em.displayName}</strong>
                            )}
                            <span className="hp-mono" style={{ fontSize: "0.78rem" }}>
                              {em.email}
                            </span>
                            {idx === 0 && <span className="hp-badge green">Default</span>}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                          {idx !== 0 && (
                            <button
                              type="button"
                              className="hp-btn-secondary"
                              style={{ width: "auto", padding: "4px 8px", fontSize: "0.7rem" }}
                              onClick={() => void handleMakeDefaultEmail(em.email)}
                              disabled={emailBusy}
                            >
                              Set Default
                            </button>
                          )}
                          <button
                            type="button"
                            className="hp-btn-secondary"
                            style={{
                              width: "auto",
                              padding: "4px 8px",
                              fontSize: "0.7rem",
                              color: "#f87171",
                            }}
                            onClick={() => void handleUnlinkEmail(em.email)}
                            disabled={emailBusy}
                          >
                            Unlink
                          </button>
                        </div>
                      </div>
                    ))}
                    <div className="hp-muted" style={{ fontSize: "0.72rem" }}>
                      Outgoing address requests are sent from{" "}
                      <code>&quot;&lt;Display Name&gt;&quot; &lt;noreply@grexie.com&gt;</code> with{" "}
                      <code>Reply-To</code> set to the verified sender you pick. Only SHA-256 hashes
                      are stored on the server.
                    </div>
                  </div>
                )}

                <form
                  onSubmit={(e) => void handleStartVerifyEmail(e)}
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                    ...(allVerifiedEmails.length > 0
                      ? { paddingTop: 8, borderTop: "1px solid var(--border)" }
                      : {}),
                  }}
                >
                  {allVerifiedEmails.length > 0 && (
                    <div className="hp-label" style={{ marginBottom: 0 }}>
                      Add Another Verified Sender Email (up to 16)
                    </div>
                  )}
                  <input
                    className="hp-input"
                    type="email"
                    placeholder="your.email@domain.com"
                    value={verifyEmailInput}
                    onChange={(e) => setVerifyEmailInput(e.target.value)}
                    required
                  />
                  <input
                    className="hp-input"
                    placeholder="Display name shown in From header (e.g. Grexie Treasury)"
                    value={verifyDisplayName}
                    onChange={(e) => setVerifyDisplayName(e.target.value)}
                  />
                  <button type="submit" className="hp-btn-primary" disabled={emailBusy}>
                    <Mail size={14} />
                    {emailBusy
                      ? "Checking / Sending…"
                      : allVerifiedEmails.length > 0
                        ? "Add & Verify Sender Email"
                        : serverVerifiedHashes.length > 0
                          ? "Link Verified Email / Send New Verification"
                          : "Send Verification Email"}
                  </button>
                  {allVerifiedEmails.length === 0 && serverVerifiedHashes.length > 0 && (
                    <button
                      type="button"
                      className="hp-btn-secondary"
                      onClick={() => void handleUnlinkEmail()}
                      disabled={emailBusy}
                    >
                      Unlink Server Email(s)
                    </button>
                  )}
                </form>

                {verifyStepSent && (
                  <form onSubmit={(e) => void handleConfirmVerifyCode(e)} style={{ display: "flex", gap: 6, marginTop: 4 }}>
                    <input
                      className="hp-input hp-mono"
                      placeholder="6-digit code"
                      value={verifyCodeInput}
                      onChange={(e) => setVerifyCodeInput(e.target.value)}
                      maxLength={6}
                      required
                    />
                    <button
                      type="submit"
                      className="hp-btn-primary"
                      disabled={emailBusy}
                      style={{ width: "auto", flexShrink: 0, whiteSpace: "nowrap", padding: "8px 14px" }}
                    >
                      Confirm Code
                    </button>
                  </form>
                )}
              </div>

              <div className="hp-card-box" style={{ marginBottom: 0 }}>
                <div className="hp-label">Sent Address Requests ({pendingRequests.length})</div>
                {pendingRequests.length === 0 ? (
                  <div className="hp-muted" style={{ fontSize: "0.78rem" }}>
                    No outgoing address requests yet.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 220, overflowY: "auto" }}>
                    {pendingRequests.map((r) => {
                      const url = `https://honeypot.grexie.com/connect/${r.token}`;
                      const isExp = r.status === "pending" && Date.now() > r.expiresAt;
                      const st = isExp ? "expired" : r.status;
                      return (
                        <div key={r.token} style={{ padding: "7px 9px", borderRadius: 7, background: "rgba(0,0,0,0.1)", fontSize: "0.74rem" }}>
                          <div className="hp-row">
                            <strong>{r.contactName}</strong>
                            <span
                              className={`hp-badge ${st === "approved" ? "green" : ""}`}
                              style={st === "rejected" ? { color: "#f87171" } : undefined}
                            >
                              {st}
                            </span>
                          </div>
                          <div className="hp-mono hp-muted" style={{ fontSize: "0.69rem", margin: "2px 0" }}>
                            {url} · expires {new Date(r.expiresAt).toLocaleDateString()}
                          </div>
                          <div className="hp-muted" style={{ fontSize: "0.7rem" }}>
                            {r.items.map(describeAddressRequestItem).join(" · ")}
                          </div>
                          {st === "pending" && (
                            <div style={{ display: "flex", gap: 6, marginTop: 5, flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="hp-btn-secondary"
                                style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem" }}
                                onClick={() => void copyVal(`hist:${r.token}`, url)}
                              >
                                {copiedKey === `hist:${r.token}` ? "Copied!" : "Copy Link"}
                              </button>
                              {r.recipientEmail && activeSender?.email && (
                                <button
                                  type="button"
                                  className="hp-btn-secondary"
                                  style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem" }}
                                  onClick={() => void handleResendEmailForReq(r)}
                                >
                                  Resend Email
                                </button>
                              )}
                              <button
                                type="button"
                                className="hp-btn-secondary"
                                style={{ width: "auto", padding: "3px 7px", fontSize: "0.69rem", color: "#f87171" }}
                                onClick={() => void handleCancelPendingRequest(r.token)}
                              >
                                Cancel
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
