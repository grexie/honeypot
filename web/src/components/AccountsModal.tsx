import React, { useRef, useState } from "react";
import { HDKey } from "@scure/bip32";
import { Check, FileUp, KeyRound, Pencil, Plus, Shield, Trash2, Upload, Users, X } from "lucide-react";
import {
  isValidMnemonic,
  normalizeEvmPrivateKey,
  normalizeMnemonic,
  type DerivedWalletAccount,
} from "../crypto/bip";
import {
  detectFortitudeKeyInputFormat,
  importFortitudeFromKeyInput,
} from "../crypto/fortitude";
import { IosSwitch } from "./IosSwitch";

interface AccountsModalProps {
  accounts: DerivedWalletAccount[];
  activeAccountId: string;
  onSelect: (id: string) => void;
  onCreateAccount: (label: string, customEvmPath?: string) => void;
  onImportEvmKey: (label: string, privateKeyHex: string) => void;
  onImportFortKey: (label: string, keyHex: string) => void;
  onImportSeedWallet: (label: string, mnemonic: string, wordCount: 12 | 24) => void;
  onRenameAccount: (account: DerivedWalletAccount, newLabel: string) => void;
  onDeleteAccount: (account: DerivedWalletAccount) => Promise<void> | void;
  onClose: () => void;
}

type ActionTab = "derive" | "evm-key" | "fort-key" | "seed-wallet";

export const AccountsModal: React.FC<AccountsModalProps> = ({
  accounts,
  activeAccountId,
  onSelect,
  onCreateAccount,
  onImportEvmKey,
  onImportFortKey,
  onImportSeedWallet,
  onRenameAccount,
  onDeleteAccount,
  onClose,
}) => {
  const [actionTab, setActionTab] = useState<ActionTab>("derive");
  const [error, setError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState("");

  // Derive tab
  const [newLabel, setNewLabel] = useState("");
  const [showCustomPath, setShowCustomPath] = useState(false);
  const [customEvmPath, setCustomEvmPath] = useState("");

  // Import EVM key tab
  const [evmLabel, setEvmLabel] = useState("");
  const [evmKeyInput, setEvmKeyInput] = useState("");

  // Import Fortitude key tab
  const [fortLabel, setFortLabel] = useState("");
  const [fortKeyInput, setFortKeyInput] = useState("");
  const fortFileInputRef = useRef<HTMLInputElement | null>(null);

  // Import extra seed phrase wallet tab
  const [seedLabel, setSeedLabel] = useState("");
  const [seedInput, setSeedInput] = useState("");

  const primaryCount = accounts.filter((a) => a.source === "primary24").length;
  const seedCheck = seedInput.trim() ? isValidMnemonic(seedInput) : null;
  const fortDetectedFormat = fortKeyInput.trim() ? detectFortitudeKeyInputFormat(fortKeyInput) : null;

  const canDelete = (acct: DerivedWalletAccount) => {
    if (accounts.length <= 1) return false;
    // Allow deleting any imported key, imported seed wallet, legacy 12w account, or non-first derived account
    if (
      acct.source === "imported-evm" ||
      acct.source === "imported-fort" ||
      acct.source === "imported-seed" ||
      acct.source === "legacy12"
    ) {
      return true;
    }
    return acct.index > 0;
  };

  const handleDerive = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    let validatedPath: string | undefined;
    if (showCustomPath && customEvmPath.trim()) {
      const candidate = customEvmPath.trim();
      try {
        const probe = HDKey.fromMasterSeed(new Uint8Array(32).fill(1));
        const child = probe.derive(candidate);
        if (!child.privateKey) {
          throw new Error("Derivation path does not yield a private key.");
        }
        validatedPath = candidate;
      } catch (err: any) {
        setError(`Invalid BIP-32/44 EVM derivation path "${candidate}": ${err?.message || "check syntax (e.g. m/44'/60'/0'/0/1)"}`);
        return;
      }
    }
    const label = newLabel.trim() || `Account ${primaryCount + 1}`;
    onCreateAccount(label, validatedPath);
    setNewLabel("");
    setCustomEvmPath("");
    setShowCustomPath(false);
  };

  const handleImportEvm = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const normalized = normalizeEvmPrivateKey(evmKeyInput);
      const label = evmLabel.trim() || `Imported EVM #${accounts.filter((a) => a.source === "imported-evm").length + 1}`;
      onImportEvmKey(label, normalized);
      setEvmLabel("");
      setEvmKeyInput("");
    } catch (err: any) {
      setError(err?.message || "Invalid EVM private key.");
    }
  };

  const handleImportFort = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const { account, normalizedKeyHex } = importFortitudeFromKeyInput(fortKeyInput);
      // Zeroize the validation-only temporary key buffers immediately ([HP-09]); App re-hydrates from normalizedKeyHex.
      account.secretKey.fill(0);
      account.viewingDk.fill(0);
      account.spendKey.fill(0);
      const label =
        fortLabel.trim() ||
        `Imported Fortitude #${accounts.filter((a) => a.source === "imported-fort").length + 1}`;
      onImportFortKey(label, normalizedKeyHex);
      setFortLabel("");
      setFortKeyInput("");
    } catch (err: any) {
      setError(err?.message || "Invalid Fortitude private key.");
    }
  };

  const handleLoadFortKeyFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 65_536) {
      setError("Fortitude key or recovery file exceeds 64 KiB.");
      return;
    }
    try {
      const text = await file.text();
      setFortKeyInput(text.trim());
      if (!fortLabel.trim() && text.trim().startsWith("{")) {
        try {
          const parsed = JSON.parse(text);
          if (typeof parsed?.name === "string" && parsed.name.trim()) {
            setFortLabel(parsed.name.trim().slice(0, 80));
          }
        } catch {
          // ignore non-JSON or malformed JSON until submit
        }
      }
    } catch (err: any) {
      setError(err?.message || "Could not read Fortitude key file.");
    }
  };

  const handleImportSeed = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const norm = normalizeMnemonic(seedInput);
    const check = isValidMnemonic(norm);
    if (!check.valid || (check.wordCount !== 12 && check.wordCount !== 24)) {
      setError("Enter a valid 12-word or 24-word BIP-39 seed phrase.");
      return;
    }
    const label =
      seedLabel.trim() ||
      `Imported Seed #${accounts.filter((a) => a.source === "imported-seed").length + 1}`;
    onImportSeedWallet(label, norm, check.wordCount as 12 | 24);
    setSeedLabel("");
    setSeedInput("");
  };

  const startRename = (acct: DerivedWalletAccount) => {
    setError(null);
    setConfirmDeleteId(null);
    setEditingId(acct.id);
    setEditingLabel(acct.label);
  };

  const commitRename = (acct: DerivedWalletAccount) => {
    const trimmed = editingLabel.trim().slice(0, 80);
    if (!trimmed) {
      setError("Account name cannot be empty.");
      return;
    }
    setError(null);
    if (trimmed !== acct.label) {
      onRenameAccount(acct, trimmed);
    }
    setEditingId(null);
    setEditingLabel("");
  };

  const handleConfirmDelete = async (acct: DerivedWalletAccount) => {
    setError(null);
    setDeletingId(acct.id);
    try {
      await onDeleteAccount(acct);
      setConfirmDeleteId(null);
    } catch (err: any) {
      setError(err?.message || "Passkey confirmation cancelled; account was not deleted.");
    } finally {
      setDeletingId(null);
    }
  };

  const badgeForAccount = (acct: DerivedWalletAccount) => {
    switch (acct.source) {
      case "primary24":
        return <span className="hp-badge green">24w BIP-44</span>;
      case "legacy12":
        return <span className="hp-badge">Legacy 12w</span>;
      case "imported-seed":
        return <span className="hp-badge">{acct.wordCount ?? 12}w Seed</span>;
      case "imported-evm":
        return <span className="hp-badge">EVM Key</span>;
      case "imported-fort":
        return <span className="hp-badge purple">FORT Key</span>;
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div className="hp-modal ph-no-capture" data-pii="true" onClick={(e) => e.stopPropagation()}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Users size={18} color="var(--honey)" />
            Accounts &amp; Wallets
          </div>
          <button className="hp-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body">
          <div style={{ display: "flex", flexDirection: "column", gap: 9, marginBottom: 16 }}>
            {accounts.map((acct) => {
              const active = acct.id === activeAccountId;
              const deletable = canDelete(acct);
              const confirming = confirmDeleteId === acct.id;
              const editing = editingId === acct.id;
              const deleting = deletingId === acct.id;
              return (
                <div
                  key={acct.id}
                  onClick={() => {
                    if (confirming || editing || deleting) return;
                    onSelect(acct.id);
                    onClose();
                  }}
                  className="hp-card-box ph-no-capture"
                  data-pii="true"
                  style={{
                    marginBottom: 0,
                    cursor: confirming || editing || deleting ? "default" : "pointer",
                    borderColor: active ? "var(--honey)" : "var(--border)",
                    background: active ? "var(--honey-glow)" : "var(--bg-surface-soft)",
                  }}
                >
                  <div className="hp-row" style={{ marginBottom: 6 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", flex: 1, minWidth: 0 }}>
                      {editing ? (
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            commitRename(acct);
                          }}
                          onClick={(e) => e.stopPropagation()}
                          style={{ display: "flex", alignItems: "center", gap: 6, flex: 1, minWidth: 0 }}
                        >
                          <input
                            className="hp-input"
                            style={{ padding: "4px 8px", fontSize: "0.82rem", flex: 1, minWidth: 0 }}
                            value={editingLabel}
                            maxLength={80}
                            autoFocus
                            onChange={(e) => setEditingLabel(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                setEditingId(null);
                                setEditingLabel("");
                              }
                            }}
                          />
                          <button
                            type="submit"
                            className="hp-pill-btn"
                            style={{ padding: "4px 9px", fontSize: "0.73rem", flexShrink: 0 }}
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            className="hp-pill-btn"
                            style={{ padding: "4px 9px", fontSize: "0.73rem", flexShrink: 0 }}
                            onClick={() => {
                              setEditingId(null);
                              setEditingLabel("");
                            }}
                          >
                            Cancel
                          </button>
                        </form>
                      ) : (
                        <>
                          <strong>{acct.label}</strong>
                          {badgeForAccount(acct)}
                        </>
                      )}
                    </div>
                    <div
                      style={{ display: "flex", alignItems: "center", gap: 6 }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      {active && !editing && <Check size={16} color="var(--honey)" />}
                      {!editing && !confirming && (
                        <button
                          type="button"
                          className="hp-icon-btn"
                          style={{ width: 28, height: 28 }}
                          title={`Rename ${acct.label}`}
                          aria-label={`Rename ${acct.label}`}
                          onClick={() => startRename(acct)}
                        >
                          <Pencil size={13} />
                        </button>
                      )}
                      {deletable && !confirming && !editing && (
                        <button
                          type="button"
                          className="hp-icon-btn"
                          style={{ width: 28, height: 28 }}
                          title={`Delete ${acct.label}`}
                          aria-label={`Delete ${acct.label}`}
                          onClick={() => setConfirmDeleteId(acct.id)}
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                      {confirming && (
                        <>
                          <button
                            type="button"
                            className="hp-btn-danger"
                            style={{ padding: "4px 9px", fontSize: "0.73rem" }}
                            disabled={deleting}
                            onClick={() => void handleConfirmDelete(acct)}
                          >
                            {deleting ? "Verifying…" : "Delete"}
                          </button>
                          <button
                            type="button"
                            className="hp-pill-btn"
                            style={{ padding: "4px 9px", fontSize: "0.73rem" }}
                            disabled={deleting}
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <div style={{ fontSize: "0.73rem", display: "flex", flexDirection: "column", gap: 4 }}>
                    {acct.evmAddress && (
                      <div className="hp-row">
                        <span className="hp-muted">EVM ({acct.evmPath})</span>
                        <span className="hp-mono">
                          {acct.evmAddress.slice(0, 8)}…{acct.evmAddress.slice(-6)}
                        </span>
                      </div>
                    )}
                    {acct.fortitude && (
                      <div className="hp-row">
                        <span
                          style={{
                            color: "var(--fortitude-soft)",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                          }}
                        >
                          <Shield size={11} /> Fortitude ({acct.fortPath})
                        </span>
                        <span className="hp-mono" style={{ color: "var(--fortitude-addr)" }}>
                          {acct.fortitude.address.slice(0, 10)}…{acct.fortitude.address.slice(-6)}
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(4, 1fr)",
              gap: 6,
              marginBottom: 12,
            }}
          >
            {(
              [
                ["derive", "Derive"],
                ["evm-key", "EVM Key"],
                ["fort-key", "FORT Key"],
                ["seed-wallet", "Seed Wallet"],
              ] as [ActionTab, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className="hp-pill-btn"
                style={{
                  justifyContent: "center",
                  padding: "8px 6px",
                  fontSize: "0.75rem",
                  borderColor: actionTab === key ? "var(--honey)" : "var(--border)",
                  background: actionTab === key ? "var(--honey-glow)" : "var(--bg-card)",
                  color: actionTab === key ? "var(--honey-bright)" : "var(--text-muted)",
                }}
                onClick={() => {
                  setError(null);
                  setActionTab(key);
                }}
              >
                {label}
              </button>
            ))}
          </div>

          {error && <div className="hp-alert error">{error}</div>}

          {actionTab === "derive" && (
            <form onSubmit={handleDerive} className="hp-card-box" style={{ marginBottom: 0 }}>
              <div style={{ fontSize: "0.84rem", fontWeight: 700, marginBottom: 10 }}>
                Derive New Account (EVM + Fortitude PQ)
              </div>
              <div className="hp-field">
                <label className="hp-label">Account Name</label>
                <input
                  className="hp-input"
                  placeholder={`Account ${primaryCount + 1}`}
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                />
              </div>

              <div style={{ marginBottom: 12 }}>
                <IosSwitch
                  checked={showCustomPath}
                  onChange={setShowCustomPath}
                  label="Custom EVM BIP-44 path"
                  description={`Default: m/44'/60'/0'/0/${primaryCount}`}
                />
              </div>

              {showCustomPath && (
                <div className="hp-field">
                  <input
                    className="hp-input hp-mono"
                    placeholder={`m/44'/60'/${primaryCount}'/0/0`}
                    value={customEvmPath}
                    onChange={(e) => setCustomEvmPath(e.target.value)}
                  />
                </div>
              )}

              <button className="hp-btn-primary" type="submit">
                <Plus size={17} />
                Create Account #{primaryCount + 1}
              </button>
            </form>
          )}

          {actionTab === "evm-key" && (
            <form onSubmit={handleImportEvm} className="hp-card-box" style={{ marginBottom: 0 }}>
              <div style={{ fontSize: "0.84rem", fontWeight: 700, marginBottom: 10 }}>
                Import Existing EVM Private Key
              </div>
              <div className="hp-field">
                <label className="hp-label">Account Name</label>
                <input
                  className="hp-input"
                  placeholder="e.g. Trading Hot Key"
                  value={evmLabel}
                  onChange={(e) => setEvmLabel(e.target.value)}
                />
              </div>
              <div className="hp-field">
                <label className="hp-label">EVM Private Key (0x… / 64 hex chars)</label>
                <input
                  type="password"
                  className="hp-input hp-mono"
                  placeholder="0x..."
                  value={evmKeyInput}
                  onChange={(e) => setEvmKeyInput(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <button className="hp-btn-primary" type="submit" disabled={!evmKeyInput.trim()}>
                <KeyRound size={16} />
                Import EVM Key
              </button>
            </form>
          )}

          {actionTab === "fort-key" && (
            <form onSubmit={handleImportFort} className="hp-card-box" style={{ marginBottom: 0 }}>
              <div style={{ fontSize: "0.84rem", fontWeight: 700, marginBottom: 10 }}>
                Import Existing Fortitude Private Key
              </div>
              <div className="hp-field">
                <label className="hp-label">Account Name</label>
                <input
                  className="hp-input"
                  placeholder="e.g. Vault Treasury / Validator Key"
                  value={fortLabel}
                  onChange={(e) => setFortLabel(e.target.value)}
                />
              </div>
              <div className="hp-field">
                <div className="hp-row" style={{ marginBottom: 6, alignItems: "center" }}>
                  <label className="hp-label" style={{ marginBottom: 0 }}>
                    Vault Key Token (fortk1:…), Recovery JSON, or 32-Byte Seed Hex
                  </label>
                  <button
                    type="button"
                    className="hp-pill-btn"
                    style={{ padding: "4px 10px", fontSize: "0.72rem", flexShrink: 0 }}
                    onClick={() => fortFileInputRef.current?.click()}
                  >
                    <FileUp size={12} />
                    Load File
                  </button>
                  <input
                    ref={fortFileInputRef}
                    type="file"
                    accept="application/json,.json,.txt"
                    className="ph-no-capture"
                    data-pii="true"
                    style={{ display: "none" }}
                    onChange={(e) => void handleLoadFortKeyFile(e)}
                  />
                </div>
                <textarea
                  className="hp-textarea hp-mono"
                  rows={3}
                  placeholder="Paste fortk1:... token from Vault, Vault/fort-crypto JSON, or 64-char hex seed..."
                  value={fortKeyInput}
                  onChange={(e) => setFortKeyInput(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                />
                {fortDetectedFormat && (
                  <div style={{ marginTop: 6 }}>
                    <span
                      className={
                        fortDetectedFormat.includes("unsupported")
                          ? "hp-badge red"
                          : "hp-badge green"
                      }
                    >
                      {fortDetectedFormat}
                    </span>
                  </div>
                )}
              </div>
              <button className="hp-btn-primary" type="submit" disabled={!fortKeyInput.trim()}>
                <Shield size={16} />
                Import Fortitude Key
              </button>
            </form>
          )}

          {actionTab === "seed-wallet" && (
            <form onSubmit={handleImportSeed} className="hp-card-box" style={{ marginBottom: 0 }}>
              <div style={{ fontSize: "0.84rem", fontWeight: 700, marginBottom: 10 }}>
                Import Another Seed Phrase Wallet (12 or 24 Words)
              </div>
              <div className="hp-field">
                <label className="hp-label">Wallet Name</label>
                <input
                  className="hp-input"
                  placeholder="e.g. MetaMask Backup Wallet"
                  value={seedLabel}
                  onChange={(e) => setSeedLabel(e.target.value)}
                />
              </div>
              <div className="hp-field">
                <label className="hp-label">BIP-39 Seed Phrase</label>
                <textarea
                  className="hp-textarea hp-mono"
                  rows={3}
                  placeholder="word1 word2 word3 ... (12 or 24 words)"
                  value={seedInput}
                  onChange={(e) => setSeedInput(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                />
                {seedCheck && (
                  <div style={{ marginTop: 6 }}>
                    {seedCheck.valid ? (
                      <span className="hp-badge green">
                        Valid {seedCheck.wordCount}-word BIP-39 seed (EVM + Fortitude)
                      </span>
                    ) : (
                      <span className="hp-badge red">
                        {seedCheck.wordCount} words (checksum not valid yet)
                      </span>
                    )}
                  </div>
                )}
              </div>
              <button className="hp-btn-primary" type="submit" disabled={!seedCheck?.valid}>
                <Upload size={16} />
                Import Seed Wallet
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
