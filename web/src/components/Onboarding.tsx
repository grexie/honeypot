import React, { useState } from "react";
import {
  Cloud,
  Fingerprint,
  KeyRound,
  Lock,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Sun,
  Upload,
} from "lucide-react";
import { IosSwitch } from "./IosSwitch";
import { useTheme } from "../services/theme";
import {
  bytesToHex,
  computeSeedFingerprint,
  generate24WordMnemonic,
  isValidMnemonic,
  normalizeMnemonic,
  upgrade12WordTo24Word,
} from "../crypto/bip";
import {
  authenticateWithPasskey,
  createPasskeyWithPrf,
  DEFAULT_ARGON2_PARAMS,
  decryptVaultWithPrf,
  deriveCloudAuth,
  derivePassphraseCloudAuth,
  encryptVaultWithPassphrase,
  encryptVaultWithPrf,
  isWebAuthnSupported,
  MIN_NEW_PASSPHRASE_LEN,
  toBase64Url,
  unlockAndUpgradePassphraseVault,
  type EncryptedVaultEnvelope,
  type VaultPayload,
} from "../crypto/passkey";
import {
  fetchEncryptedVaultFromCloud,
  loadLocalVaultRecord,
  loadLocalVaultRecordForCredential,
  pushEncryptedVaultToCloud,
  reconcileVaultRecords,
  type StoredVaultRecord,
} from "../services/vaultApi";
import { mergeVaultPayloads } from "../services/vaultMerge";

export interface UnlockedSession {
  vaultId: string;
  credentialId?: string;
  prfSecret?: Uint8Array;
  passphrase?: string;
  passphraseSaltB64?: string;
  passphraseScheme?: EncryptedVaultEnvelope["scheme"];
  passphraseKdfParams?: EncryptedVaultEnvelope["kdfParams"];
  /** Set when a legacy passphrase (<12 chars) unlocked a vault; triggers non-dismissible upgrade modal (`WALLET-005`). */
  requiresPassphraseStrengthUpgrade?: boolean;
  /** Retained until cloud accepts the upgraded Argon2id authHash if the initial upgrade push failed offline. */
  pendingLegacyAuthToken?: string;
  authToken: string;
  authHash: string;
  payload: VaultPayload;
  cloudSynced: boolean;
  /** Last known cloud/local revision `updatedAt` matching `payload` for optimistic CAS & stale-tab detection. */
  serverUpdatedAt?: number;
  /** Set when another tab or device wrote a newer encrypted vault and this resumed tab needs Passkey unlock to decrypt it. */
  remoteUpdateAvailable?: boolean;
}

import type { PendingTag40Request } from "../services/tag40Request";

interface OnboardingProps {
  onUnlocked: (session: UnlockedSession) => void;
  pendingWcUri?: string | null;
  pendingTag40Request?: PendingTag40Request | null;
  pendingConnectToken?: string | null;
  pendingBatchId?: string | null;
  pendingVerifyEmailToken?: string | null;
  staleSyncNotice?: string | null;
}

type Mode = "home" | "restore" | "passphrase-fallback";

export const Onboarding: React.FC<OnboardingProps> = ({
  onUnlocked,
  pendingWcUri,
  pendingTag40Request,
  pendingConnectToken,
  pendingBatchId,
  pendingVerifyEmailToken,
  staleSyncNotice,
}) => {
  const localRec = loadLocalVaultRecord();
  const theme = useTheme();
  const [mode, setMode] = useState<Mode>("home");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Human-friendly Passkey name saved ONLY in the device's passkey manager (never sent to server)
  const [passkeyName, setPasskeyName] = useState("");

  // Restore from 24-word or 12-word seed phrase
  const [seedInput, setSeedInput] = useState("");
  const [upgrade12OnImport, setUpgrade12OnImport] = useState(true);

  // Optional software passphrase fallback ONLY if authenticator lacks WebAuthn PRF
  const [fallbackAction, setFallbackAction] = useState<"create" | "unlock" | "restore">("create");
  const [fallbackPassphrase, setFallbackPassphrase] = useState("");
  const [pendingSeedForFallback, setPendingSeedForFallback] = useState<string | null>(null);
  const [pendingLegacy12ForFallback, setPendingLegacy12ForFallback] = useState<string | null>(null);
  const [overwriteConfirmed, setOverwriteConfirmed] = useState(false);

  const buildInitialVault = (
    mnemonic: string,
    wordCount: 12 | 24,
    legacy12?: string
  ): VaultPayload => {
    const now = Date.now();
    const accounts: VaultPayload["accounts"] = [
      { index: 0, label: "Account 1", source: wordCount === 24 ? "primary24" : "legacy12" },
    ];
    const legacyMnemonics: VaultPayload["legacyMnemonics"] = [];
    if (legacy12) {
      const legacyId = `leg_${now}`;
      legacyMnemonics.push({
        id: legacyId,
        label: "Imported 12-Word Legacy Seed",
        mnemonic: legacy12,
        importedAt: now,
        upgradedTo24At: now,
        accountIndices: [0],
      });
      accounts.push({
        index: 0,
        label: "Legacy 12w #1 (Sweepable)",
        source: "legacy12",
        legacyId,
      });
    }
    return {
      version: 1,
      createdAt: now,
      updatedAt: now,
      mnemonic,
      wordCount,
      legacyMnemonics,
      accounts,
      activeAccountId: `${accounts[0].source}:0`,
      activeChainKey: "eth-mainnet",
      showTestnets: true,
      customTokens: [],
      customNetworks: [],
      activity: [],
    };
  };

  async function finalizeCreateWithPrf(
    credentialId: string,
    prfSecret: Uint8Array,
    payload: VaultPayload
  ) {
    const vaultId = `hp_${credentialId.slice(0, 24)}`;
    const seedFingerprint = computeSeedFingerprint(payload.mnemonic);
    const { authToken, authHash } = await deriveCloudAuth(prfSecret);
    const envelope = await encryptVaultWithPrf(payload, prfSecret, { vaultId });
    setStatus("Backing up encrypted vault to cloud...");
    const sync = await pushEncryptedVaultToCloud({
      vaultId,
      credentialId,
      seedFingerprint,
      authHash,
      authToken,
      envelope,
      updatedAt: payload.updatedAt,
    });
    onUnlocked({
      vaultId,
      credentialId,
      prfSecret,
      authToken,
      authHash,
      payload,
      cloudSynced: sync.synced,
      serverUpdatedAt: sync.synced ? payload.updatedAt : 0,
    });
  }

  async function obtainPrfForNewPasskey(label: string): Promise<{
    credentialId: string;
    prfSecret: Uint8Array | null;
  }> {
    setStatus("Tap your Passkey (Face ID, Touch ID, or Security Key)...");
    const reg = await createPasskeyWithPrf(label);
    if (reg.prfSecret) {
      return { credentialId: reg.credentialId, prfSecret: reg.prfSecret };
    }
    if (reg.prfSupported) {
      setStatus("Confirm Passkey once more to derive WebAuthn PRF key...");
      const auth = await authenticateWithPasskey(reg.credentialId);
      return { credentialId: reg.credentialId, prfSecret: auth.prfSecret };
    }
    return { credentialId: reg.credentialId, prfSecret: null };
  }

  /** 1-Click Passkey Wallet Initialisation (generates fresh 24-word seed, encrypts with PRF, backs up to solid:db) */
  const handleCreateWithPasskey = async () => {
    setError(null);
    if (localRec && !overwriteConfirmed) {
      setError(
        "A local encrypted vault already exists on this browser. Confirm the overwrite checkbox below before creating a brand-new wallet."
      );
      return;
    }
    setBusy(true);
    try {
      const mnemonic24 = generate24WordMnemonic();
      if (!isWebAuthnSupported()) {
        setPendingSeedForFallback(mnemonic24);
        setFallbackAction("create");
        setMode("passphrase-fallback");
        return;
      }
      const { credentialId, prfSecret } = await obtainPrfForNewPasskey(
        passkeyName.trim() || "Honeypot Wallet"
      );
      if (!prfSecret) {
        setPendingSeedForFallback(mnemonic24);
        setFallbackAction("create");
        setMode("passphrase-fallback");
        setError(
          "Your authenticator created a passkey but did not return WebAuthn PRF bytes. Set a local encryption passphrase to protect your 24-word vault."
        );
        return;
      }
      const payload = buildInitialVault(mnemonic24, 24);
      await finalizeCreateWithPrf(credentialId, prfSecret, payload);
    } catch (e: any) {
      setError(e?.message || "Failed to initialize Honeypot with Passkey.");
    } finally {
      setBusy(false);
      setStatus(null);
    }
  };

  /** Unlock existing wallet using Passkey + WebAuthn PRF (fetches from solid:db if new browser/device!) */
  const handleUnlockWithPasskey = async () => {
    setError(null);
    setBusy(true);
    try {
      if (localRec?.envelope?.scheme?.startsWith("passphrase-") && !isWebAuthnSupported()) {
        setFallbackAction("unlock");
        setMode("passphrase-fallback");
        return;
      }
      setStatus("Choose your Honeypot Passkey identity...");
      // Omit allowCredentials so the OS/browser passkey picker lets the user
      // select between all discoverable Honeypot passkey identities on this device.
      const auth = await authenticateWithPasskey();
      if (!auth.prfSecret) {
        throw new Error(
          "Authenticator did not return WebAuthn PRF output. You can restore from your 24-word seed phrase."
        );
      }

      const { authToken, authHash } = await deriveCloudAuth(auth.prfSecret);
      setStatus("Fetching encrypted cloud vault...");
      const cloudRec: StoredVaultRecord | null = await fetchEncryptedVaultFromCloud({
        credentialId: auth.credentialId,
        authToken,
      });
      const localForCred = loadLocalVaultRecordForCredential(auth.credentialId);
      const { record: rec, needsCloudPush } = reconcileVaultRecords(
        cloudRec,
        localForCred,
        auth.credentialId
      );
      if (!rec) {
        throw new Error(
          "No Honeypot cloud vault found for this Passkey. Create a new Honeypot or restore from your 24-word seed phrase."
        );
      }

      setStatus("Decrypting vault locally with AES-256-GCM...");
      let payload = await decryptVaultWithPrf(rec.envelope, auth.prfSecret);
      let cloudSynced = !needsCloudPush;
      let serverUpdatedAt = cloudRec?.updatedAt ?? rec.updatedAt ?? payload.updatedAt ?? 0;
      if (needsCloudPush) {
        if (cloudRec && localForCred && cloudRec.vaultId === localForCred.vaultId) {
          // Never blindly clobber cloud with a diverging local cache — merge BOTH non-destructively!
          try {
            const cloudPayload = await decryptVaultWithPrf(cloudRec.envelope, auth.prfSecret);
            payload = mergeVaultPayloads(null, cloudPayload, payload);
          } catch {
            // If cloud envelope can't be decrypted with this key, keep local payload
          }
        }
        setStatus("Syncing newer local vault changes to cloud...");
        const nextTs = Math.max(
          Date.now(),
          (rec.updatedAt || 0) + 1,
          (cloudRec?.updatedAt || 0) + 1,
          (payload.updatedAt || 0) + 1
        );
        payload = { ...payload, updatedAt: nextTs };
        const envelope = await encryptVaultWithPrf(payload, auth.prfSecret, { vaultId: rec.vaultId });
        const seedFingerprint = computeSeedFingerprint(payload.mnemonic);
        const pushed = await pushEncryptedVaultToCloud({
          vaultId: rec.vaultId,
          credentialId: auth.credentialId,
          seedFingerprint,
          authHash,
          authToken,
          envelope,
          updatedAt: nextTs,
          ...(cloudRec?.updatedAt ? { expectedUpdatedAt: cloudRec.updatedAt } : {}),
        });
        cloudSynced = pushed.synced;
        if (pushed.synced) serverUpdatedAt = nextTs;
      }
      onUnlocked({
        vaultId: rec.vaultId,
        credentialId: auth.credentialId,
        prfSecret: auth.prfSecret,
        authToken,
        authHash,
        payload,
        cloudSynced,
        serverUpdatedAt,
      });
    } catch (e: any) {
      setError(e?.message || "Passkey unlock failed.");
    } finally {
      setBusy(false);
      setStatus(null);
    }
  };

  /** Restore from 24-word or 12-word seed phrase (with optional automatic 12 -> 24-word upgrade) and re-bind a fresh Passkey */
  const handleRestoreSeed = async () => {
    setError(null);
    if (localRec && !overwriteConfirmed) {
      setError(
        "A local encrypted vault already exists on this browser. Confirm the overwrite checkbox below before replacing it with a restored seed."
      );
      return;
    }
    const norm = normalizeMnemonic(seedInput);
    const check = isValidMnemonic(norm);
    if (!check.valid) {
      setError(
        `Invalid BIP-39 seed phrase (${check.wordCount} words detected; expected a valid 12-word or 24-word phrase).`
      );
      return;
    }

    let finalMnemonic = norm;
    let finalWordCount: 12 | 24 = check.wordCount as 12 | 24;
    let legacy12: string | undefined;

    if (check.wordCount === 12 && upgrade12OnImport) {
      const upgraded = upgrade12WordTo24Word(norm, "fresh-entropy");
      finalMnemonic = upgraded.mnemonic24;
      finalWordCount = 24;
      legacy12 = norm;
    }

    setBusy(true);
    try {
      if (!isWebAuthnSupported()) {
        setPendingSeedForFallback(finalMnemonic);
        setPendingLegacy12ForFallback(legacy12 ?? null);
        setFallbackAction("restore");
        setMode("passphrase-fallback");
        return;
      }
      const { credentialId, prfSecret } = await obtainPrfForNewPasskey(
        passkeyName.trim() || "Honeypot Wallet"
      );
      if (!prfSecret) {
        setPendingSeedForFallback(finalMnemonic);
        setPendingLegacy12ForFallback(legacy12 ?? null);
        setFallbackAction("restore");
        setMode("passphrase-fallback");
        setError("Authenticator did not expose WebAuthn PRF. Set a backup passphrase to encrypt your vault.");
        return;
      }
      const payload = buildInitialVault(finalMnemonic, finalWordCount, legacy12);
      await finalizeCreateWithPrf(credentialId, prfSecret, payload);
    } catch (e: any) {
      setError(e?.message || "Failed to restore seed phrase.");
    } finally {
      setBusy(false);
      setStatus(null);
    }
  };

  /** Passphrase fallback handler (only when device lacks WebAuthn PRF) */
  const handlePassphraseSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const minLen = fallbackAction === "unlock" ? 8 : MIN_NEW_PASSPHRASE_LEN;
    if (fallbackPassphrase.length < minLen) {
      setError(`Passphrase must be at least ${minLen} characters.`);
      return;
    }
    setBusy(true);
    try {
      if (fallbackAction === "unlock") {
        if (!localRec) throw new Error("No local encrypted vault found.");
        const legacyScheme = localRec.envelope.scheme;
        const legacyKdfParams = localRec.envelope.kdfParams;
        const { authToken: legacyAuthToken, authHash: legacyAuthHash } =
          await derivePassphraseCloudAuth(
            fallbackPassphrase,
            localRec.envelope.saltB64,
            legacyScheme,
            legacyKdfParams
          );
        const cloudRec = await fetchEncryptedVaultFromCloud({
          vaultId: localRec.vaultId,
          authToken: legacyAuthToken,
        });
        const { record: chosen, needsCloudPush } = reconcileVaultRecords(cloudRec, localRec);
        const activeRec = chosen ?? localRec;

        // Unconditionally upgrade ANY legacy PBKDF2 vault (including 8..=11 char passphrases!) to
        // memory-hard Argon2id (t=2, 19 MiB) BEFORE syncing back to cloud (`Grok WALLET-005`).
        if (activeRec.envelope.scheme !== "passphrase-argon2id-hkdf-aes256gcm") {
          setStatus("Upgrading vault encryption to Argon2id (memory-hard KDF)...");
        }
        const upgraded = await unlockAndUpgradePassphraseVault(
          activeRec.envelope,
          fallbackPassphrase
        );
        let finalPayload = upgraded.payload;
        let cloudSynced = !needsCloudPush;
        let serverUpdatedAt = cloudRec?.updatedAt ?? activeRec.updatedAt ?? finalPayload.updatedAt ?? 0;

        if (upgraded.upgradedFromLegacyKdf || needsCloudPush) {
          if (needsCloudPush && cloudRec && localRec && cloudRec.vaultId === localRec.vaultId) {
            try {
              const cloudUpgraded = await unlockAndUpgradePassphraseVault(
                cloudRec.envelope,
                fallbackPassphrase
              );
              finalPayload = mergeVaultPayloads(null, cloudUpgraded.payload, finalPayload);
            } catch {
              // Keep local payload if cloud cannot be decrypted with current passphrase
            }
          }
          const nextTs = Math.max(
            Date.now(),
            (activeRec.updatedAt || 0) + 1,
            (cloudRec?.updatedAt || 0) + 1,
            (finalPayload.updatedAt || 0) + 1
          );
          finalPayload = { ...finalPayload, updatedAt: nextTs };
          const envelopeToPush = await encryptVaultWithPassphrase(
            finalPayload,
            fallbackPassphrase,
            upgraded.saltB64,
            {
              scheme: "passphrase-argon2id-hkdf-aes256gcm",
              kdfParams: upgraded.kdfParams,
              enforceMinLength: false,
              vaultId: activeRec.vaultId,
            }
          );
          const pushed = await pushEncryptedVaultToCloud({
            vaultId: activeRec.vaultId,
            seedFingerprint: computeSeedFingerprint(finalPayload.mnemonic),
            authHash: upgraded.authHash,
            authToken: upgraded.authToken,
            ...(upgraded.previousAuthToken
              ? { previousAuthToken: upgraded.previousAuthToken }
              : {}),
            envelope: envelopeToPush,
            updatedAt: nextTs,
            ...(cloudRec?.updatedAt ? { expectedUpdatedAt: cloudRec.updatedAt } : {}),
          });
          cloudSynced = pushed.synced;
          if (pushed.synced) serverUpdatedAt = nextTs;
        }
        onUnlocked({
          vaultId: activeRec.vaultId,
          passphrase: fallbackPassphrase,
          passphraseSaltB64: upgraded.saltB64,
          passphraseScheme: upgraded.scheme,
          passphraseKdfParams: upgraded.kdfParams,
          requiresPassphraseStrengthUpgrade: upgraded.requiresPassphraseStrengthUpgrade,
          ...(!cloudSynced && upgraded.previousAuthToken
            ? { pendingLegacyAuthToken: upgraded.previousAuthToken }
            : {}),
          authToken: upgraded.authToken,
          authHash: upgraded.authHash,
          payload: finalPayload,
          cloudSynced,
          serverUpdatedAt,
        });
        return;
      }

      const mnemonic = pendingSeedForFallback ?? generate24WordMnemonic();
      const wc = mnemonic.split(" ").length === 12 ? 12 : 24;
      const payload = buildInitialVault(mnemonic, wc, pendingLegacy12ForFallback ?? undefined);
      const seedFingerprint = computeSeedFingerprint(mnemonic);
      // Random CSPRNG vaultId — never derived from deterministic seedFingerprint (`WALLET-010`)
      const vaultRand = new Uint8Array(12);
      crypto.getRandomValues(vaultRand);
      const vaultId = `hp_pp_${bytesToHex(vaultRand)}`;
      const salt = new Uint8Array(16);
      crypto.getRandomValues(salt);
      const saltB64 = toBase64Url(salt);
      const kdfParams = { ...DEFAULT_ARGON2_PARAMS };
      const scheme: EncryptedVaultEnvelope["scheme"] = "passphrase-argon2id-hkdf-aes256gcm";
      const { authToken, authHash } = await derivePassphraseCloudAuth(
        fallbackPassphrase,
        saltB64,
        scheme,
        kdfParams
      );
      const envelope = await encryptVaultWithPassphrase(payload, fallbackPassphrase, saltB64, {
        scheme,
        kdfParams,
        enforceMinLength: true,
      });
      const sync = await pushEncryptedVaultToCloud({
        vaultId,
        seedFingerprint,
        authHash,
        authToken,
        envelope,
        updatedAt: payload.updatedAt,
      });
      onUnlocked({
        vaultId,
        passphrase: fallbackPassphrase,
        passphraseSaltB64: saltB64,
        passphraseScheme: scheme,
        passphraseKdfParams: kdfParams,
        authToken,
        authHash,
        payload,
        cloudSynced: sync.synced,
        serverUpdatedAt: sync.synced ? payload.updatedAt : 0,
      });
    } catch (err: any) {
      setError(err?.message || "Decryption failed. Check your passphrase.");
    } finally {
      setBusy(false);
    }
  };

  const detected = seedInput.trim() ? isValidMnemonic(seedInput) : null;

  return (
    <div className="hp-shell">
      <header className="hp-site-header">
        <div className="hp-site-header-inner">
          <div className="hp-header-left">
            <a className="hp-brand" href="/">
              <img src="/logo.png" alt="Honeypot" />
              <span className="hp-brand-name">Honeypot</span>
            </a>
            <nav className="hp-site-nav" aria-label="Fortitude ecosystem">
              <a href="https://fortitude.grexie.com/">Fortitude</a>
              <a href="https://fortscan.grexie.com/">Explorer</a>
              <a href="https://grants.fortitude.grexie.com/">Grants</a>
              <a href="https://vesting.fortitude.grexie.com/">Vesting</a>
            </nav>
          </div>
          <div className="hp-header-actions">
            <button
              type="button"
              className="hp-theme-btn"
              onClick={theme.toggle}
              title={theme.title}
              aria-label={theme.title}
            >
              {theme.resolved === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          </div>
        </div>
      </header>

      <main className="hp-main">
      <div className="hp-wallet-card hp-onboard ph-no-capture" data-pii="true">
        <img src="/logo.png" alt="Honeypot logo" className="hp-onboard-logo" />
        <h1>Honeypot Wallet</h1>
        <p className="tagline">Self-custodial passkey wallet for Fortitude and EVM networks.</p>

        {pendingWcUri && (
          <div className="hp-alert">
            <strong>WalletConnect Request Waiting:</strong> Unlock or initialize your Honeypot
            to review and confirm the dApp connection in this tab.
          </div>
        )}

        {pendingTag40Request && (
          <div className="hp-alert">
            <strong>Contract Tag40 Request Waiting:</strong> Unlock your Honeypot to review and
            approve sharing your contract-scoped <code>ft1…</code> tag40
            {pendingTag40Request.label ? ` (${pendingTag40Request.label})` : ""}.
          </div>
        )}

        {pendingConnectToken && (
          <div className="hp-alert">
            <strong>Address Request Link Ready:</strong> Unlock your Honeypot to review the
            requested address(es) and choose which ones to share end-to-end encrypted.
          </div>
        )}

        {pendingBatchId && (
          <div className="hp-alert">
            <strong>Bulk Address Requests Waiting:</strong> Unlock your Honeypot to review and
            approve generating the staged <code>/connect</code> request links with your Passkey.
          </div>
        )}

        {pendingVerifyEmailToken && (
          <div className="hp-alert">
            <strong>Email Verification Ready:</strong> Unlock your Honeypot with your Passkey to
            confirm and save your verified email address inside your encrypted vault.
          </div>
        )}

        {staleSyncNotice && (
          <div className="hp-alert">
            <strong>Newer Vault Data Available:</strong> {staleSyncNotice}
          </div>
        )}

        {error && <div className="hp-alert error">{error}</div>}
        {status && <div className="hp-alert">{status}</div>}

        {mode === "home" && (
          <>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {localRec && (
                <button
                  className="hp-btn-primary"
                  onClick={handleUnlockWithPasskey}
                  disabled={busy}
                >
                  <Fingerprint size={19} />
                  {busy ? "Unlocking..." : "Unlock with Passkey"}
                </button>
              )}

              <div className="hp-field" style={{ textAlign: "left", marginBottom: 4, marginTop: localRec ? 6 : 0 }}>
                <label className="hp-label">Passkey Name (optional, saved on device only)</label>
                <input
                  className="hp-input"
                  placeholder="e.g. Personal, Work, or Main Vault"
                  value={passkeyName}
                  onChange={(e) => setPasskeyName(e.target.value)}
                  maxLength={64}
                  autoComplete="off"
                />
              </div>

              {localRec && (
                <label
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 8,
                    textAlign: "left",
                    fontSize: "0.75rem",
                    padding: "8px 10px",
                    borderRadius: 8,
                    background: "rgba(245, 166, 35, 0.08)",
                    border: "1px solid rgba(245, 166, 35, 0.3)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={overwriteConfirmed}
                    onChange={(e) => setOverwriteConfirmed(e.target.checked)}
                    style={{ marginTop: 2 }}
                  />
                  <span>
                    A local vault is already cached on this browser. Confirm I have backed up its
                    seed phrase before creating or restoring a different vault.
                  </span>
                </label>
              )}

              <button
                className={localRec ? "hp-btn-secondary" : "hp-btn-primary"}
                onClick={handleCreateWithPasskey}
                disabled={busy || (Boolean(localRec) && !overwriteConfirmed)}
              >
                <Sparkles size={18} />
                {busy && !localRec ? "Creating Passkey Vault..." : "Create Wallet with Passkey"}
              </button>

              {!localRec && (
                <button
                  className="hp-btn-secondary"
                  onClick={handleUnlockWithPasskey}
                  disabled={busy}
                >
                  <Cloud size={17} />
                  Sign In with Existing Passkey
                </button>
              )}

              <button
                className="hp-btn-secondary"
                onClick={() => {
                  setError(null);
                  setMode("restore");
                }}
                disabled={busy}
              >
                <Upload size={17} />
                Restore / Import 24-Word or 12-Word Seed
              </button>
            </div>

            <div
              className="hp-card-box"
              style={{ marginTop: 20, fontSize: "0.79rem", color: "var(--text-muted)" }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <ShieldCheck size={15} color="var(--honey)" />
                <strong style={{ color: "var(--text)" }}>Zero-Knowledge WebAuthn PRF Vault</strong>
              </div>
              Your 24-word BIP-39 seed phrase is generated locally, encrypted with your hardware
              Passkey&apos;s WebAuthn PRF key (AES-256-GCM), and backed up encrypted to the cloud.
              Passkey names stay strictly on your device. Lose your passkey? Restore anytime with
              your 24-word phrase.
            </div>
          </>
        )}

        {mode === "restore" && (
          <div style={{ textAlign: "left" }}>
            <div className="hp-field">
              <label className="hp-label">Enter 24-word or 12-word BIP-39 seed phrase</label>
              <textarea
                className="hp-textarea hp-mono"
                rows={4}
                placeholder="word1 word2 word3 ... (12 or 24 words separated by spaces)"
                value={seedInput}
                onChange={(e) => setSeedInput(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
              {detected && (
                <div style={{ marginTop: 6, fontSize: "0.78rem" }}>
                  {detected.valid ? (
                    <span className="hp-badge green">
                      Valid {detected.wordCount}-word BIP-39 mnemonic
                    </span>
                  ) : (
                    <span className="hp-badge red">
                      {detected.wordCount} words (checksum not yet valid)
                    </span>
                  )}
                </div>
              )}
            </div>

            {detected?.valid && detected.wordCount === 12 && (
              <div className="hp-card-box">
                <IosSwitch
                  checked={upgrade12OnImport}
                  onChange={setUpgrade12OnImport}
                  align="start"
                  label={
                    <strong style={{ color: "var(--honey-bright)" }}>
                      Upgrade to a 256-bit 24-word seed phrase
                    </strong>
                  }
                  description="Creates a new 24-word primary seed while keeping your imported 12-word accounts accessible inside the vault so you can sweep funds seamlessly."
                />
              </div>
            )}

            <div className="hp-field">
              <label className="hp-label">Passkey Name (optional, saved on device only)</label>
              <input
                className="hp-input"
                placeholder="e.g. Personal, Work, or Main Vault"
                value={passkeyName}
                onChange={(e) => setPasskeyName(e.target.value)}
                maxLength={64}
                autoComplete="off"
              />
            </div>

            {localRec && (
              <label
                style={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 8,
                  fontSize: "0.75rem",
                  marginBottom: 10,
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "rgba(245, 166, 35, 0.08)",
                  border: "1px solid rgba(245, 166, 35, 0.3)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={overwriteConfirmed}
                  onChange={(e) => setOverwriteConfirmed(e.target.checked)}
                  style={{ marginTop: 2 }}
                />
                <span>
                  I confirm I have backed up my existing local vault&apos;s seed phrase and want to
                  replace it with this restored wallet.
                </span>
              </label>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
              <button
                className="hp-btn-primary"
                onClick={handleRestoreSeed}
                disabled={busy || !detected?.valid || (Boolean(localRec) && !overwriteConfirmed)}
              >
                <KeyRound size={17} />
                {busy ? "Binding New Passkey..." : "Restore & Bind New Passkey"}
              </button>
              <button
                className="hp-btn-secondary"
                onClick={() => {
                  setError(null);
                  setMode("home");
                }}
              >
                Back
              </button>
            </div>
          </div>
        )}

        {mode === "passphrase-fallback" && (
          <form onSubmit={handlePassphraseSubmit} style={{ textAlign: "left" }}>
            <div className="hp-field">
              <label className="hp-label">
                <Lock size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                {fallbackAction === "unlock"
                  ? "Enter Vault Passphrase"
                  : `Set Fallback Encryption Passphrase (min ${MIN_NEW_PASSPHRASE_LEN} chars, Argon2id)`}
              </label>
              <input
                type="password"
                className="hp-input"
                placeholder="Strong vault passphrase"
                value={fallbackPassphrase}
                onChange={(e) => setFallbackPassphrase(e.target.value)}
                autoFocus
              />
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
              <button className="hp-btn-primary" type="submit" disabled={busy}>
                <RefreshCw size={16} />
                {busy ? "Encrypting..." : fallbackAction === "unlock" ? "Unlock Vault" : "Encrypt & Open Honeypot"}
              </button>
              <button
                type="button"
                className="hp-btn-secondary"
                onClick={() => {
                  setError(null);
                  setMode("home");
                }}
              >
                Back
              </button>
            </div>
          </form>
        )}
      </div>
      </main>

      <footer className="hp-footer">
        <div className="hp-footer-inner">
          <span>Honeypot Wallet by Grexie</span>
          <div className="hp-footer-links">
            <a href="https://fortitude.grexie.com/">Fortitude</a>
            <a href="https://fortscan.grexie.com/">Explorer</a>
            <a href="https://grants.fortitude.grexie.com/">Grants</a>
            <a href="https://vesting.fortitude.grexie.com/">Vesting</a>
            <a href="https://bounty.fortitude.grexie.com/">Security Bounties</a>
            <a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer">Support</a>
            <a href="/dapp" target="_blank" rel="noopener noreferrer">WalletConnect Tester</a>
          </div>
        </div>
      </footer>
    </div>
  );
};
