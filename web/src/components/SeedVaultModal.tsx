import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  Check,
  Cloud,
  Copy,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import {
  deriveAccountAt,
  exportFortitudeKeyTokenFromMnemonic,
  isValidMnemonic,
  normalizeMnemonic,
  upgrade12WordTo24Word,
  type DerivedWalletAccount,
} from "../crypto/bip";
import { formatTokenBalance, parseTokenAmount, signEvmTransaction } from "../crypto/evm";
import {
  DEFAULT_EVM_FEE_CAPS,
  formatGwei,
  formatNativeWei,
  getEffectiveEvmFeeCap,
  parseAndValidateFeeCapOverride,
  setActiveEvmFeeCapOverrides,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";
import {
  FORT_SHIELDED_TRANSFER_FEE,
  buildFortShieldedTransfer,
  ensureFortZkReady,
  getFortShieldedAddressString,
} from "../crypto/fortitude";
import {
  createRevealPassphraseVerifier,
  encryptExportBundleWithPassword,
  MIN_NEW_PASSPHRASE_LEN,
  verifyRevealPassphrase,
  type VaultPayload,
} from "../crypto/passkey";
import {
  deleteMcpProfileAndTokens,
  listMcpTokens,
  revokeMcpTokens,
  type McpTokenInfo,
} from "../services/vaultApi";
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  fetchFortConsistentMerklePaths,
  getEvmNativeBalance,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  submitFortitudeTx,
  type EvmTxParamsResult,
} from "../services/rpc";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface SeedVaultModalProps {
  payload: VaultPayload;
  cloudSynced: boolean;
  remoteUpdateAvailable?: boolean;
  vaultId?: string;
  authToken?: string;
  activeNetwork: NetworkConfig;
  activeAccount: DerivedWalletAccount;
  primaryAccount: DerivedWalletAccount;
  sessionPassphrase?: string;
  credentialId?: string;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onUpdatePayload: (next: VaultPayload | ((prev: VaultPayload) => VaultPayload)) => Promise<void>;
  onSyncCloudVault?: () => Promise<void>;
  onRebindPasskey: (passkeyName?: string) => Promise<void>;
  onClose: () => void;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const te = new TextEncoder();
  const ab = te.encode(a);
  const bb = te.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

export const SeedVaultModal: React.FC<SeedVaultModalProps> = ({
  payload,
  cloudSynced,
  remoteUpdateAvailable = false,
  vaultId,
  authToken,
  activeNetwork,
  activeAccount,
  primaryAccount,
  sessionPassphrase,
  credentialId,
  onAuthorizeAction,
  onUpdatePayload,
  onSyncCloudVault,
  onRebindPasskey,
  onClose,
}) => {
  const [tab, setTab] = useState<"seed" | "export" | "upgrade12" | "cloud">("seed");
  const [mcpTokens, setMcpTokens] = useState<McpTokenInfo[]>([]);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const [passPrompt, setPassPrompt] = useState<"reveal" | "copy" | null>(null);
  const [passInput, setPassInput] = useState("");
  const [passConfirm, setPassConfirm] = useState("");
  const [passBusy, setPassBusy] = useState(false);

  // Password-protected private key export state
  const [exportAuthPass, setExportAuthPass] = useState("");
  const [exportAuthConfirm, setExportAuthConfirm] = useState("");
  const [exportUnlocked, setExportUnlocked] = useState<{
    fortk1?: string;
    evmPrivateKey?: string;
  } | null>(null);
  const [exportEncryptPass, setExportEncryptPass] = useState("");
  const [exportEncryptConfirm, setExportEncryptConfirm] = useState("");
  const [encryptedExportJson, setEncryptedExportJson] = useState<string | null>(null);
  const [exportCopiedKind, setExportCopiedKind] = useState<string | null>(null);

  // 12-word import / convert / upgrade state (never pre-populate plaintext mnemonic before passphrase verification)
  const [import12, setImport12] = useState("");
  const [upgradeMode, setUpgradeMode] = useState<"fresh-entropy" | "entropy-extend">(
    "fresh-entropy"
  );
  const [preview24, setPreview24] = useState<string | null>(null);
  const [upgradePassInput, setUpgradePassInput] = useState("");
  const [upgradeConfirmChecked, setUpgradeConfirmChecked] = useState(false);
  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // H2 / P1-5: Pre-sign EVM sweep fee preview keyed by legacy mnemonic id
  const [sweepPreviews, setSweepPreviews] = useState<
    Record<
      string,
      {
        loading: boolean;
        error?: string;
        balanceWei?: bigint;
        params?: EvmTxParamsResult;
        netSweepWei?: bigint;
        fetchedAtMs?: number;
      }
    >
  >({});

  // H2 / P1-5: Single-chain EVM Fee Cap Override settings state (gated by warning + Passkey)
  const supportedFeeCapChains = useMemo(() => Object.values(DEFAULT_EVM_FEE_CAPS), []);
  const [feeCapChainId, setFeeCapChainId] = useState<number>(
    activeNetwork.kind === "evm" && DEFAULT_EVM_FEE_CAPS[activeNetwork.chainId]
      ? activeNetwork.chainId
      : 1
  );
  const [feeCapMaxGwei, setFeeCapMaxGwei] = useState("");
  const [feeCapPriorityGwei, setFeeCapPriorityGwei] = useState("");
  const [feeCapMaxTotalNative, setFeeCapMaxTotalNative] = useState("");
  const [feeCapOverrideAck, setFeeCapOverrideAck] = useState(false);

  useEffect(() => {
    const { cap } = getEffectiveEvmFeeCap(feeCapChainId, payload.evmFeeCapOverrides, true);
    if (!cap) return;
    setFeeCapMaxGwei((Number(cap.maxFeePerGasWei) / 1e9).toString());
    setFeeCapPriorityGwei((Number(cap.maxPriorityFeePerGasWei) / 1e9).toString());
    setFeeCapMaxTotalNative(formatTokenBalance(cap.maxTotalFeeWei, 18, 6));
    setFeeCapOverrideAck(false);
  }, [feeCapChainId, payload.evmFeeCapOverrides]);

  const refreshEvmSweepPreview = async (legId: string, legacyMnemonic: string) => {
    if (activeNetwork.kind !== "evm" || !primaryAccount.evmAddress) return;
    setSweepPreviews((prev) => ({ ...prev, [legId]: { loading: true } }));
    let legacyAcct: DerivedWalletAccount | null = null;
    try {
      legacyAcct = deriveAccountAt(legacyMnemonic, 0, { source: "legacy12" });
      if (!legacyAcct.evmAddress) {
        throw new Error("Legacy 12-word account has no EVM address.");
      }
      const bal = await getEvmNativeBalance(activeNetwork, legacyAcct.evmAddress);
      const params = await getEvmTxParams(
        activeNetwork,
        legacyAcct.evmAddress,
        { to: primaryAccount.evmAddress, value: 1n },
        { txType: "sweep", throwOnCapExceeded: false, allowRevertFallback: true }
      );
      const netSweepWei = bal > params.maxFeeWei ? bal - params.maxFeeWei : 0n;
      setSweepPreviews((prev) => ({
        ...prev,
        [legId]: {
          loading: false,
          balanceWei: bal,
          params,
          netSweepWei,
          fetchedAtMs: Date.now(),
        },
      }));
    } catch (e: any) {
      setSweepPreviews((prev) => ({
        ...prev,
        [legId]: {
          loading: false,
          error: e?.message || "Failed to preview sweep fee.",
        },
      }));
    } finally {
      if (legacyAcct?.fortitude) {
        legacyAcct.fortitude.secretKey.fill(0);
        legacyAcct.fortitude.viewingDk.fill(0);
        legacyAcct.fortitude.spendKey.fill(0);
      }
    }
  };

  useEffect(() => {
    if (tab !== "upgrade12" || activeNetwork.kind !== "evm" || !primaryAccount.evmAddress) return;
    for (const leg of payload.legacyMnemonics) {
      void refreshEvmSweepPreview(leg.id, leg.mnemonic);
    }
  }, [tab, activeNetwork.key, primaryAccount.evmAddress, payload.legacyMnemonics]);

  // Derive public addresses for archived legacy 12w seeds once in memo and immediately zeroize secret buffers ([HP-09]).
  const legacyDisplayAddrs = useMemo(() => {
    const map = new Map<string, { evmAddress?: string; fortAddress?: string }>();
    for (const leg of payload.legacyMnemonics) {
      try {
        const derived = deriveAccountAt(leg.mnemonic, 0, { source: "legacy12" });
        map.set(leg.id, {
          evmAddress: derived.evmAddress,
          fortAddress: derived.fortitude?.address,
        });
        if (derived.fortitude) {
          derived.fortitude.secretKey.fill(0);
          derived.fortitude.viewingDk.fill(0);
          derived.fortitude.spendKey.fill(0);
        }
      } catch {
        map.set(leg.id, {});
      }
    }
    return map;
  }, [payload.legacyMnemonics]);

  const words = payload.mnemonic.split(" ");
  const check12 = import12.trim() ? isValidMnemonic(import12) : null;

  const hasExistingPassphrase = Boolean(payload.revealPassphrase || sessionPassphrase);

  useEffect(() => {
    if (tab !== "cloud" || !vaultId || !authToken) return;
    let cancelled = false;
    setMcpLoading(true);
    listMcpTokens({ vaultId, authToken })
      .then((list) => {
        if (!cancelled) setMcpTokens(list);
      })
      .finally(() => {
        if (!cancelled) setMcpLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tab, vaultId, authToken]);

  const clearPassPrompt = () => {
    setPassPrompt(null);
    setPassInput("");
    setPassConfirm("");
  };

  const handleClose = () => {
    setRevealed(false);
    setExportUnlocked(null);
    setEncryptedExportJson(null);
    setExportAuthPass("");
    setExportAuthConfirm("");
    setExportEncryptPass("");
    setExportEncryptConfirm("");
    clearPassPrompt();
    onClose();
  };

  const handleSwitchTab = (next: "seed" | "export" | "upgrade12" | "cloud") => {
    setTab(next);
    setError(null);
    setMessage(null);
    if (next !== "seed") {
      setRevealed(false);
      clearPassPrompt();
    }
    if (next !== "export") {
      setExportUnlocked(null);
      setEncryptedExportJson(null);
    }
  };

  const resolveActiveAccountSecrets = (): { fortk1?: string; evmPrivateKey?: string } => {
    const out: { fortk1?: string; evmPrivateKey?: string } = {};
    if (activeAccount.evmPrivateKeyHex) {
      out.evmPrivateKey = activeAccount.evmPrivateKeyHex;
    }
    if (activeAccount.source === "imported-fort" && activeAccount.walletId) {
      const imp = (payload.importedKeys ?? []).find((k) => k.id === activeAccount.walletId);
      if (imp?.privateKeyHex) out.fortk1 = imp.privateKeyHex;
    } else if (activeAccount.source === "primary24") {
      out.fortk1 = exportFortitudeKeyTokenFromMnemonic(payload.mnemonic, activeAccount.index);
    } else if (activeAccount.source === "legacy12") {
      const leg = activeAccount.walletId
        ? payload.legacyMnemonics.find((l) => l.id === activeAccount.walletId)
        : null;
      const mn = leg?.mnemonic ?? payload.mnemonic;
      out.fortk1 = exportFortitudeKeyTokenFromMnemonic(mn, activeAccount.index);
    } else if (activeAccount.source === "imported-seed" && activeAccount.walletId) {
      const impW = (payload.importedWallets ?? []).find((w) => w.id === activeAccount.walletId);
      if (impW?.mnemonic) {
        out.fortk1 = exportFortitudeKeyTokenFromMnemonic(impW.mnemonic, activeAccount.index);
      }
    }
    return out;
  };

  const handleUnlockPrivateKeyExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setPassBusy(true);
    try {
      if (hasExistingPassphrase) {
        const ok = payload.revealPassphrase
          ? await verifyRevealPassphrase(exportAuthPass, payload.revealPassphrase)
          : sessionPassphrase
            ? constantTimeStringEqual(exportAuthPass, sessionPassphrase)
            : false;
        if (!ok) {
          setError("Incorrect vault password.");
          return;
        }
        if (credentialId) {
          await onAuthorizeAction(`Export private key for "${activeAccount.label}"`);
        }
      } else {
        if (exportAuthPass.length < MIN_NEW_PASSPHRASE_LEN) {
          setError(`Password must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
          return;
        }
        if (exportAuthPass !== exportAuthConfirm) {
          setError("Passwords do not match.");
          return;
        }
        if (credentialId) {
          await onAuthorizeAction(`Set vault password & export "${activeAccount.label}"`);
        }
        const verifier = await createRevealPassphraseVerifier(exportAuthPass);
        await onUpdatePayload({ ...payload, revealPassphrase: verifier });
      }
      const secrets = resolveActiveAccountSecrets();
      setExportUnlocked(secrets);
      setExportAuthPass("");
      setExportAuthConfirm("");
      setMessage(`Private key unlocked for "${activeAccount.label}".`);
    } catch (err: any) {
      setError(err?.message || "Private key export verification failed.");
    } finally {
      setPassBusy(false);
    }
  };

  const handleBuildEncryptedExport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!exportUnlocked) return;
    setError(null);
    if (exportEncryptPass.length < MIN_NEW_PASSPHRASE_LEN) {
      setError(`Encryption password must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
      return;
    }
    if (exportEncryptPass !== exportEncryptConfirm) {
      setError("Encryption passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const jsonStr = await encryptExportBundleWithPassword(
        {
          label: activeAccount.label,
          source: activeAccount.source,
          fortitudeAddress: activeAccount.fortitude?.address,
          evmAddress: activeAccount.evmAddress,
          fortk1: exportUnlocked.fortk1,
          evmPrivateKey: exportUnlocked.evmPrivateKey,
        },
        exportEncryptPass
      );
      setEncryptedExportJson(jsonStr);
      setExportEncryptPass("");
      setExportEncryptConfirm("");
      setMessage("Created Argon2id (t=2, 19 MiB) + AES-256-GCM (AAD-bound) password-encrypted keystore bundle.");
    } catch (err: any) {
      setError(err?.message || "Failed to encrypt key bundle.");
    } finally {
      setBusy(false);
    }
  };

  const copySecretTemporarily = async (kind: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setExportCopiedKind(kind);
    setTimeout(() => setExportCopiedKind(null), 2200);
    setTimeout(() => {
      void navigator.clipboard
        .readText()
        .then((cur) => {
          if (cur === value) return navigator.clipboard.writeText("");
        })
        .catch(() => {
          // Best-effort clear when readText() permission is denied (`WALLET-017`)
          void navigator.clipboard.writeText("").catch(() => {});
        });
    }, 45_000);
  };

  const downloadEncryptedKeystore = () => {
    if (!encryptedExportJson) return;
    const blob = new Blob([encryptedExportJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const slug = activeAccount.label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "account";
    a.href = url;
    a.download = `honeypot-key-${slug}.encrypted.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const performCopySeed = async () => {
    const copiedPhrase = payload.mnemonic;
    await navigator.clipboard.writeText(copiedPhrase);
    setCopied(true);
    setTimeout(() => setCopied(false), 2200);
    // Auto-clear clipboard after 45 seconds to limit exposure
    setTimeout(() => {
      void navigator.clipboard
        .readText()
        .then((cur) => {
          if (cur === copiedPhrase) {
            return navigator.clipboard.writeText("");
          }
        })
        .catch(() => {
          void navigator.clipboard.writeText("").catch(() => {});
        });
    }, 45_000);
  };

  const handleRevealClick = () => {
    setError(null);
    setMessage(null);
    if (revealed) {
      setRevealed(false);
      clearPassPrompt();
      return;
    }
    setPassInput("");
    setPassConfirm("");
    setPassPrompt("reveal");
  };

  const copySeed = async () => {
    setError(null);
    setMessage(null);
    if (!revealed) {
      setPassInput("");
      setPassConfirm("");
      setPassPrompt("copy");
      return;
    }
    await performCopySeed();
  };

  const handlePassphraseSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passPrompt) return;
    setError(null);
    setMessage(null);
    setPassBusy(true);
    try {
      const action = passPrompt;
      if (hasExistingPassphrase) {
        const ok = payload.revealPassphrase
          ? await verifyRevealPassphrase(passInput, payload.revealPassphrase)
          : sessionPassphrase
            ? constantTimeStringEqual(passInput, sessionPassphrase)
            : false;
        if (!ok) {
          setError("Incorrect passphrase.");
          return;
        }
        if (credentialId) {
          await onAuthorizeAction("Reveal seed phrase");
        }
      } else {
        if (passInput.length < MIN_NEW_PASSPHRASE_LEN) {
          setError(`Passphrase must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`);
          return;
        }
        if (passInput !== passConfirm) {
          setError("Passphrases do not match.");
          return;
        }
        if (credentialId) {
          await onAuthorizeAction("Set seed reveal passphrase");
        }
        const verifier = await createRevealPassphraseVerifier(passInput);
        await onUpdatePayload({
          ...payload,
          revealPassphrase: verifier,
        });
        setMessage("Seed reveal passphrase saved to your encrypted vault.");
      }
      clearPassPrompt();
      setRevealed(true);
      if (action === "copy") {
        await performCopySeed();
      }
    } catch (err: any) {
      setError(err?.message || "Passphrase verification failed.");
    } finally {
      setPassBusy(false);
    }
  };

  const handlePreviewUpgrade = () => {
    setError(null);
    setMessage(null);
    try {
      const res = upgrade12WordTo24Word(import12, upgradeMode);
      setPreview24(res.mnemonic24);
    } catch (e: any) {
      setError(e?.message || "Enter a valid 12-word BIP-39 phrase first.");
    }
  };

  const handleApplyUpgradeTo24 = async () => {
    if (!preview24) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      // Require explicit user confirmation + Passkey or passphrase re-authentication before replacing primary seed ([HP-07]).
      if (payload.wordCount === 24 && !upgradeConfirmChecked) {
        throw new Error(
          "Confirm that you understand your existing 24-word primary seed will be archived under Imported Wallets before proceeding."
        );
      }
      if (credentialId) {
        await onAuthorizeAction("Replace primary seed phrase");
      } else if (hasExistingPassphrase) {
        const ok = payload.revealPassphrase
          ? await verifyRevealPassphrase(upgradePassInput, payload.revealPassphrase)
          : sessionPassphrase
            ? constantTimeStringEqual(upgradePassInput, sessionPassphrase)
            : false;
        if (!ok) {
          throw new Error("Enter your vault passphrase to confirm replacing the primary seed.");
        }
      } else {
        await onAuthorizeAction("Replace primary seed phrase");
      }

      const norm12 = normalizeMnemonic(import12);
      const existingPrimaryNorm = normalizeMnemonic(payload.mnemonic);
      const now = Date.now();
      const legacyId = `leg_${now}`;
      const alreadyHasLegacy = payload.legacyMnemonics.some(
        (l) => normalizeMnemonic(l.mnemonic) === norm12
      );
      const nextLegacy = alreadyHasLegacy
        ? payload.legacyMnemonics
        : [
            ...payload.legacyMnemonics,
            {
              id: legacyId,
              label: `Imported 12-Word Seed (${new Date(now).toLocaleDateString()})`,
              mnemonic: norm12,
              importedAt: now,
              upgradedTo24At: now,
              accountIndices: [0],
            },
          ];

      // ALWAYS archive existing primary seed into importedWallets before overwriting payload.mnemonic ([HP-07]).
      const prevImported = payload.importedWallets ?? [];
      const alreadyArchivedPrimary =
        existingPrimaryNorm === norm12 ||
        prevImported.some((w) => normalizeMnemonic(w.mnemonic) === existingPrimaryNorm) ||
        nextLegacy.some((l) => normalizeMnemonic(l.mnemonic) === existingPrimaryNorm);
      const prevPrimaryIndices = Array.from(
        new Set(
          payload.accounts
            .filter((a) => a.source === (payload.wordCount === 24 ? "primary24" : "legacy12") && !a.legacyId)
            .map((a) => a.index)
        )
      );
      const nextImportedWallets = alreadyArchivedPrimary
        ? prevImported
        : [
            ...prevImported,
            {
              id: `arch_primary_${now}`,
              label: `Previous Primary ${payload.wordCount}w Seed (${new Date(now).toLocaleDateString()})`,
              mnemonic: payload.mnemonic,
              wordCount: payload.wordCount,
              importedAt: now,
              accountIndices: prevPrimaryIndices.length > 0 ? prevPrimaryIndices : [0],
            },
          ];

      const primaryAccounts = payload.accounts.filter((a) => a.source === "primary24");
      const nextAccounts: VaultPayload["accounts"] =
        primaryAccounts.length > 0
          ? [...payload.accounts]
          : [{ index: 0, label: "Account 1 (24w)", source: "primary24" }];

      if (!alreadyHasLegacy) {
        nextAccounts.push({
          index: 0,
          label: `Legacy 12w #${nextLegacy.length} (Sweepable)`,
          source: "legacy12",
          legacyId,
        });
      }

      await onUpdatePayload({
        ...payload,
        mnemonic: preview24,
        wordCount: 24,
        legacyMnemonics: nextLegacy,
        importedWallets: nextImportedWallets,
        accounts: nextAccounts,
        activeAccountId: "primary24:0",
        updatedAt: now,
      });

      setPreview24(null);
      setImport12("");
      setUpgradePassInput("");
      setUpgradeConfirmChecked(false);
      setTab("seed");
      setRevealed(false);
      setMessage(
        "Upgraded to a 256-bit 24-word master seed and re-encrypted your cloud backup! Your previous primary seed was safely archived under Imported Wallets (Accounts), and your 12-word account remains sweepable."
      );
    } catch (e: any) {
      setError(e?.message || "Failed to upgrade seed phrase.");
    } finally {
      setBusy(false);
    }
  };

  /** 1-Click sweep native funds from an archived 12-word account into the upgraded 24-word primary account */
  const handleSweepLegacy = async (legId: string, legacyMnemonic: string) => {
    setError(null);
    setMessage(null);
    const evmPreview = activeNetwork.kind === "evm" ? sweepPreviews[legId] : undefined;
    if (activeNetwork.kind === "evm") {
      if (!evmPreview || evmPreview.loading || !evmPreview.params) {
        setError("Wait for the EVM sweep fee preview before sweeping.");
        return;
      }
      if (!evmPreview.params.feeCheck.ok) {
        setError(`Blocked by EVM fee policy: ${evmPreview.params.feeCheck.violations.join(" ")}`);
        return;
      }
      if ((evmPreview.balanceWei ?? 0n) <= evmPreview.params.maxFeeWei) {
        setError(
          `Legacy 12w balance on ${activeNetwork.shortName} is zero or below max network fee.`
        );
        return;
      }
    }
    const confirmedAtMs = Date.now();
    const confirmedMaxFeeWei = evmPreview?.params?.maxFeeWei ?? 0n;
    const confirmedOverrideAllowed = evmPreview?.params?.feeCheck.overrideUsed ?? false;

    setBusy(true);
    let legacyAcct: DerivedWalletAccount | null = null;
    try {
      await onAuthorizeAction("Sweep legacy 12-word wallet");
      legacyAcct = deriveAccountAt(legacyMnemonic, 0, { source: "legacy12" });
      if (activeNetwork.kind === "fortitude") {
        if (!legacyAcct.fortitude || !primaryAccount.fortitude) {
          throw new Error("Primary account has no Fortitude account to sweep into.");
        }
        await ensureFortZkReady();
        const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
          getFortitudeUnspentNotes(activeNetwork, legacyAcct.fortitude),
          getFortitudeStatus(activeNetwork),
          getFortitudeFinalityLatest(activeNetwork),
        ]);
        const identity = resolveLiveFortitudeIdentity(status, finality);
        if (!identity.ok) {
          throw new Error(identity.error);
        }
        if (identity.chainId !== activeNetwork.chainId) {
          throw new Error(
            `Fortitude RPC chain_id (${identity.chainId}) does not match active network (${activeNetwork.chainId}).`
          );
        }
        if (activeNetwork.genesisHash) {
          const pinned = normalizeGenesisHash(activeNetwork.genesisHash);
          if (!pinned || pinned !== identity.genesisHash) {
            throw new Error(
              "Fortitude RPC genesis_hash does not match Honeypot's pinned network genesis."
            );
          }
        }
        const fee = FORT_SHIELDED_TRANSFER_FEE;
        const spendable = notes.slice(0, 2);
        const totalIn = spendable.reduce((acc, n) => acc + n.value, 0n);
        if (spendable.length === 0 || totalIn <= fee) {
          throw new Error(
            "No spendable shielded FORT notes (> 0.00000005 FORT) found on this legacy 12-word account."
          );
        }
        const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
          activeNetwork,
          spendable,
          finality,
          commitments,
          commitmentsByEpoch
        );
        const recipientStr = await getFortShieldedAddressString(primaryAccount.fortitude);
        const sendVal = totalIn - fee;
        const env = buildFortShieldedTransfer({
          account: legacyAcct.fortitude,
          spends,
          recipientStr,
          amount: sendVal,
          anchorRoot,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
        });
        const res = await submitFortitudeTx(activeNetwork, env);
        setMessage(
          `Swept ${formatTokenBalance(sendVal, 18)} shielded FORT (PQ ZK-STARK) to your 24-word account! Tx: ${res.tx_hash}`
        );
      } else {
        if (!legacyAcct.evmAddress || !legacyAcct.evmPrivateKeyHex || !primaryAccount.evmAddress) {
          throw new Error("Primary account has no EVM address to sweep into.");
        }
        const bal = await getEvmNativeBalance(activeNetwork, legacyAcct.evmAddress);
        const params = await getEvmTxParams(
          activeNetwork,
          legacyAcct.evmAddress,
          { to: primaryAccount.evmAddress, value: 1n },
          { txType: "sweep" }
        );
        if (params.maxFeeWei > confirmedMaxFeeWei) {
          void refreshEvmSweepPreview(legId, legacyMnemonic);
          throw new Error(
            `Sweep network fee increased from ${formatNativeWei(confirmedMaxFeeWei, activeNetwork.symbol)} to ${formatNativeWei(params.maxFeeWei, activeNetwork.symbol)}. Review the updated fee and confirm again.`
          );
        }
        const maxGasCost = params.maxFeeWei;
        if (bal <= maxGasCost) {
          throw new Error(
            `Legacy 12w balance on ${activeNetwork.shortName} (${formatTokenBalance(bal, 18)} ${activeNetwork.symbol}) is zero or below gas cost.`
          );
        }
        const sendVal = bal - maxGasCost;
        const feeConfirmation: EvmFeeConfirmation = {
          confirmedMaxFeeWei,
          chainId: activeNetwork.chainId,
          confirmedAtMs,
          txType: "sweep",
          overrideAllowed: confirmedOverrideAllowed || params.feeCheck.overrideUsed,
        };
        const signed = await signEvmTransaction(
          legacyAcct.evmPrivateKeyHex,
          {
            chainId: activeNetwork.chainId,
            to: primaryAccount.evmAddress,
            value: sendVal,
            nonce: params.nonce,
            gas: params.gas,
            ...(params.feeType === "eip1559"
              ? {
                  maxFeePerGas: params.maxFeePerGas,
                  maxPriorityFeePerGas: params.maxPriorityFeePerGas,
                }
              : { gasPrice: params.gasPrice ?? params.maxFeePerGas }),
            l1DataFeeWei: params.l1DataFeeWei,
          },
          feeConfirmation
        );
        const txHash = await broadcastEvmRawTx(activeNetwork, signed);
        setMessage(
          `Swept ${formatTokenBalance(sendVal, 18)} ${activeNetwork.symbol} on ${activeNetwork.shortName} to your 24-word account! Tx: ${txHash}`
        );
      }
    } catch (e: any) {
      setError(e?.message || "Sweep failed.");
    } finally {
      if (legacyAcct?.fortitude) {
        legacyAcct.fortitude.secretKey.fill(0);
        legacyAcct.fortitude.viewingDk.fill(0);
        legacyAcct.fortitude.spendKey.fill(0);
      }
      setBusy(false);
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={handleClose}>
      <div className="hp-modal ph-no-capture" data-pii="true" onClick={(e) => e.stopPropagation()}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <KeyRound size={18} color="#f5a623" />
            Seed Phrase &amp; PRF Cloud Vault
          </div>
          <button className="hp-icon-btn" onClick={handleClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr 1fr", borderBottom: "1px solid var(--border)" }}>
          <button
            className={`hp-tab ${tab === "seed" ? "active" : ""}`}
            onClick={() => handleSwitchTab("seed")}
          >
            {payload.wordCount}w Seed
          </button>
          <button
            className={`hp-tab ${tab === "export" ? "active" : ""}`}
            onClick={() => handleSwitchTab("export")}
          >
            Export Key
          </button>
          <button
            className={`hp-tab ${tab === "upgrade12" ? "active" : ""}`}
            onClick={() => handleSwitchTab("upgrade12")}
          >
            12w → 24w
          </button>
          <button
            className={`hp-tab ${tab === "cloud" ? "active" : ""}`}
            onClick={() => handleSwitchTab("cloud")}
          >
            Passkey
          </button>
        </div>

        <div className="hp-modal-body">
          {error && <div className="hp-alert error">{error}</div>}
          {message && <div className="hp-alert success">{message}</div>}

          {tab === "seed" && (
            <>
              <div className="hp-alert">
                <strong>Keep your {payload.wordCount}-word recovery phrase offline &amp; private.</strong>{" "}
                If you ever lose your Passkey, this phrase restores every EVM and post-quantum
                Fortitude account in your Honeypot.
              </div>

              <div className="hp-row" style={{ marginBottom: 8 }}>
                <span className="hp-badge green">
                  <ShieldCheck size={12} /> {payload.wordCount === 24 ? "256-bit" : "128-bit"} BIP-39
                </span>
                <button
                  className="hp-pill-btn"
                  style={{ fontSize: "0.76rem", padding: "5px 10px" }}
                  onClick={handleRevealClick}
                >
                  {revealed ? <EyeOff size={14} /> : <Eye size={14} />}
                  {revealed ? "Hide Words" : "Reveal Words"}
                </button>
              </div>

              {passPrompt && !revealed && (
                <form className="hp-card-box" onSubmit={handlePassphraseSubmit} style={{ marginBottom: 10 }}>
                  <div style={{ fontWeight: 650, fontSize: "0.84rem", marginBottom: 6 }}>
                    {hasExistingPassphrase
                      ? passPrompt === "copy"
                        ? "Enter passphrase to copy seed phrase"
                        : "Enter passphrase to reveal seed words"
                      : `Set a passphrase to protect your seed phrase (min ${MIN_NEW_PASSPHRASE_LEN} characters)`}
                  </div>
                  {!hasExistingPassphrase && credentialId && (
                    <div className="hp-muted" style={{ fontSize: "0.73rem", marginBottom: 8 }}>
                      You will also confirm with your Passkey before saving this reveal passphrase.
                    </div>
                  )}
                  <input
                    className="hp-input"
                    type="password"
                    autoFocus
                    placeholder={
                      hasExistingPassphrase
                        ? "Vault reveal passphrase"
                        : `New passphrase (min ${MIN_NEW_PASSPHRASE_LEN} chars)`
                    }
                    value={passInput}
                    onChange={(e) => setPassInput(e.target.value)}
                    autoComplete={hasExistingPassphrase ? "current-password" : "new-password"}
                    style={{ marginBottom: hasExistingPassphrase ? 8 : 6 }}
                  />
                  {!hasExistingPassphrase && (
                    <input
                      className="hp-input"
                      type="password"
                      placeholder="Confirm passphrase"
                      value={passConfirm}
                      onChange={(e) => setPassConfirm(e.target.value)}
                      autoComplete="new-password"
                      style={{ marginBottom: 8 }}
                    />
                  )}
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <button
                      className="hp-btn-primary"
                      type="submit"
                      disabled={passBusy}
                      style={{ flex: "1 1 auto", width: "auto", padding: "9px 14px", whiteSpace: "nowrap" }}
                    >
                      {passBusy
                        ? "Verifying..."
                        : hasExistingPassphrase
                          ? passPrompt === "copy"
                            ? "Verify & Copy"
                            : "Verify & Reveal"
                          : "Save & Reveal"}
                    </button>
                    <button
                      className="hp-btn-secondary"
                      type="button"
                      disabled={passBusy}
                      onClick={clearPassPrompt}
                      style={{ flex: "0 0 auto", width: "auto", padding: "9px 14px", whiteSpace: "nowrap" }}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}

              <div className={`hp-seed-grid ${revealed ? "" : "hp-seed-blurred"}`} aria-hidden={!revealed}>
                {words.map((w, idx) => (
                  <div key={idx} className="hp-seed-word">
                    <span className="num">{idx + 1}.</span>
                    <span>{revealed ? w : "••••••"}</span>
                  </div>
                ))}
              </div>

              <button className="hp-btn-primary" onClick={copySeed} style={{ marginTop: 8 }}>
                {copied ? <Check size={17} /> : <Copy size={17} />}
                {copied
                  ? `Copied ${payload.wordCount}-Word Seed Phrase!`
                  : `Copy ${payload.wordCount}-Word Seed Phrase to Clipboard`}
              </button>
            </>
          )}

          {tab === "export" && (
            <>
              <div className="hp-alert">
                <strong>Export Private Key for {activeAccount.label}.</strong> Requires password
                {credentialId ? " and Passkey" : ""} verification. Supports both Honeypot/Vault
                <code> fortk1:</code> tokens, EVM hex keys, and password-encrypted AES-256-GCM
                keystore backups.
              </div>

              <div className="hp-card-box" style={{ marginBottom: 10 }}>
                <div style={{ fontWeight: 650, fontSize: "0.86rem" }}>{activeAccount.label}</div>
                {activeAccount.fortitude && (
                  <div className="hp-muted hp-mono" style={{ fontSize: "0.72rem", marginTop: 4, wordBreak: "break-all" }}>
                    Fortitude: {activeAccount.fortitude.address}
                  </div>
                )}
                {activeAccount.evmAddress && (
                  <div className="hp-muted hp-mono" style={{ fontSize: "0.72rem", marginTop: 2, wordBreak: "break-all" }}>
                    EVM: {activeAccount.evmAddress}
                  </div>
                )}
              </div>

              {!exportUnlocked ? (
                <form className="hp-card-box" onSubmit={handleUnlockPrivateKeyExport}>
                  <div style={{ fontWeight: 650, fontSize: "0.84rem", marginBottom: 6 }}>
                    {hasExistingPassphrase
                      ? "Enter vault password to unlock private key export"
                      : `Set a vault password (min ${MIN_NEW_PASSPHRASE_LEN} characters) to protect key export`}
                  </div>
                  <input
                    className="hp-input"
                    type="password"
                    placeholder={
                      hasExistingPassphrase
                        ? "Vault password"
                        : `New vault password (min ${MIN_NEW_PASSPHRASE_LEN} chars)`
                    }
                    value={exportAuthPass}
                    onChange={(e) => setExportAuthPass(e.target.value)}
                    autoComplete={hasExistingPassphrase ? "current-password" : "new-password"}
                    style={{ marginBottom: hasExistingPassphrase ? 8 : 6 }}
                  />
                  {!hasExistingPassphrase && (
                    <input
                      className="hp-input"
                      type="password"
                      placeholder="Confirm password"
                      value={exportAuthConfirm}
                      onChange={(e) => setExportAuthConfirm(e.target.value)}
                      autoComplete="new-password"
                      style={{ marginBottom: 8 }}
                    />
                  )}
                  <button
                    className="hp-btn-primary"
                    type="submit"
                    disabled={passBusy}
                    style={{ whiteSpace: "nowrap" }}
                  >
                    <Lock size={15} />
                    {passBusy ? "Verifying..." : "Verify Password & Unlock Export"}
                  </button>
                </form>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {/* Option 1: Password-Encrypted AES-256-GCM Keystore File */}
                  <form className="hp-card-box" onSubmit={handleBuildEncryptedExport}>
                    <div style={{ fontWeight: 650, fontSize: "0.84rem", marginBottom: 4 }}>
                      1. Password-Encrypted Backup (Recommended)
                    </div>
                    <div className="hp-muted" style={{ fontSize: "0.74rem", marginBottom: 8 }}>
                      Encrypts this account&apos;s private key(s) with Argon2id (19 MiB) +
                      AES-256-GCM (AAD-bound) using an export password.
                    </div>
                    <input
                      className="hp-input"
                      type="password"
                      placeholder={`Export encryption password (min ${MIN_NEW_PASSPHRASE_LEN} chars)`}
                      value={exportEncryptPass}
                      onChange={(e) => setExportEncryptPass(e.target.value)}
                      autoComplete="new-password"
                      style={{ marginBottom: 6 }}
                    />
                    <input
                      className="hp-input"
                      type="password"
                      placeholder="Confirm export password"
                      value={exportEncryptConfirm}
                      onChange={(e) => setExportEncryptConfirm(e.target.value)}
                      autoComplete="new-password"
                      style={{ marginBottom: 8 }}
                    />
                    <button
                      className="hp-btn-primary"
                      type="submit"
                      disabled={busy}
                      style={{ padding: "9px 14px", whiteSpace: "nowrap" }}
                    >
                      <Lock size={15} />
                      {busy ? "Encrypting..." : "Encrypt Private Key with Password"}
                    </button>

                    {encryptedExportJson && (
                      <div style={{ marginTop: 10, display: "flex", gap: 8 }}>
                        <button
                          type="button"
                          className="hp-btn-primary"
                          onClick={downloadEncryptedKeystore}
                          style={{ flex: "1 1 auto", width: "auto", padding: "8px 12px", whiteSpace: "nowrap" }}
                        >
                          <Download size={14} /> Download .json
                        </button>
                        <button
                          type="button"
                          className="hp-btn-secondary"
                          onClick={() => void copySecretTemporarily("encrypted", encryptedExportJson)}
                          style={{ flex: "0 0 auto", width: "auto", padding: "8px 12px", whiteSpace: "nowrap" }}
                        >
                          {exportCopiedKind === "encrypted" ? <Check size={14} /> : <Copy size={14} />}
                          {exportCopiedKind === "encrypted" ? "Copied" : "Copy JSON"}
                        </button>
                      </div>
                    )}
                  </form>

                  {/* Option 2: Direct Honeypot / Vault Token (`fortk1:...`) & EVM Hex */}
                  {exportUnlocked.fortk1 && (
                    <div className="hp-card-box">
                      <div className="hp-row" style={{ marginBottom: 6 }}>
                        <span style={{ fontWeight: 650, fontSize: "0.83rem" }}>
                          Fortitude Private Key Token (<code>fortk1:</code>)
                        </span>
                        <button
                          type="button"
                          className="hp-pill-btn"
                          style={{ fontSize: "0.73rem", padding: "4px 9px" }}
                          onClick={() => void copySecretTemporarily("fortk1", exportUnlocked.fortk1!)}
                        >
                          {exportCopiedKind === "fortk1" ? <Check size={13} /> : <Copy size={13} />}
                          {exportCopiedKind === "fortk1" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div
                        className="hp-mono"
                        style={{
                          fontSize: "0.71rem",
                          wordBreak: "break-all",
                          padding: 8,
                          borderRadius: 8,
                          background: "var(--bg-surface-soft)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        {exportUnlocked.fortk1}
                      </div>
                    </div>
                  )}

                  {exportUnlocked.evmPrivateKey && (
                    <div className="hp-card-box">
                      <div className="hp-row" style={{ marginBottom: 6 }}>
                        <span style={{ fontWeight: 650, fontSize: "0.83rem" }}>
                          EVM Private Key (Hex)
                        </span>
                        <button
                          type="button"
                          className="hp-pill-btn"
                          style={{ fontSize: "0.73rem", padding: "4px 9px" }}
                          onClick={() => void copySecretTemporarily("evm", exportUnlocked.evmPrivateKey!)}
                        >
                          {exportCopiedKind === "evm" ? <Check size={13} /> : <Copy size={13} />}
                          {exportCopiedKind === "evm" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div
                        className="hp-mono"
                        style={{
                          fontSize: "0.71rem",
                          wordBreak: "break-all",
                          padding: 8,
                          borderRadius: 8,
                          background: "var(--bg-surface-soft)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        {exportUnlocked.evmPrivateKey}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {tab === "upgrade12" && (
            <>
              {payload.wordCount === 24 && (
                <div className="hp-alert error" style={{ fontSize: "0.78rem" }}>
                  <strong>Replacing Existing 24-Word Primary Seed:</strong> Your vault already uses a
                  24-word primary seed. Activating a new primary seed will automatically archive your
                  existing 24-word seed under <strong>Accounts → Imported Wallets</strong> so no funds
                  are lost, and will require Passkey/passphrase confirmation.
                </div>
              )}

              <div className="hp-alert">
                <strong>Import &amp; Convert 12-Word Seed → 24-Word Seed.</strong> Paste any legacy
                12-word MetaMask / BIP-39 phrase to upgrade to full 256-bit 24-word security while
                keeping your legacy 12-word addresses sweepable inside the same encrypted vault.
              </div>

              <div className="hp-field">
                <label className="hp-label">Imported 12-Word Seed Phrase</label>
                <textarea
                  className="hp-textarea hp-mono"
                  rows={3}
                  placeholder="Enter 12 words separated by spaces..."
                  value={import12}
                  onChange={(e) => {
                    setImport12(e.target.value);
                    setPreview24(null);
                  }}
                  spellCheck={false}
                />
                {check12 && (
                  <div style={{ marginTop: 6 }}>
                    {check12.valid && check12.wordCount === 12 ? (
                      <span className="hp-badge green">Valid 12-word BIP-39 phrase</span>
                    ) : (
                      <span className="hp-badge red">
                        {check12.wordCount} words (enter a valid 12-word BIP-39 phrase)
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div className="hp-field">
                <label className="hp-label">Upgrade Strategy</label>
                <select
                  className="hp-select"
                  value={upgradeMode}
                  onChange={(e) => {
                    setUpgradeMode(e.target.value as any);
                    setPreview24(null);
                  }}
                >
                  <option value="fresh-entropy">
                    Recommended: Fresh 256-bit 24-Word Seed + Sweepable Legacy Vault
                  </option>
                  <option value="entropy-extend">
                    Entropy Extension: 128-bit Legacy Entropy + 128-bit Fresh CSPRNG → 24 Words
                  </option>
                </select>
              </div>

              {!preview24 ? (
                <button
                  className="hp-btn-primary"
                  disabled={!check12?.valid || check12.wordCount !== 12}
                  onClick={handlePreviewUpgrade}
                >
                  <Sparkles size={17} />
                  Generate Upgraded 24-Word Seed Phrase
                </button>
              ) : (
                <div className="hp-card-box">
                  <div style={{ fontWeight: 700, fontSize: "0.84rem", marginBottom: 6 }}>
                    New 256-bit 24-Word Master Seed Preview
                  </div>
                  <div className="hp-seed-grid">
                    {preview24.split(" ").map((w, idx) => (
                      <div key={idx} className="hp-seed-word">
                        <span className="num">{idx + 1}.</span>
                        <span>{w}</span>
                      </div>
                    ))}
                  </div>
                  {payload.wordCount === 24 && (
                    <label
                      style={{
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 8,
                        marginTop: 10,
                        fontSize: "0.75rem",
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={upgradeConfirmChecked}
                        onChange={(e) => setUpgradeConfirmChecked(e.target.checked)}
                      />
                      <span>
                        I understand my current 24-word primary seed will be archived under Imported
                        Wallets and replaced as primary.
                      </span>
                    </label>
                  )}
                  {!credentialId && hasExistingPassphrase && (
                    <input
                      className="hp-input"
                      type="password"
                      placeholder="Confirm vault passphrase to activate new primary seed"
                      value={upgradePassInput}
                      onChange={(e) => setUpgradePassInput(e.target.value)}
                      autoComplete="current-password"
                      style={{ marginTop: 8 }}
                    />
                  )}
                  <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                    <button
                      className="hp-btn-primary"
                      disabled={busy || (payload.wordCount === 24 && !upgradeConfirmChecked)}
                      onClick={handleApplyUpgradeTo24}
                    >
                      <ArrowRight size={16} />
                      {busy
                        ? "Upgrading Vault..."
                        : credentialId
                          ? "Confirm with Passkey & Activate 24-Word Seed"
                          : "Activate 24-Word Seed & Sync"}
                    </button>
                  </div>
                </div>
              )}

              {payload.legacyMnemonics.length > 0 && (
                <div style={{ marginTop: 16 }}>
                  <div className="hp-label">Linked Legacy 12-Word Seeds (Sweep to 24w)</div>
                  {payload.legacyMnemonics.map((leg) => {
                    const display = legacyDisplayAddrs.get(leg.id);
                    const preview = sweepPreviews[leg.id];
                    const evmSweepBlocked =
                      activeNetwork.kind === "evm" &&
                      (!preview ||
                        preview.loading ||
                        Boolean(preview.error) ||
                        !preview.params ||
                        !preview.params.feeCheck.ok ||
                        (preview.netSweepWei ?? 0n) <= 0n);
                    return (
                      <div key={leg.id} className="hp-card-box">
                        <div className="hp-row" style={{ marginBottom: 6 }}>
                          <strong style={{ fontSize: "0.84rem" }}>{leg.label}</strong>
                          <span className="hp-badge">12w Archived</span>
                        </div>
                        <div className="hp-mono hp-muted" style={{ fontSize: "0.73rem", marginBottom: 8 }}>
                          EVM: {display?.evmAddress ? `${display.evmAddress.slice(0, 12)}…${display.evmAddress.slice(-6)}` : "-"}
                          <br />
                          FORT: {display?.fortAddress ? `${display.fortAddress.slice(0, 14)}…${display.fortAddress.slice(-6)}` : "-"}
                        </div>
                        {activeNetwork.kind === "evm" && (
                          <div
                            style={{
                              marginBottom: 8,
                              padding: "7px 9px",
                              borderRadius: 6,
                              background: "var(--bg-surface-soft)",
                              border: "1px solid var(--border)",
                              fontSize: "0.72rem",
                              display: "flex",
                              flexDirection: "column",
                              gap: 3,
                            }}
                          >
                            <div className="hp-row">
                              <strong>Sweep Fee Preview ({activeNetwork.shortName})</strong>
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
                                onClick={() => void refreshEvmSweepPreview(leg.id, leg.mnemonic)}
                                disabled={preview?.loading}
                              >
                                {preview?.loading ? "Estimating…" : "Refresh"}
                              </button>
                            </div>
                            {preview?.error && <div style={{ color: "#f87171" }}>{preview.error}</div>}
                            {preview?.params && (
                              <>
                                <div className="hp-row hp-muted">
                                  <span>Legacy Balance</span>
                                  <span className="hp-mono">
                                    {formatNativeWei(preview.balanceWei ?? 0n, activeNetwork.symbol)}
                                  </span>
                                </div>
                                <div className="hp-row hp-muted">
                                  <span>Max Sweep Fee</span>
                                  <span className="hp-mono">
                                    {formatNativeWei(preview.params.maxFeeWei, activeNetwork.symbol)} ({formatGwei(preview.params.maxFeePerGas)})
                                  </span>
                                </div>
                                <div className="hp-row" style={{ fontWeight: 700 }}>
                                  <span>Net Sweep Amount</span>
                                  <span className="hp-mono">
                                    {formatNativeWei(preview.netSweepWei ?? 0n, activeNetwork.symbol)}
                                  </span>
                                </div>
                                {!preview.params.feeCheck.ok && (
                                  <div className="hp-alert error" style={{ margin: "4px 0 0", fontSize: "0.7rem" }}>
                                    <strong>Blocked:</strong> {preview.params.feeCheck.violations.join(" ")}
                                  </div>
                                )}
                              </>
                            )}
                          </div>
                        )}
                        <button
                          className="hp-btn-secondary"
                          disabled={busy || evmSweepBlocked}
                          onClick={() => handleSweepLegacy(leg.id, leg.mnemonic)}
                          style={{ padding: "8px 12px", fontSize: "0.8rem" }}
                        >
                          <RefreshCw size={14} />
                          Sweep {activeNetwork.symbol} on {activeNetwork.shortName} → 24w Account 1
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {tab === "cloud" && (
            <>
              <div className="hp-card-box">
                <div className="hp-row" style={{ marginBottom: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Cloud size={17} color="var(--honey)" />
                    <strong>Encrypted Cloud Backup</strong>
                  </div>
                  <span className={`hp-badge ${cloudSynced && !remoteUpdateAvailable ? "green" : ""}`}>
                    {remoteUpdateAvailable
                      ? "Update Available"
                      : cloudSynced
                        ? "Synced & Encrypted"
                        : "Local Cache"}
                  </span>
                </div>
                <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--text-muted)", lineHeight: 1.5 }}>
                  Your vault is encrypted client-side using WebAuthn PRF + HKDF-SHA256 + AES-256-GCM
                  before upload. Grexie servers never receive your seed phrase, passkey name, or
                  decryption key.
                </p>
                {(!cloudSynced || remoteUpdateAvailable) && (
                  <button
                    className="hp-btn-secondary"
                    type="button"
                    disabled={busy}
                    style={{ marginTop: 10, padding: "8px 12px", fontSize: "0.8rem" }}
                    onClick={async () => {
                      setBusy(true);
                      setError(null);
                      setMessage(null);
                      try {
                        if (remoteUpdateAvailable && onSyncCloudVault) {
                          await onSyncCloudVault();
                          setMessage("Synced latest encrypted vault from cloud!");
                        } else {
                          await onUpdatePayload((prev) => ({ ...prev }));
                          setMessage("Triggered encrypted cloud backup sync.");
                        }
                      } catch (e: any) {
                        setError(e?.message || "Cloud backup sync failed.");
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <RefreshCw size={14} />
                    {busy
                      ? "Syncing..."
                      : remoteUpdateAvailable
                        ? "Sync Latest Cloud Vault"
                        : "Retry Cloud Backup Sync"}
                  </button>
                )}
              </div>

              <div className="hp-field">
                <label className="hp-label">Inactivity Auto-Lock Timeout</label>
                <select
                  className="hp-select"
                  value={payload.autoLockMinutes ?? 15}
                  disabled={busy}
                  onChange={async (e) => {
                    const mins = Number(e.target.value);
                    if (!Number.isInteger(mins) || mins < 1 || mins > 60) return;
                    setBusy(true);
                    try {
                      await onUpdatePayload({ ...payload, autoLockMinutes: mins });
                      setMessage(`Inactivity auto-lock set to ${mins} minutes.`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <option value={5}>5 minutes</option>
                  <option value={15}>15 minutes (recommended)</option>
                  <option value={30}>30 minutes</option>
                  <option value={60}>60 minutes</option>
                </select>
              </div>

              {/* H2 / P1-5: Single-Chain EVM Fee Cap Override UI (gated by explicit warning + Passkey) */}
              <div className="hp-card-box" style={{ marginBottom: 14, fontSize: "0.76rem" }}>
                <div className="hp-row" style={{ marginBottom: 6 }}>
                  <strong>EVM Network Fee Caps (Per-Chain Override)</strong>
                  {payload.evmFeeCapOverrides?.[feeCapChainId] ? (
                    <span className="hp-badge" style={{ color: "#f59e0b" }}>Custom Override</span>
                  ) : (
                    <span className="hp-badge green">Safe Default</span>
                  )}
                </div>
                <div className="hp-field" style={{ marginBottom: 8 }}>
                  <label className="hp-label">Target EVM Network (Scoped to Single Chain)</label>
                  <select
                    className="hp-select"
                    value={feeCapChainId}
                    disabled={busy}
                    onChange={(e) => setFeeCapChainId(Number(e.target.value))}
                  >
                    {supportedFeeCapChains.map((c) => (
                      <option key={c.chainId} value={c.chainId}>
                        {c.chainName} (Chain {c.chainId})
                        {payload.evmFeeCapOverrides?.[c.chainId] ? " — Overridden" : ""}
                      </option>
                    ))}
                  </select>
                </div>
                {(() => {
                  const defCap = DEFAULT_EVM_FEE_CAPS[feeCapChainId];
                  if (!defCap) return null;
                  return (
                    <>
                      <div className="hp-muted" style={{ fontSize: "0.71rem", marginBottom: 8 }}>
                        Default safe cap for {defCap.chainName}: maxFeePerGas{" "}
                        <span className="hp-mono">{formatGwei(defCap.maxFeePerGasWei)}</span>, tip{" "}
                        <span className="hp-mono">{formatGwei(defCap.maxPriorityFeePerGasWei)}</span>,
                        maxTotalFee{" "}
                        <span className="hp-mono">{formatNativeWei(defCap.maxTotalFeeWei, defCap.symbol)}</span>.
                      </div>
                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6, marginBottom: 8 }}>
                        <div>
                          <label className="hp-label" style={{ fontSize: "0.69rem" }}>Max Fee (gwei)</label>
                          <input
                            className="hp-input hp-mono"
                            style={{ fontSize: "0.75rem", padding: "6px 8px" }}
                            value={feeCapMaxGwei}
                            onChange={(e) => setFeeCapMaxGwei(e.target.value)}
                          />
                        </div>
                        <div>
                          <label className="hp-label" style={{ fontSize: "0.69rem" }}>Max Tip (gwei)</label>
                          <input
                            className="hp-input hp-mono"
                            style={{ fontSize: "0.75rem", padding: "6px 8px" }}
                            value={feeCapPriorityGwei}
                            onChange={(e) => setFeeCapPriorityGwei(e.target.value)}
                          />
                        </div>
                        <div>
                          <label className="hp-label" style={{ fontSize: "0.69rem" }}>Max Total ({defCap.symbol})</label>
                          <input
                            className="hp-input hp-mono"
                            style={{ fontSize: "0.75rem", padding: "6px 8px" }}
                            value={feeCapMaxTotalNative}
                            onChange={(e) => setFeeCapMaxTotalNative(e.target.value)}
                          />
                        </div>
                      </div>
                      <div className="hp-alert error" style={{ marginBottom: 8, fontSize: "0.71rem" }}>
                        <div>
                          <strong>Security Warning:</strong> Raising fee caps allows higher gas
                          payments to be signed on <strong>{defCap.chainName}</strong> only. A
                          compromised RPC could drain up to your configured cap per transaction.
                        </div>
                        <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                          <input
                            type="checkbox"
                            checked={feeCapOverrideAck}
                            onChange={(e) => setFeeCapOverrideAck(e.target.checked)}
                          />
                          I understand the gas-drain risk and want to update caps for {defCap.chainName}
                        </label>
                      </div>
                      <div style={{ display: "flex", gap: 8 }}>
                        <button
                          type="button"
                          className="hp-btn-secondary"
                          disabled={busy || !feeCapOverrideAck}
                          style={{ flex: 1, fontSize: "0.75rem", padding: "7px 10px" }}
                          onClick={async () => {
                            setError(null);
                            setMessage(null);
                            setBusy(true);
                            try {
                              const maxFeeWei = parseTokenAmount(feeCapMaxGwei.trim(), 9);
                              const maxPrioWei = parseTokenAmount(feeCapPriorityGwei.trim(), 9);
                              const maxTotalWei = parseTokenAmount(feeCapMaxTotalNative.trim(), 18);
                              const validated = parseAndValidateFeeCapOverride(feeCapChainId, {
                                maxFeePerGasWei: maxFeeWei,
                                maxPriorityFeePerGasWei: maxPrioWei,
                                maxTotalFeeWei: maxTotalWei,
                              });
                              await onAuthorizeAction(
                                `Override EVM fee cap on ${defCap.chainName} (Chain ${feeCapChainId})`
                              );
                              const nextOverrides = {
                                ...(payload.evmFeeCapOverrides ?? {}),
                                [feeCapChainId]: validated,
                              };
                              setActiveEvmFeeCapOverrides(nextOverrides);
                              await onUpdatePayload((prev) => ({
                                ...prev,
                                evmFeeCapOverrides: {
                                  ...(prev.evmFeeCapOverrides ?? {}),
                                  [feeCapChainId]: validated,
                                },
                              }));
                              setFeeCapOverrideAck(false);
                              setMessage(
                                `Updated EVM fee cap override for ${defCap.chainName} (scoped to Chain ${feeCapChainId}).`
                              );
                            } catch (e: any) {
                              setError(e?.message || "Failed to update EVM fee cap override.");
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          <Fingerprint size={14} /> Save Override (Passkey)
                        </button>
                        {payload.evmFeeCapOverrides?.[feeCapChainId] && (
                          <button
                            type="button"
                            className="hp-btn-secondary"
                            disabled={busy}
                            style={{ fontSize: "0.75rem", padding: "7px 10px" }}
                            onClick={async () => {
                              setBusy(true);
                              setError(null);
                              try {
                                const nextOverrides = { ...(payload.evmFeeCapOverrides ?? {}) };
                                delete nextOverrides[feeCapChainId];
                                setActiveEvmFeeCapOverrides(nextOverrides);
                                await onUpdatePayload((prev) => {
                                  const copy = { ...(prev.evmFeeCapOverrides ?? {}) };
                                  delete copy[feeCapChainId];
                                  return {
                                    ...prev,
                                    evmFeeCapOverrides: Object.keys(copy).length > 0 ? copy : undefined,
                                  };
                                });
                                setMessage(`Reset ${defCap.chainName} EVM fee caps to safe defaults.`);
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            Reset Default
                          </button>
                        )}
                      </div>
                    </>
                  );
                })()}
              </div>

              <div className="hp-field">
                <label className="hp-label">New Passkey Name (optional, saved on device only)</label>
                <input
                  className="hp-input"
                  placeholder="e.g. Personal, Work, or Backup Device"
                  value={newPasskeyName}
                  onChange={(e) => setNewPasskeyName(e.target.value)}
                  maxLength={64}
                  autoComplete="off"
                />
              </div>

              <button
                className="hp-btn-primary"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  setError(null);
                  try {
                    await onRebindPasskey(newPasskeyName.trim() || undefined);
                    setNewPasskeyName("");
                    setMessage("Bound a fresh WebAuthn PRF Passkey and updated encrypted cloud backup!");
                  } catch (e: any) {
                    setError(e?.message || "Failed to bind new passkey.");
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <Fingerprint size={17} />
                {busy ? "Binding Passkey..." : "Register New / Replacement Passkey"}
              </button>

              {vaultId && authToken && (
                <div className="hp-card-box" style={{ marginTop: 14 }}>
                  <div className="hp-row" style={{ marginBottom: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <ShieldCheck size={16} color="#9340ff" />
                      <strong>MCP Agent Access &amp; Public Profile</strong>
                    </div>
                    <span className={`hp-badge ${payload.mcpLinked ? "green" : ""}`}>
                      {payload.mcpLinked ? "Linked" : "Not Linked"}
                    </span>
                  </div>
                  <p style={{ margin: "0 0 8px", fontSize: "0.76rem", color: "var(--text-muted)", lineHeight: 1.45 }}>
                    MCP clients can only read your public account labels and receiving addresses when
                    this vault is explicitly linked. You can revoke individual OAuth tokens or
                    delete your public MCP profile anytime.
                  </p>
                  {mcpLoading ? (
                    <div className="hp-muted" style={{ fontSize: "0.74rem", marginBottom: 8 }}>
                      Loading active MCP tokens...
                    </div>
                  ) : mcpTokens.length > 0 ? (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6, marginBottom: 10 }}>
                      {mcpTokens.map((tok) => (
                        <div
                          key={tok.tokenHash}
                          className="hp-row"
                          style={{
                            padding: "6px 8px",
                            borderRadius: 6,
                            background: "var(--bg-surface-soft)",
                            border: "1px solid var(--border)",
                            fontSize: "0.73rem",
                          }}
                        >
                          <div>
                            <div className="hp-mono" style={{ fontWeight: 600 }}>
                              {tok.client_id}
                            </div>
                            <div className="hp-muted" style={{ fontSize: "0.69rem" }}>
                              Expires {new Date(tok.expiresAtMs).toLocaleDateString()}
                            </div>
                          </div>
                          <button
                            type="button"
                            className="hp-icon-btn"
                            title="Revoke MCP token"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              setError(null);
                              try {
                                const res = await revokeMcpTokens({
                                  vaultId,
                                  authToken,
                                  tokenHash: tok.tokenHash,
                                });
                                if (!res.ok) throw new Error("Failed to revoke MCP token.");
                                setMcpTokens((prev) =>
                                  prev.filter((x) => x.tokenHash !== tok.tokenHash)
                                );
                                setMessage(`Revoked MCP OAuth token for ${tok.client_id}.`);
                              } catch (e: any) {
                                setError(e?.message || "Failed to revoke MCP token.");
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            <Trash2 size={14} color="#f87171" />
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="hp-muted" style={{ fontSize: "0.74rem", marginBottom: 8 }}>
                      No active MCP OAuth tokens for this vault.
                    </div>
                  )}
                  {(payload.mcpLinked || mcpTokens.length > 0) && (
                    <button
                      type="button"
                      className="hp-btn-secondary"
                      disabled={busy}
                      style={{ color: "#f87171", borderColor: "rgba(248,113,113,0.4)", fontSize: "0.78rem" }}
                      onClick={async () => {
                        setBusy(true);
                        setError(null);
                        setMessage(null);
                        try {
                          await onAuthorizeAction("Revoke all MCP tokens & delete public MCP profile");
                          const res = await deleteMcpProfileAndTokens({ vaultId, authToken });
                          if (!res.ok) throw new Error("Failed to delete MCP profile.");
                          setMcpTokens([]);
                          await onUpdatePayload((prev) => ({ ...prev, mcpLinked: false }));
                          setMessage(
                            `Unlinked MCP, deleted public profile, and revoked ${res.revokedTokens} token(s).`
                          );
                        } catch (e: any) {
                          setError(e?.message || "Failed to unlink MCP.");
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      <Trash2 size={14} />
                      Unlink MCP, Revoke All Tokens &amp; Delete Public Profile
                    </button>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
