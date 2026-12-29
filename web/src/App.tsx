import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity as ActivityIcon,
  ArrowDownLeft,
  ArrowDownUp,
  ArrowRightLeft,
  ArrowUpRight,
  Check,
  ChevronDown,
  Cloud,
  Copy,
  Droplets,
  ExternalLink,
  KeyRound,
  Link2,
  Lock,
  Moon,
  Plus,
  RefreshCw,
  Shield,
  Sun,
  Users,
  X,
} from "lucide-react";
import {
  bytesToHex,
  computeSeedFingerprint,
  deriveAccountAt,
  hexToBytes,
  importEvmPrivateKeyAccount,
  importFortitudePrivateKeyAccount,
  type DerivedWalletAccount,
} from "./crypto/bip";
import {
  formatTokenBalance,
  isValidEvmAddress,
  signEvmTransaction,
  signPersonalMessage,
  signTypedDataV4,
} from "./crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedTransfer,
  buildFortZeroNoteSponsoredContractCall,
  ensureFortZkReady,
  FORT_SHIELDED_TRANSFER_FEE,
  fortShieldedCallFee,
  getFortShieldedAddress,
  getFortShieldedAddressString,
  getFortShieldedContractTag,
  requestFortFeeSponsor,
  isValidFortAddress,
  signFortMessage,
} from "./crypto/fortitude";
import {
  authenticateWithPasskey,
  confirmPasskeyAction,
  createPasskeyWithPrf,
  decryptVaultWithPassphrase,
  decryptVaultWithPrf,
  deriveCloudAuth,
  encryptVaultWithPassphrase,
  encryptVaultWithPrf,
  fromBase64Url,
  toBase64Url,
  unwrapSessionSecrets,
  verifyRevealPassphrase,
  wrapSessionSecrets,
  type SessionSecretsPlaintext,
  type VaultPayload,
} from "./crypto/passkey";
import { DEFAULT_NETWORKS, findNetwork, type NetworkConfig } from "./services/networks";
import {
  broadcastEvmRawTx,
  fetchAllTokenBalances,
  fetchFortConsistentMerklePaths,
  fetchSpotUsdPrices,
  getEvmTxParams,
  getFortitudeFaucetInfo,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  requestFortitudeFaucet,
  resolvePinnedFortFrc20Contract,
  selectFortNotesForSpend,
  submitFortitudeTx,
  waitForFortitudeTxReceipt,
} from "./services/rpc";
import {
  extractWcUriFromLocation,
  FORTITUDE_WEBSITE_FAUCET_URL,
  normalizeGenesisHash,
  parseFortitudeCaip2,
  resolveLiveFortitudeIdentity,
  shouldRedirectFaucetToGistUi,
  validateFortSignTransactionRequest,
  validateSlotSpecsForBytes,
} from "./services/wcGuard";
import {
  buildFrc34ClaimFromEscrowEnvelope,
  buildFrc34DepositToEscrowEnvelope,
  buildFrc34MintEnvelope,
  buildFrc34ShieldedTransferEnvelope,
  clearVolatileFrc34Cache,
  detectFortTokenMetadata,
} from "./services/frc34";
import {
  buildVaultClaimToNoteEnvelope,
  buildVaultSettleFrc34Envelope,
  buildVaultWithdrawEnvelope,
  clearVolatileVaultCache,
  VAULT_KIND_FRC34_ESCROW,
} from "./services/fortswapVault";
import {
  buildFrc2634ScopedPermit,
  buildVerifiedGenericL2CallEnvelope,
  computeWalletClaimCommitment,
} from "./services/l2Prover";
import {
  evaluateShieldedBalances,
  executeResumableVaultRedeemClaim,
  normalizeShieldedBalanceRequests,
  patchCalldataWithSlots,
  shieldedBalanceConsentKey,
  type PendingVaultExitEntry,
  type SavedClaimEntry,
} from "./services/shieldedActions";
import { clearVolatileNoteSyncCache } from "./services/noteSyncCache";
import { DEFAULT_FORT_TFRC20_ADDR, getTokensForChain, type TokenConfig } from "./services/tokens";
import {
  clearSessionStorageRecord,
  createApiSession,
  deleteEncryptedVaultFromCloud,
  fetchEncryptedVaultFromCloud,
  loadLocalVaultRecord,
  loadSessionStorageRecord,
  pushEncryptedVaultToCloud,
  reconcileVaultRecords,
  resumeApiSession,
  revokeApiSession,
  saveSessionStorageRecord,
} from "./services/vaultApi";
import {
  clearWcSessions,
  DEFAULT_WC_METHODS,
  HoneypotWcWalletEngine,
  type WcActiveSession,
  type WcPendingRequest,
  type WcSessionProposal,
} from "./services/walletConnect";
import { AccountsModal } from "./components/AccountsModal";
import { DappPlayground } from "./components/DappPlayground";
import { IosSwitch } from "./components/IosSwitch";
import { Onboarding, type UnlockedSession } from "./components/Onboarding";
import { OracleBridgePanel } from "./components/OracleBridgePanel";
import { DeployIntentPanel } from "./components/DeployIntentPanel";
import { ActionIntentPanel } from "./components/ActionIntentPanel";
import { McpAuthorizePanel, buildPublicMcpProfile } from "./components/McpAuthorizePanel";
import { ReceiveModal } from "./components/ReceiveModal";
import { SeedVaultModal } from "./components/SeedVaultModal";
import { SendModal } from "./components/SendModal";
import { SwapBridgePanel } from "./components/SwapBridgePanel";
import { TokenIcon } from "./components/TokenIcon";
import {
  WalletConnectModal,
  WcProposalModal,
  WcRequestModal,
} from "./components/WalletConnectModal";
import { useTheme } from "./services/theme";

type MainTab = "tokens" | "swap" | "bridge" | "activity";

function isSafeCustomHttpsUrl(raw: string): boolean {
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "https:" || u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    if (
      !h ||
      h === "localhost" ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      h.startsWith("[") ||
      /^\d+(\.\d+){0,3}$/.test(h)
    ) {
      return false;
    }
    return h.includes(".");
  } catch {
    return false;
  }
}

function zeroizeDerivedAccounts(accounts: DerivedWalletAccount[]): void {
  for (const acct of accounts) {
    if (acct.fortitude) {
      acct.fortitude.secretKey.fill(0);
      acct.fortitude.viewingDk.fill(0);
      acct.fortitude.spendKey.fill(0);
      acct.fortitude.viewingEk.fill(0);
      acct.fortitude.publicKey.fill(0);
      acct.fortitude.addressBytes.fill(0);
    }
  }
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

const DEFAULT_AUTO_LOCK_MINUTES = 15;
const MAX_AUTO_LOCK_MINUTES = 60;
const MAX_WC_EVM_GAS_LIMIT = 30_000_000n;

export const App: React.FC = () => {
  // Route `/dapp` serves the interactive cross-tab E2E WalletConnect dApp tester
  if (typeof window !== "undefined" && window.location.pathname.startsWith("/dapp")) {
    return <DappPlayground />;
  }

  const theme = useTheme();
  const [session, setSession] = useState<UnlockedSession | null>(null);
  const [sessionRestoring, setSessionRestoring] = useState<boolean>(
    () => typeof window !== "undefined" && Boolean(loadSessionStorageRecord())
  );
  const latestSessionRef = useRef<UnlockedSession | null>(null);
  latestSessionRef.current = session;
  const persistQueueRef = useRef<Promise<void>>(Promise.resolve());
  const [pendingWcUri, setPendingWcUri] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    return extractWcUriFromLocation(window.location).uri;
  });

  const [mainTab, setMainTab] = useState<MainTab>("tokens");
  const [balances, setBalances] = useState<Record<string, bigint>>({});
  const [balancesScope, setBalancesScope] = useState<string>("");
  const balanceFetchSeqRef = useRef(0);
  const [prices, setPrices] = useState<Record<string, number>>({});
  const [loadingBal, setLoadingBal] = useState(false);
  const [copiedAddr, setCopiedAddr] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Modals
  const [showNetworks, setShowNetworks] = useState(false);
  const [showAccounts, setShowAccounts] = useState(false);
  const [showSend, setShowSend] = useState(false);
  const [sendInitialToken, setSendInitialToken] = useState<TokenConfig | undefined>(undefined);
  const [showReceive, setShowReceive] = useState(false);
  const [receiveInitialTab, setReceiveInitialTab] = useState<
    "evm" | "shielded" | "frc20tag" | undefined
  >(undefined);
  const [receiveInitialTargetId, setReceiveInitialTargetId] = useState<string | undefined>(
    undefined
  );
  const [showSeedVault, setShowSeedVault] = useState(false);
  const [showWcModal, setShowWcModal] = useState(false);
  const [showAddToken, setShowAddToken] = useState(false);

  // Add custom token form
  const [customTokAddr, setCustomTokAddr] = useState("");
  const [customTokSym, setCustomTokSym] = useState("");
  const [customTokDec, setCustomTokDec] = useState("18");

  // Add custom network form
  const [showAddNet, setShowAddNet] = useState(false);
  const [customNetName, setCustomNetName] = useState("");
  const [customNetChainId, setCustomNetChainId] = useState("");
  const [customNetSym, setCustomNetSym] = useState("ETH");
  const [customNetRpc, setCustomNetRpc] = useState("");
  const [customNetTestnet, setCustomNetTestnet] = useState(true);

  // Fortitude Faucet busy state
  const [faucetBusy, setFaucetBusy] = useState(false);

  // Passphrase re-auth confirmation modal for non-passkey fallback vaults (`WALLET-011`)
  const [passConfirmReq, setPassConfirmReq] = useState<{
    actionLabel: string;
    resolve: () => void;
    reject: (err: Error) => void;
  } | null>(null);
  const [passConfirmInput, setPassConfirmInput] = useState("");
  const [passConfirmErr, setPassConfirmErr] = useState<string | null>(null);
  const [passConfirmBusy, setPassConfirmBusy] = useState(false);

  // WalletConnect E2E engine
  const wcRef = useRef<HoneypotWcWalletEngine | null>(null);
  const balanceConsentRef = useRef<Map<string, { granted: Set<string>; decided: Set<string> }>>(
    new Map()
  );
  const activeAccountRef = useRef<DerivedWalletAccount | null>(null);
  const allNetworksRef = useRef<NetworkConfig[]>(DEFAULT_NETWORKS);
  const [wcSessions, setWcSessions] = useState<WcActiveSession[]>([]);
  const [wcProposal, setWcProposal] = useState<WcSessionProposal | null>(null);
  const [wcRequestQueue, setWcRequestQueue] = useState<WcPendingRequest[]>([]);
  const [redeemingClaimId, setRedeemingClaimId] = useState<string | null>(null);
  const wcRequest = wcRequestQueue[0] ?? null;

  const flash = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3800);
  }, []);

  // Immediately strip `#wc=` / `?wc=` pairing secrets from the URL bar before unlock
  // and handle subsequent same-tab `#wc=` hash updates.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const stripIfNeeded = () => {
      const extracted = extractWcUriFromLocation(window.location);
      if (extracted.hadWcParam) {
        try {
          window.history.replaceState(null, "", extracted.cleanUrl);
        } catch {}
      }
      return extracted.uri;
    };
    stripIfNeeded();

    const onHashChange = () => {
      const uri = stripIfNeeded();
      if (!uri) return;
      if (wcRef.current) {
        wcRef.current
          .pairFromUri(uri)
          .catch((err) => flash(err?.message || "WalletConnect pairing timed out"));
      } else {
        setPendingWcUri(uri);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [flash]);

  // `[C1]` Derive accounts ONLY when key-derivation inputs actually change (NOT on unrelated
  // session mutations like `cloudSynced`, network switch, or activity log appends!), preventing
  // mid-flight secret zeroization of active `FortitudeAccount` buffers!
  const derivationFingerprint = useMemo(() => {
    if (!session) return "";
    const { payload } = session;
    return JSON.stringify({
      m: payload.mnemonic,
      wc: payload.wordCount,
      a: payload.accounts,
      lm: payload.legacyMnemonics,
      iw: payload.importedWallets ?? [],
      ik: payload.importedKeys ?? [],
    });
  }, [session]);

  const derivationPayloadRef = useRef(session?.payload ?? null);
  derivationPayloadRef.current = session?.payload ?? null;

  const derivedAccounts = useMemo<DerivedWalletAccount[]>(() => {
    const payload = derivationPayloadRef.current;
    if (!derivationFingerprint || !payload) return [];
    const out: DerivedWalletAccount[] = [];
    for (const cfg of payload.accounts) {
      try {
        if (cfg.source === "legacy12" && cfg.legacyId) {
          const leg = payload.legacyMnemonics.find((l) => l.id === cfg.legacyId);
          if (leg) {
            out.push(
              deriveAccountAt(leg.mnemonic, cfg.index, {
                id: `legacy12:${cfg.legacyId}:${cfg.index}`,
                label: cfg.label,
                source: "legacy12",
                walletId: cfg.legacyId,
                wordCount: 12,
                customEvmPath: cfg.customEvmPath,
              })
            );
          }
        } else {
          out.push(
            deriveAccountAt(payload.mnemonic, cfg.index, {
              label: cfg.label,
              source: payload.wordCount === 24 ? "primary24" : "legacy12",
              wordCount: payload.wordCount,
              customEvmPath: cfg.customEvmPath,
            })
          );
        }
      } catch {
        // skip account with invalid derivation path
      }
    }

    for (const impW of payload.importedWallets ?? []) {
      const indices = impW.accountIndices?.length ? impW.accountIndices : [0];
      for (const idx of indices) {
        try {
          out.push(
            deriveAccountAt(impW.mnemonic, idx, {
              id: `imp_seed:${impW.id}:${idx}`,
              label: indices.length > 1 ? `${impW.label} #${idx + 1}` : impW.label,
              source: "imported-seed",
              walletId: impW.id,
              wordCount: impW.wordCount,
            })
          );
        } catch {
          // skip corrupted entry
        }
      }
    }

    for (const impK of payload.importedKeys ?? []) {
      try {
        if (impK.kind === "evm") {
          out.push(importEvmPrivateKeyAccount(impK.privateKeyHex, impK.id, impK.label));
        } else {
          out.push(importFortitudePrivateKeyAccount(impK.privateKeyHex, impK.id, impK.label).account);
        }
      } catch {
        // skip corrupted entry
      }
    }

    return out;
  }, [derivationFingerprint]);

  // Zeroize superseded or unmounted derived account secret buffers ([HP-09]).
  useEffect(() => {
    return () => {
      zeroizeDerivedAccounts(derivedAccounts);
    };
  }, [derivedAccounts]);

  const establishBrowserSession = useCallback(async (unlocked: UnlockedSession) => {
    const prevStored = loadSessionStorageRecord();
    const ttlMinutes = Math.min(
      MAX_AUTO_LOCK_MINUTES,
      Math.max(1, Math.floor(unlocked.payload.autoLockMinutes ?? DEFAULT_AUTO_LOCK_MINUTES))
    );
    const created = await createApiSession({
      vaultId: unlocked.vaultId,
      authToken: unlocked.authToken,
      ttlSeconds: ttlMinutes * 60,
    });
    if (!created) return;
    const secrets: SessionSecretsPlaintext = {
      ...(unlocked.prfSecret ? { prfSecretB64: toBase64Url(unlocked.prfSecret) } : {}),
      ...(unlocked.passphrase ? { passphrase: unlocked.passphrase } : {}),
      ...(unlocked.passphraseSaltB64 ? { passphraseSaltB64: unlocked.passphraseSaltB64 } : {}),
      ...(unlocked.passphraseScheme ? { passphraseScheme: unlocked.passphraseScheme } : {}),
      ...(unlocked.passphraseKdfParams ? { passphraseKdfParams: unlocked.passphraseKdfParams } : {}),
      authToken: unlocked.authToken,
      authHash: unlocked.authHash,
    };
    const wrappedSession = await wrapSessionSecrets(
      secrets,
      created.wrapSecret,
      created.sessionToken,
      created.sessionId
    );
    saveSessionStorageRecord({
      version: 1,
      sessionId: created.sessionId,
      sessionToken: created.sessionToken,
      vaultId: unlocked.vaultId,
      credentialId: unlocked.credentialId,
      wrappedSession,
      expiresAt: created.expiresAt,
    });
    if (prevStored && prevStored.sessionId !== created.sessionId) {
      void revokeApiSession({
        sessionId: prevStored.sessionId,
        sessionToken: prevStored.sessionToken,
      });
    }
  }, []);

  const handleSessionUnlocked = useCallback(
    (unlocked: UnlockedSession) => {
      latestSessionRef.current = unlocked;
      setSession(unlocked);
      void establishBrowserSession(unlocked);
    },
    [establishBrowserSession]
  );

  // Resume split-key API-backed sessionStorage login on reload without storing raw keys in sessionStorage.
  useEffect(() => {
    const stored = loadSessionStorageRecord();
    if (!stored) {
      setSessionRestoring(false);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        if (stored.expiresAt && Date.now() >= stored.expiresAt) {
          clearSessionStorageRecord();
          void revokeApiSession({
            sessionId: stored.sessionId,
            sessionToken: stored.sessionToken,
          });
          return;
        }
        const resumed = await resumeApiSession({
          sessionId: stored.sessionId,
          sessionToken: stored.sessionToken,
        });
        if (!resumed || resumed.vaultId !== stored.vaultId) {
          clearSessionStorageRecord();
          return;
        }
        const secrets = await unwrapSessionSecrets(
          stored.wrappedSession,
          resumed.wrapSecret,
          stored.sessionToken,
          stored.sessionId
        );
        const cloudRec = await fetchEncryptedVaultFromCloud({
          vaultId: stored.vaultId,
          credentialId: stored.credentialId,
          authToken: secrets.authToken,
        });
        const localRec = loadLocalVaultRecord();
        const { record: rec, needsCloudPush } = reconcileVaultRecords(
          cloudRec,
          localRec,
          stored.credentialId
        );
        if (!rec) {
          clearSessionStorageRecord();
          return;
        }
        const prfSecret = secrets.prfSecretB64 ? fromBase64Url(secrets.prfSecretB64) : undefined;
        let payload: VaultPayload;
        if (prfSecret) {
          payload = await decryptVaultWithPrf(rec.envelope, prfSecret);
        } else if (secrets.passphrase) {
          payload = await decryptVaultWithPassphrase(rec.envelope, secrets.passphrase);
        } else {
          clearSessionStorageRecord();
          return;
        }
        let cloudSynced = !needsCloudPush;
        const resolvedScheme = secrets.passphraseScheme ?? rec.envelope.scheme;
        const resolvedKdfParams = secrets.passphraseKdfParams ?? rec.envelope.kdfParams;
        if (needsCloudPush) {
          const pushScheme =
            resolvedScheme === "passphrase-argon2id-hkdf-aes256gcm"
              ? "passphrase-argon2id-hkdf-aes256gcm"
              : "passphrase-pbkdf2-hkdf-aes256gcm";
          const reEnvelope = prfSecret
            ? await encryptVaultWithPrf(payload, prfSecret)
            : await encryptVaultWithPassphrase(
                payload,
                secrets.passphrase ?? "",
                secrets.passphraseSaltB64 ?? rec.envelope.saltB64,
                { scheme: pushScheme, kdfParams: resolvedKdfParams, enforceMinLength: false }
              );
          const pushed = await pushEncryptedVaultToCloud({
            vaultId: rec.vaultId,
            credentialId: stored.credentialId,
            seedFingerprint: computeSeedFingerprint(payload.mnemonic),
            authHash: secrets.authHash,
            authToken: secrets.authToken,
            envelope: reEnvelope,
            updatedAt: Math.max(Date.now(), rec.updatedAt || payload.updatedAt || 0),
          });
          cloudSynced = pushed.synced;
        }
        if (cancelled) {
          prfSecret?.fill(0);
          return;
        }
        saveSessionStorageRecord({ ...stored, expiresAt: resumed.expiresAt });
        const restored: UnlockedSession = {
          vaultId: rec.vaultId,
          credentialId: stored.credentialId,
          prfSecret,
          passphrase: secrets.passphrase,
          passphraseSaltB64: secrets.passphraseSaltB64 ?? rec.envelope.saltB64,
          passphraseScheme: resolvedScheme,
          passphraseKdfParams: resolvedKdfParams,
          authToken: secrets.authToken,
          authHash: secrets.authHash,
          payload,
          cloudSynced,
        };
        latestSessionRef.current = restored;
        setSession(restored);
      } catch {
        clearSessionStorageRecord();
      } finally {
        if (!cancelled) setSessionRestoring(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const authorizeDestructiveAction = useCallback(async (actionLabel: string): Promise<void> => {
    const cur = latestSessionRef.current;
    if (!cur) {
      throw new Error("Honeypot is locked. Unlock with your Passkey first.");
    }
    if (cur.credentialId) {
      await confirmPasskeyAction(cur.credentialId, cur.prfSecret);
      return;
    }
    // Passphrase-fallback vaults MUST re-authenticate via in-app passphrase confirmation (`WALLET-011`)
    await new Promise<void>((resolve, reject) => {
      setPassConfirmInput("");
      setPassConfirmErr(null);
      setPassConfirmBusy(false);
      setPassConfirmReq({ actionLabel, resolve, reject });
    });
  }, []);

  const lockWallet = useCallback(
    (reason?: string) => {
      const storedSess = loadSessionStorageRecord();
      clearSessionStorageRecord();
      if (storedSess) {
        void revokeApiSession({
          sessionId: storedSess.sessionId,
          sessionToken: storedSess.sessionToken,
        });
      }
      latestSessionRef.current?.prfSecret?.fill(0);
      latestSessionRef.current = null;
      zeroizeDerivedAccounts(derivedAccounts);
      clearVolatileNoteSyncCache();
      clearVolatileFrc34Cache();
      clearVolatileVaultCache();
      balanceConsentRef.current.clear();
      clearWcSessions();
      setWcSessions([]);
      setWcProposal(null);
      setWcRequestQueue([]);
      setSession(null);
      if (reason) flash(reason);
    },
    [derivedAccounts, flash]
  );

  // Configurable inactivity auto-lock (default 15 minutes, capped at 60 minutes — [HP-09], `Grok WALLET-006`).
  // Tracks wall-clock `lastActivityAt` so OS sleep / background tab timer throttling cannot bypass lock.
  useEffect(() => {
    if (!session) return;
    const rawMin = session.payload.autoLockMinutes ?? DEFAULT_AUTO_LOCK_MINUTES;
    const lockMin = Math.min(MAX_AUTO_LOCK_MINUTES, Math.max(1, Math.floor(rawMin)));
    const timeoutMs = lockMin * 60 * 1000;
    let lastActivityAt = Date.now();
    let timer = window.setTimeout(() => {
      lockWallet(`Honeypot auto-locked after ${lockMin}m of inactivity.`);
    }, timeoutMs);
    const checkOrReset = () => {
      const now = Date.now();
      if (now - lastActivityAt >= timeoutMs) {
        lockWallet(`Honeypot auto-locked after ${lockMin}m of inactivity.`);
        return;
      }
      if (now - lastActivityAt < 1000) return;
      lastActivityAt = now;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        lockWallet(`Honeypot auto-locked after ${lockMin}m of inactivity.`);
      }, timeoutMs);
    };
    const onVisibilityOrFocus = () => {
      if (Date.now() - lastActivityAt >= timeoutMs) {
        lockWallet(`Honeypot auto-locked after ${lockMin}m of inactivity.`);
      }
    };
    const events: Array<keyof WindowEventMap> = ["pointerdown", "keydown", "touchstart", "mousemove"];
    for (const ev of events) window.addEventListener(ev, checkOrReset, { passive: true });
    document.addEventListener("visibilitychange", onVisibilityOrFocus);
    window.addEventListener("focus", onVisibilityOrFocus);
    return () => {
      window.clearTimeout(timer);
      for (const ev of events) window.removeEventListener(ev, checkOrReset);
      document.removeEventListener("visibilitychange", onVisibilityOrFocus);
      window.removeEventListener("focus", onVisibilityOrFocus);
    };
  }, [session, lockWallet]);

  const activeAccount = useMemo(() => {
    if (!session || derivedAccounts.length === 0) return null;
    return (
      derivedAccounts.find((a) => a.id === session.payload.activeAccountId) ?? derivedAccounts[0]
    );
  }, [session, derivedAccounts]);
  activeAccountRef.current = activeAccount;

  const allNetworks = useMemo<NetworkConfig[]>(() => {
    const custom: NetworkConfig[] = (session?.payload.customNetworks ?? []).map((n) => ({
      ...n,
      shortName: n.name,
      caip2: n.kind === "fortitude" ? `fortitude:${n.chainId}` : `eip155:${n.chainId}`,
      decimals: 18,
      color: "#d99326",
      supportsSwap: false,
      supportsBridge: false,
    }));
    return [...DEFAULT_NETWORKS, ...custom];
  }, [session]);
  allNetworksRef.current = allNetworks;

  const activeNetwork = useMemo(() => {
    const key = session?.payload.activeChainKey ?? "eth-mainnet";
    const found = findNetwork(key, allNetworks);
    if (found && !found.isComingSoon) return found;
    return allNetworks.find((n) => !n.isComingSoon) ?? DEFAULT_NETWORKS[1] ?? DEFAULT_NETWORKS[0];
  }, [session, allNetworks]);

  const activeTokens = useMemo(
    () => getTokensForChain(activeNetwork.key, session?.payload.customTokens ?? []),
    [activeNetwork.key, session?.payload.customTokens]
  );

  const [fortShieldedAddress, setFortShieldedAddress] = useState<string>("");
  useEffect(() => {
    let cancelled = false;
    if (activeNetwork.kind !== "fortitude" || !activeAccount?.fortitude) {
      setFortShieldedAddress("");
      return;
    }
    getFortShieldedAddressString(activeAccount.fortitude)
      .then((addr) => {
        if (!cancelled) setFortShieldedAddress(addr);
      })
      .catch(() => {
        if (!cancelled) setFortShieldedAddress("");
      });
    return () => {
      cancelled = true;
    };
  }, [activeNetwork.kind, activeAccount?.fortitude]);

  // Persist encrypted vault to localStorage + cloud backup on every state mutation.
  // Serialized via `persistQueueRef` and `latestSessionRef` so rapid updates never race or drop fields.
  const persistPayload = useCallback(
    async (nextOrUpdater: VaultPayload | ((prev: VaultPayload) => VaultPayload)) => {
      const cur = latestSessionRef.current;
      if (!cur) return;
      const prevAutoLock = cur.payload.autoLockMinutes;
      const rawNext =
        typeof nextOrUpdater === "function" ? nextOrUpdater(cur.payload) : nextOrUpdater;
      const stamped: VaultPayload = {
        ...rawNext,
        activity: (rawNext.activity ?? []).slice(0, 60),
        updatedAt: Math.max(Date.now(), (cur.payload.updatedAt || 0) + 1),
      };
      const nextSession: UnlockedSession = { ...cur, payload: stamped };
      latestSessionRef.current = nextSession;
      setSession(nextSession);

      const job = persistQueueRef.current.then(async () => {
        const active = latestSessionRef.current;
        if (!active || active.vaultId !== cur.vaultId) return;
        const passScheme =
          active.passphraseScheme === "passphrase-argon2id-hkdf-aes256gcm"
            ? "passphrase-argon2id-hkdf-aes256gcm"
            : "passphrase-pbkdf2-hkdf-aes256gcm";
        const envelope = active.prfSecret
          ? await encryptVaultWithPrf(stamped, active.prfSecret)
          : await encryptVaultWithPassphrase(
              stamped,
              active.passphrase ?? "",
              active.passphraseSaltB64,
              {
                scheme: passScheme,
                kdfParams: active.passphraseKdfParams,
                enforceMinLength: false,
              }
            );

        const seedFingerprint = computeSeedFingerprint(stamped.mnemonic);
        const sync = await pushEncryptedVaultToCloud({
          vaultId: active.vaultId,
          credentialId: active.credentialId,
          seedFingerprint,
          authHash: active.authHash,
          authToken: active.authToken,
          envelope,
          updatedAt: stamped.updatedAt,
        });
        setSession((prev) => {
          if (!prev || prev.vaultId !== active.vaultId) return prev;
          const updated = { ...prev, cloudSynced: sync.synced };
          latestSessionRef.current = updated;
          return updated;
        });
        if (!sync.synced) {
          if (sync.conflict) {
            flash(
              "Cloud vault has a newer update from another device (409 conflict) — reload to merge before editing."
            );
          } else {
            flash(`Saved locally — cloud sync failed (${sync.error || "retry needed"}).`);
          }
        }
        if (stamped.autoLockMinutes !== prevAutoLock) {
          void establishBrowserSession({ ...active, payload: stamped, cloudSynced: sync.synced });
        }
      });
      persistQueueRef.current = job.catch(() => {});
      await job;
    },
    [establishBrowserSession, flash]
  );

  const currentBalanceScope = activeAccount ? `${activeAccount.id}:${activeNetwork.key}` : "";
  const isInitialScopeLoading =
    Boolean(activeAccount) && (balancesScope !== currentBalanceScope || loadingBal && Object.keys(balances).length === 0);

  // Immediately clear stale balances when switching accounts or networks so the previous account's
  // balances are never shown during the fetch delay.
  useEffect(() => {
    if (!currentBalanceScope) return;
    if (balancesScope !== currentBalanceScope) {
      setBalances({});
      setLoadingBal(true);
    }
  }, [currentBalanceScope, balancesScope]);

  // Fetch balances + USD prices when account or network changes (`[C2]` preserves last-known
  // balance for the SAME account/network on transient RPC 503 instead of silently overwriting with 0!)
  const refreshBalances = useCallback(async () => {
    if (!activeAccount) return;
    const scope = `${activeAccount.id}:${activeNetwork.key}`;
    const seq = ++balanceFetchSeqRef.current;
    setLoadingBal(true);
    try {
      const [balRes, priceMap] = await Promise.all([
        fetchAllTokenBalances(
          activeNetwork,
          activeTokens,
          activeAccount.evmAddress,
          activeAccount.fortitude
        ),
        fetchSpotUsdPrices(activeTokens.map((t) => t.llamaPriceKey ?? "")),
      ]);
      // Ignore stale responses if the user switched accounts or networks mid-flight
      if (seq !== balanceFetchSeqRef.current) return;
      setBalances((prev) => {
        const sameScope = balancesScope === scope;
        const next: Record<string, bigint> = {};
        for (const tok of activeTokens) {
          if (sameScope && balRes.errors[tok.address] && tok.address in prev) {
            next[tok.address] = prev[tok.address];
          } else {
            next[tok.address] = balRes.balances[tok.address] ?? 0n;
          }
        }
        return next;
      });
      setBalancesScope(scope);
      const firstErr = Object.values(balRes.errors)[0];
      if (firstErr) {
        flash(`RPC temporarily unavailable (${firstErr}), showing last-known balance`);
      }
      setPrices((prev) => ({ ...prev, ...priceMap }));
    } finally {
      if (seq === balanceFetchSeqRef.current) {
        setLoadingBal(false);
      }
    }
  }, [activeAccount, activeNetwork, activeTokens, balancesScope, flash]);

  useEffect(() => {
    void refreshBalances();
  }, [refreshBalances]);

  // Scrub legacy global `honeypot:mcp_linked` localStorage flag on boot so a second vault on the
  // same browser never silently publishes its addresses (`WALLET-015`).
  useEffect(() => {
    try {
      localStorage.removeItem("honeypot:mcp_linked");
    } catch {}
  }, []);

  // Keep read-only public MCP account directory synced ONLY when THIS vault explicitly opted in (`payload.mcpLinked === true`).
  useEffect(() => {
    if (!session || !activeAccount) return;
    if (session.payload.mcpLinked !== true) return;
    let cancelled = false;
    void buildPublicMcpProfile({
      payload: session.payload,
      activeAccount,
      derivedAccounts,
      activeNetwork,
    })
      .then((publicProfile) => {
        if (cancelled) return;
        return fetch("/api/mcp/profile", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            vaultId: session.vaultId,
            authToken: session.authToken,
            publicProfile,
          }),
        });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [session, activeAccount, derivedAccounts, activeNetwork]);

  // Start E2E WalletConnect Engine once unlocked
  useEffect(() => {
    if (!session) return;
    const engine = new HoneypotWcWalletEngine();
    wcRef.current = engine;
    setWcSessions(engine.getSessions());
    engine.onSessionsChanged = (list) => {
      setWcSessions(list);
      const liveTopics = new Set(list.map((s) => s.sessionTopic));
      for (const compositeKey of Array.from(balanceConsentRef.current.keys())) {
        const topic = compositeKey.split(":")[0];
        if (!liveTopics.has(topic)) balanceConsentRef.current.delete(compositeKey);
      }
    };
    engine.onProposal = (p) => setWcProposal(p);
    engine.onRequest = (r) => {
      // B5 + `WALLET-007`: Fast-path answer for `fort_getShieldedBalance` uses live refs (never
      // stale closures), checks session method/chain/account authorization, and scopes consent by
      // `(sessionTopic, chainId, mode, accountId)` so sufficient != exact and switching accounts/chains
      // always re-prompts!
      if (r.method === "fort_getShieldedBalance") {
        const liveSess = engine.getSession(r.sessionTopic);
        const liveAcct = activeAccountRef.current;
        const liveNets = allNetworksRef.current;
        if (
          liveSess &&
          liveSess.methods.includes(r.method) &&
          liveSess.chains.includes(r.chainId) &&
          liveAcct?.fortitude &&
          liveSess.accounts.some(
            (a) => a.toLowerCase() === `${r.chainId}:${liveAcct.fortitude!.address}`.toLowerCase()
          )
        ) {
          try {
            const norm = normalizeShieldedBalanceRequests(r.params[0]);
            const scopeKey = `${r.sessionTopic}:${r.chainId}:${norm.mode}:${liveAcct.id}`;
            const consent = balanceConsentRef.current.get(scopeKey);
            const allDecided =
              Boolean(consent) &&
              norm.requests.every((it) => consent!.decided.has(shieldedBalanceConsentKey(it)));
            const targetNet = findNetwork(r.chainId, liveNets);
            if (allDecided && targetNet && targetNet.kind === "fortitude" && !targetNet.isComingSoon) {
              void evaluateShieldedBalances({
                network: targetNet,
                account: liveAcct.fortitude,
                requests: norm.requests,
                mode: norm.mode,
                consentedKeys: consent!.granted,
              })
                .then((balancesOut) => engine.respondToRequest(r, { result: { balances: balancesOut } }))
                .catch((err: any) =>
                  engine.respondToRequest(r, {
                    error: { code: -32603, message: err?.message || "Failed reading shielded balances" },
                  })
                );
              return;
            }
          } catch {
            // Fall through to modal validation
          }
        }
      }
      setWcRequestQueue((prev) => (prev.some((item) => item.id === r.id) ? prev : [...prev, r]));
    };
    engine.start();

    // Auto-pair if this Wallet tab was opened by a dApp via `#wc=...` (or legacy `?wc=...`)
    if (pendingWcUri) {
      const uriToUse = pendingWcUri;
      setPendingWcUri(null);
      engine
        .pairFromUri(uriToUse)
        .catch((err) => flash(err?.message || "WalletConnect pairing timed out"));
    }

    return () => {
      engine.stop();
      wcRef.current = null;
    };
  }, [session?.vaultId]);

  const handleRebindPasskey = async (passkeyName?: string) => {
    const cur = latestSessionRef.current;
    if (!cur) return;
    // Require current Passkey verification before rotating/replacing the vault Passkey.
    await authorizeDestructiveAction("Rebind passkey");
    const oldVaultId = cur.vaultId;
    const oldAuthToken = cur.authToken;
    const reg = await createPasskeyWithPrf(passkeyName || "Honeypot Wallet");
    let prf = reg.prfSecret;
    if (!prf && reg.prfSupported) {
      const auth = await authenticateWithPasskey(reg.credentialId);
      prf = auth.prfSecret;
    }
    if (!prf) throw new Error("New passkey did not return WebAuthn PRF output.");
    const { authToken, authHash } = await deriveCloudAuth(prf);
    const vaultId = `hp_${reg.credentialId.slice(0, 24)}`;
    const stampedPayload = {
      ...cur.payload,
      updatedAt: Math.max(Date.now(), (cur.payload.updatedAt || 0) + 1),
    };
    const envelope = await encryptVaultWithPrf(stampedPayload, prf);
    const seedFingerprint = computeSeedFingerprint(stampedPayload.mnemonic);
    const sync = await pushEncryptedVaultToCloud({
      vaultId,
      credentialId: reg.credentialId,
      seedFingerprint,
      authHash,
      authToken,
      previousAuthToken: oldAuthToken,
      envelope,
      updatedAt: stampedPayload.updatedAt,
    });
    if (sync.synced && oldVaultId && oldVaultId !== vaultId && oldAuthToken) {
      await deleteEncryptedVaultFromCloud({ vaultId: oldVaultId, authToken: oldAuthToken }).catch(
        () => {}
      );
    }
    cur.prfSecret?.fill(0);
    const nextUnlocked: UnlockedSession = {
      vaultId,
      credentialId: reg.credentialId,
      prfSecret: prf,
      authToken,
      authHash,
      payload: stampedPayload,
      cloudSynced: sync.synced,
    };
    latestSessionRef.current = nextUnlocked;
    setSession(nextUnlocked);
    void establishBrowserSession(nextUnlocked);
  };

  const persistSavedClaims = useCallback(
    async (incoming: SavedClaimEntry[]) => {
      if (!incoming.length) return;
      await persistPayload((prev) => {
        const existing = prev.savedClaims ?? [];
        const byComm = new Map<string, SavedClaimEntry>();
        for (const c of existing) byComm.set(c.claimCommitmentHex.toLowerCase(), c);
        for (const c of incoming) {
          const k = c.claimCommitmentHex.toLowerCase();
          const prevEntry = byComm.get(k);
          byComm.set(k, prevEntry ? { ...prevEntry, ...c } : c);
        }
        return {
          ...prev,
          savedClaims: Array.from(byComm.values())
            .sort((a, b) => b.createdAt - a.createdAt)
            .slice(0, 200),
        };
      });
    },
    [persistPayload]
  );

  const markClaimRedeemed = useCallback(
    async (claimCommitmentHex: string, txHash: string) => {
      const target = claimCommitmentHex.replace(/^0x/i, "").toLowerCase();
      await persistPayload((prev) => ({
        ...prev,
        savedClaims: (prev.savedClaims ?? []).map((c) =>
          c.claimCommitmentHex.toLowerCase() === target ? { ...c, redeemedTxHash: txHash } : c
        ),
      }));
    },
    [persistPayload]
  );

  const persistPendingVaultExit = useCallback(
    async (entry: PendingVaultExitEntry) => {
      await persistPayload((prev) => {
        const list = prev.pendingVaultExits ?? [];
        const filtered = list.filter((e) => e.id !== entry.id);
        return {
          ...prev,
          pendingVaultExits: [entry, ...filtered].slice(0, 50),
        };
      });
    },
    [persistPayload]
  );

  const autoAddFrc34Token = useCallback(
    async (net: NetworkConfig, tokenAddr: string) => {
      if (net.kind !== "fortitude" || !isValidFortAddress(tokenAddr)) return;
      const cur = latestSessionRef.current;
      if (!cur) return;
      const lower = tokenAddr.toLowerCase();
      if (
        cur.payload.customTokens.some(
          (t) => t.chainKey === net.key && t.address.toLowerCase() === lower
        )
      ) {
        return;
      }
      try {
        const meta = await detectFortTokenMetadata(net, tokenAddr);
        await persistPayload((prev) => {
          if (
            prev.customTokens.some(
              (t) => t.chainKey === net.key && t.address.toLowerCase() === lower
            )
          ) {
            return prev;
          }
          return {
            ...prev,
            customTokens: [
              ...prev.customTokens,
              {
                chainKey: net.key,
                address: tokenAddr,
                symbol: (meta.symbol || "FRC34").slice(0, 16),
                name: meta.name || meta.symbol || "Private FRC-34 Token",
                decimals: typeof meta.decimals === "number" ? meta.decimals : 18,
                kind: meta.kind,
                ...(meta.iconUrl ? { iconUrl: meta.iconUrl } : {}),
              },
            ],
          };
        });
      } catch {
        // Non-fatal
      }
    },
    [persistPayload]
  );

  const handleRedeemSavedClaimInWallet = async (claim: SavedClaimEntry) => {
    if (!activeAccount?.fortitude || activeNetwork.kind !== "fortitude") return;
    setRedeemingClaimId(claim.id);
    try {
      await authorizeDestructiveAction(`Redeem shielded claim "${claim.claimLabel}"`);
      await ensureFortZkReady();
      const [status, finality] = await Promise.all([
        getFortitudeStatus(activeNetwork),
        getFortitudeFinalityLatest(activeNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      try {
        // Try full Vault resumable exit first (internal pre-scoped label from encrypted vault — `WALLET-005` B2)
        const res = await executeResumableVaultRedeemClaim({
          network: activeNetwork,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
          vaultAddress: claim.contractAddress,
          fromPool: claim.fromContract,
          claimLabel: claim.scopedLabel,
          allowInternalPreScoped: true,
          claimNonceHex: claim.claimNonceHex,
          onStatus: (m) => flash(m),
          onPersistExit: persistPendingVaultExit,
          onMarkClaimRedeemed: markClaimRedeemed,
        });
        if (res.asset) void autoAddFrc34Token(activeNetwork, res.asset);
        flash(`Claim "${claim.claimLabel}" redeemed! (${res.tx_hashes.length} tx)`);
      } catch (vaultErr: any) {
        // Fallback: token-direct FRC-34 escrow claim (B6 shorter route)
        const [{ notes, commitments, commitmentsByEpoch }, fin2] = await Promise.all([
          getFortitudeUnspentNotes(activeNetwork, activeAccount.fortitude),
          getFortitudeFinalityLatest(activeNetwork),
        ]);
        const chosen = selectFortNotesForSpend(notes, fortShieldedCallFee(5_000_000));
        const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
          activeNetwork,
          chosen,
          fin2,
          commitments,
          commitmentsByEpoch
        );
        try {
          const built = await buildFrc34ClaimFromEscrowEnvelope({
            network: activeNetwork,
            account: activeAccount.fortitude,
            tokenAddress: claim.contractAddress,
            fromContract: claim.fromContract || "",
            claimLabel: claim.scopedLabel,
            allowInternalPreScoped: true,
            claimNonceHex: claim.claimNonceHex,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          const sub = await submitFortitudeTx(activeNetwork, built.envelope);
          await markClaimRedeemed(claim.claimCommitmentHex, sub.tx_hash);
          void autoAddFrc34Token(activeNetwork, claim.contractAddress);
          flash(`FRC-34 escrow claim "${claim.claimLabel}" redeemed! Tx ${sub.tx_hash.slice(0, 10)}…`);
        } catch {
          throw vaultErr;
        }
      }
      setTimeout(() => void refreshBalances(), 2500);
    } catch (err: any) {
      flash(err?.message || "Failed to redeem claim.");
    } finally {
      setRedeemingClaimId(null);
    }
  };

  const handleResumePendingExitInWallet = async (exitEntry: PendingVaultExitEntry) => {
    if (!activeAccount?.fortitude || activeNetwork.kind !== "fortitude") return;
    setRedeemingClaimId(exitEntry.id);
    try {
      await authorizeDestructiveAction(`Resume Vault exit "${exitEntry.claimLabel}" (${exitEntry.step})`);
      await ensureFortZkReady();
      const [status, finality] = await Promise.all([
        getFortitudeStatus(activeNetwork),
        getFortitudeFinalityLatest(activeNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      const res = await executeResumableVaultRedeemClaim({
        network: activeNetwork,
        account: activeAccount.fortitude,
        accountId: activeAccount.id,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
        vaultAddress: exitEntry.vaultAddress,
        fromPool: exitEntry.fromPool,
        claimLabel: exitEntry.claimLabel,
        allowInternalPreScoped: true,
        claimNonceHex: exitEntry.claimNonceHex,
        existingExit: exitEntry,
        onStatus: (m) => flash(m),
        onPersistExit: persistPendingVaultExit,
        onMarkClaimRedeemed: markClaimRedeemed,
      });
      if (res.asset) void autoAddFrc34Token(activeNetwork, res.asset);
      flash(`Resumed & completed Vault exit "${exitEntry.claimLabel}"!`);
      setTimeout(() => void refreshBalances(), 2500);
    } catch (err: any) {
      flash(err?.message || "Failed to resume Vault exit.");
    } finally {
      setRedeemingClaimId(null);
    }
  };

  // Handle confirmed E2E WalletConnect request in Wallet tab
  const handleConfirmWcRequest = async (options?: {
    consentedBalanceKeys?: string[];
    allowGlobalSpendSk?: boolean;
    allowedScopedTagContracts?: string[];
  }) => {
    if (!wcRequest || !wcRef.current || !activeAccount || !session) return;
    const req = wcRequest;
    const popRequest = () => setWcRequestQueue((prev) => prev.filter((item) => item.id !== req.id));
    const wcSession = wcRef.current.getSession(req.sessionTopic);
    if (!wcSession) {
      const msg = "WalletConnect session is no longer active.";
      popRequest();
      flash(msg);
      return;
    }
    if (!wcSession.methods.includes(req.method)) {
      const msg = `Method ${req.method} is not authorized in this WalletConnect session.`;
      await wcRef.current.respondToRequest(req, { error: { code: 4100, message: msg } });
      popRequest();
      flash(msg);
      return;
    }
    if (req.method !== "wallet_switchEthereumChain" && !wcSession.chains.includes(req.chainId)) {
      const msg = `Chain ${req.chainId} is not authorized in this WalletConnect session.`;
      await wcRef.current.respondToRequest(req, { error: { code: 4100, message: msg } });
      popRequest();
      flash(msg);
      return;
    }
    let targetNet: NetworkConfig | undefined;
    let result: unknown;

    const assertSessionAccountAuthorized = (caipChain: string, addr: string) => {
      const expectedCaip10 = `${caipChain}:${addr}`.toLowerCase();
      if (!wcSession.accounts.some((a) => a.toLowerCase() === expectedCaip10)) {
        throw new Error(
          `Active account (${addr}) is not authorized in this WalletConnect session for ${caipChain}. Switch back to the connected account.`
        );
      }
    };

    if (req.method !== "wallet_switchEthereumChain") {
      await authorizeDestructiveAction(`Approve ${req.method} for ${req.peer.name}`);
    }

    if (req.method === "fort_signTransaction") {
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      const rawTxObj = req.params[0] as any;
      const explicitFortFrom = rawTxObj?.from ?? rawTxObj?.sender;
      if (
        explicitFortFrom !== undefined &&
        explicitFortFrom !== null &&
        String(explicitFortFrom).trim().toLowerCase() !==
          activeAccount.fortitude.address.toLowerCase()
      ) {
        throw new Error(
          `Transaction sender (${String(explicitFortFrom)}) does not match active Fortitude account (${activeAccount.fortitude.address}).`
        );
      }
      if (activeNetwork.kind !== "fortitude") {
        const msg = `Active Honeypot network (${activeNetwork.caip2}) is not a Fortitude network. Switch networks before signing.`;
        await wcRef.current.respondToRequest(req, { error: { code: 4902, message: msg } });
        popRequest();
        flash(msg);
        return;
      }
      const [status, finality] = await Promise.all([
        getFortitudeStatus(activeNetwork),
        getFortitudeFinalityLatest(activeNetwork),
      ]);
      const validation = validateFortSignTransactionRequest({
        reqChainId: req.chainId,
        sessionChains: wcRef.current.getSession(req.sessionTopic)?.chains,
        peerUrl: req.peer.url,
        txObj: req.params[0],
        allNetworks,
        activeNetwork,
        liveStatus: status,
        liveFinality: finality,
      });
      if (!validation.ok) {
        await wcRef.current.respondToRequest(req, {
          error: { code: validation.code, message: validation.error },
        });
        popRequest();
        flash(validation.error);
        return;
      }
      const validatedNet =
        allNetworks.find(
          (n) =>
            n.kind === "fortitude" &&
            n.key === validation.network.key &&
            n.chainId === validation.chainId
        ) ?? undefined;
      if (!validatedNet) {
        const msg = `Unsupported Fortitude chain: ${req.chainId}. Implicit chain fallback is disallowed.`;
        await wcRef.current.respondToRequest(req, { error: { code: 4902, message: msg } });
        popRequest();
        flash(msg);
        return;
      }
      targetNet = validatedNet;
      await ensureFortZkReady();
      let patchedPayload = validation.dataBytes;
      let derivedClaimsOut: Array<Record<string, any>> = [];
      if (validation.derivedSlots?.length || validation.payoutSlots?.length) {
        const patched = await patchCalldataWithSlots({
          network: validatedNet,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          rawPayload: validation.dataBytes,
          origin: req.peer.url || req.peer.name,
          derivedSlots: validation.derivedSlots,
          payoutSlots: validation.payoutSlots,
        });
        patchedPayload = patched.payload;
        derivedClaimsOut = patched.claims;
        if (patched.savedClaimsToPersist.length > 0) {
          await persistSavedClaims(patched.savedClaimsToPersist);
        }
      }
      let submittedTxHash = "";
      if (patchedPayload.length > 0 && validation.sponsored && validation.sponsorUrl) {
        const attachedValue = validation.value;
        const liveHeight = Number((status as any)?.finalized_height ?? (status as any)?.height ?? 0);
        if (attachedValue === 0n) {
          // Layer 1 FIP-103 Mode B0: zero-note authenticated caller_tag STARK (works with 0 FORT / 0 notes!).
          const env = buildFortZeroNoteSponsoredContractCall({
            account: activeAccount.fortitude,
            contractAddress: validation.to,
            payload: patchedPayload,
            gasLimit: validation.gasLimit,
            scoped: true,
            chainId: validation.chainId,
            genesisHash: validation.genesisHash,
          });
          const feeSponsor = await requestFortFeeSponsor({
            sponsorUrl: validation.sponsorUrl,
            unsignedBody: env.body,
            genesisHash: validation.genesisHash,
            liveHeight,
          });
          env.body.kind.Shielded.fee_sponsor = feeSponsor;
          const submitted = await submitFortitudeTx(validatedNet, env);
          submittedTxHash = submitted.tx_hash;
        } else {
          // Layer 1 FIP-103 Mode B: attached FORT value comes from user notes, 0 FORT network fee paid by sponsor.
          const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(validatedNet, activeAccount.fortitude);
          const chosen = selectFortNotesForSpend(notes, attachedValue);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            validatedNet,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
          );
          const env = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: validation.to,
            payload: patchedPayload,
            fee: 0n,
            attachedValue,
            disclosedValue: attachedValue,
            gasLimit: validation.gasLimit,
            anchorRoot,
            chainId: validation.chainId,
            genesisHash: validation.genesisHash,
          });
          const feeSponsor = await requestFortFeeSponsor({
            sponsorUrl: validation.sponsorUrl,
            unsignedBody: env.body,
            genesisHash: validation.genesisHash,
            liveHeight,
          });
          env.body.kind.Shielded.fee_sponsor = feeSponsor;
          const submitted = await submitFortitudeTx(validatedNet, env);
          submittedTxHash = submitted.tx_hash;
        }
      } else {
        const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(validatedNet, activeAccount.fortitude);
        if (patchedPayload.length > 0) {
          const attachedValue = validation.value;
          const callFee = fortShieldedCallFee(validation.gasLimit);
          const chosen = selectFortNotesForSpend(notes, callFee + attachedValue);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            validatedNet,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
          );
          const env = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: validation.to,
            payload: patchedPayload,
            attachedValue,
            // FIP-115 (Protocol V11+) supports disclosed_value > 0 when attaching native FORT to custody contracts.
            disclosedValue: attachedValue > 0n ? attachedValue : null,
            gasLimit: validation.gasLimit,
            anchorRoot,
            chainId: validation.chainId,
            genesisHash: validation.genesisHash,
          });
          const submitted = await submitFortitudeTx(validatedNet, env);
          submittedTxHash = submitted.tx_hash;
        } else {
          const chosen = selectFortNotesForSpend(notes, validation.value + FORT_SHIELDED_TRANSFER_FEE);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            validatedNet,
            chosen,
            finality,
            commitments,
            commitmentsByEpoch
          );
          const env = buildFortShieldedTransfer({
            account: activeAccount.fortitude,
            spends,
            recipientStr: validation.to,
            amount: validation.value,
            anchorRoot,
            chainId: validation.chainId,
            genesisHash: validation.genesisHash,
          });
          const submitted = await submitFortitudeTx(validatedNet, env);
          submittedTxHash = submitted.tx_hash;
        }
      }
      result =
        derivedClaimsOut.length > 0
          ? { tx_hash: submittedTxHash, claims: derivedClaimsOut }
          : submittedTxHash;
    } else if (req.method === "personal_sign") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "evm") {
        throw new Error(`Unsupported EVM chain for personal_sign: ${req.chainId}`);
      }
      if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
        throw new Error("Active account has no EVM key.");
      }
      assertSessionAccountAuthorized(req.chainId, activeAccount.evmAddress);
      if (
        typeof req.params[1] === "string" &&
        req.params[1].trim() &&
        req.params[1].trim().toLowerCase() !== activeAccount.evmAddress.toLowerCase()
      ) {
        throw new Error(
          `personal_sign signer (${req.params[1]}) does not match active EVM account (${activeAccount.evmAddress}).`
        );
      }
      const rawMsg = String(req.params[0] ?? "");
      result = await signPersonalMessage(activeAccount.evmPrivateKeyHex, rawMsg);
    } else if (req.method === "eth_signTypedData_v4" || req.method === "eth_signTypedData") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "evm") {
        throw new Error(`Unsupported EVM chain for ${req.method}: ${req.chainId}`);
      }
      if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
        throw new Error("Active account has no EVM key.");
      }
      assertSessionAccountAuthorized(req.chainId, activeAccount.evmAddress);
      if (
        req.params.length >= 2 &&
        typeof req.params[0] === "string" &&
        req.params[0].trim().startsWith("0x") &&
        req.params[0].trim().toLowerCase() !== activeAccount.evmAddress.toLowerCase()
      ) {
        throw new Error(
          `${req.method} signer (${req.params[0]}) does not match active EVM account (${activeAccount.evmAddress}).`
        );
      }
      const rawTyped = (req.params[1] ?? req.params[0]) as any;
      const parsedTyped = typeof rawTyped === "string" ? JSON.parse(rawTyped) : rawTyped;
      if (parsedTyped?.domain?.chainId !== undefined && parsedTyped?.domain?.chainId !== null) {
        const domainChainId = Number(parsedTyped.domain.chainId);
        if (!Number.isSafeInteger(domainChainId) || domainChainId !== targetNet.chainId) {
          throw new Error(
            `Typed data domain chainId (${String(parsedTyped.domain.chainId)}) does not match requested chain (${targetNet.chainId}).`
          );
        }
      }
      result = await signTypedDataV4(activeAccount.evmPrivateKeyHex, parsedTyped);
    } else if (req.method === "wallet_switchEthereumChain") {
      const hexId = (req.params[0] as any)?.chainId;
      const numId = typeof hexId === "string" ? parseInt(hexId, 16) : Number(hexId);
      const found = findNetwork(numId, allNetworks);
      if (!found) throw new Error(`Unsupported chainId ${numId}`);
      if (!wcSession.chains.includes(found.caip2)) {
        throw new Error(`Chain ${found.caip2} is not authorized in this WalletConnect session.`);
      }
      targetNet = found;
      await persistPayload((prev) => ({ ...prev, activeChainKey: found.key }));
      result = null;
    } else if (req.method === "eth_sendTransaction") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "evm") {
        throw new Error(`Unsupported EVM chain for eth_sendTransaction: ${req.chainId}`);
      }
      if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
        throw new Error("Active account has no EVM key.");
      }
      assertSessionAccountAuthorized(req.chainId, activeAccount.evmAddress);
      const txObj = (req.params[0] ?? {}) as any;
      if (
        txObj.from !== undefined &&
        txObj.from !== null &&
        String(txObj.from).trim().toLowerCase() !== activeAccount.evmAddress.toLowerCase()
      ) {
        throw new Error(
          `Transaction sender (${String(txObj.from)}) does not match active EVM account (${activeAccount.evmAddress}).`
        );
      }
      const to = txObj.to as `0x${string}` | undefined;
      const value = txObj.value ? BigInt(txObj.value) : 0n;
      if (value < 0n) throw new Error("Transaction value must be non-negative.");
      const data = (txObj.data || "0x") as `0x${string}`;
      const params = await getEvmTxParams(targetNet, activeAccount.evmAddress, {
        to,
        value,
        data,
      });
      let boundedGas = params.gas;
      if (txObj.gas !== undefined && txObj.gas !== null && txObj.gas !== "") {
        const reqGas = BigInt(txObj.gas);
        if (reqGas <= 0n || reqGas > MAX_WC_EVM_GAS_LIMIT) {
          throw new Error(
            `Requested EVM gas limit (${reqGas.toString()}) is outside safe bounds (1..${MAX_WC_EVM_GAS_LIMIT.toString()}).`
          );
        }
        boundedGas = reqGas;
      }
      const signed = await signEvmTransaction(activeAccount.evmPrivateKeyHex, {
        chainId: targetNet.chainId,
        to,
        value,
        data,
        nonce: params.nonce,
        gas: boundedGas,
        maxFeePerGas: params.maxFeePerGas,
        maxPriorityFeePerGas: params.maxPriorityFeePerGas,
      });
      result = await broadcastEvmRawTx(targetNet, signed);
    } else if (req.method === "fort_signMessage") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "fortitude") {
        throw new Error(`Unsupported Fortitude chain for fort_signMessage: ${req.chainId}`);
      }
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      if (
        typeof req.params[1] === "string" &&
        req.params[1].trim() &&
        req.params[1].trim().toLowerCase() !== activeAccount.fortitude.address.toLowerCase()
      ) {
        throw new Error(
          `fort_signMessage signer (${req.params[1]}) does not match active Fortitude account (${activeAccount.fortitude.address}).`
        );
      }
      const sig = signFortMessage(activeAccount.fortitude.secretKey, String(req.params[0] ?? ""));
      result = `0x${bytesToHex(sig)}`;
    } else if (req.method === "fort_signScopedPermit") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "fortitude" || targetNet.isComingSoon) {
        throw new Error(`Unsupported live Fortitude chain for fort_signScopedPermit: ${req.chainId}`);
      }
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      const p = (req.params[0] ?? {}) as Record<string, any>;
      const tokenAddress = String(p.token_address ?? p.tokenAddress ?? "").trim();
      const spenderAddress = String(p.spender_address ?? p.spenderAddress ?? "").trim();
      if (!isValidFortAddress(tokenAddress) || !isValidFortAddress(spenderAddress)) {
        throw new Error("fort_signScopedPermit requires valid fort1... token_address and spender_address.");
      }
      const maxAmount = BigInt(String(p.max_amount ?? p.maxAmount ?? "0"));
      const exactAmount =
        p.amount !== undefined && p.amount !== null && p.amount !== ""
          ? BigInt(String(p.amount))
          : maxAmount;
      const expiryMs = Number(p.expiry_ms ?? p.expiryMs ?? Date.now() + 1_800_000);
      await ensureFortZkReady();
      const [status, finality] = await Promise.all([
        getFortitudeStatus(targetNet),
        getFortitudeFinalityLatest(targetNet),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      if (identity.chainId !== targetNet.chainId) {
        throw new Error(`RPC chain_id ${identity.chainId} != ${targetNet.chainId}`);
      }
      if (targetNet.genesisHash) {
        const pinned = normalizeGenesisHash(targetNet.genesisHash);
        if (!pinned || pinned !== identity.genesisHash) {
          throw new Error("RPC genesis_hash mismatch.");
        }
      }
      let finalCallbackDataHex: string | undefined =
        p.callback_data_hex ?? p.callbackDataHex;
      let permitClaimsOut: Array<Record<string, any>> = [];
      const rawPermitDerived = p.derived_slots ?? p.derivedSlots;
      const rawPermitPayout = p.payout_slots ?? p.payoutSlots;
      const rawPermitScopedTags = p.scoped_tag_slots ?? p.scopedTagSlots;
      if (rawPermitDerived || rawPermitPayout || rawPermitScopedTags) {
        const cleanCb = String(finalCallbackDataHex ?? "").trim().replace(/^0x/i, "");
        if (!cleanCb || cleanCb.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleanCb)) {
          throw new Error(
            "fort_signScopedPermit requires valid hex callback_data_hex when derived_slots/payout_slots/scoped_tag_slots are provided."
          );
        }
        const rawCbBytes = hexToBytes(cleanCb);
        const slotCheck = validateSlotSpecsForBytes(
          rawCbBytes,
          rawPermitDerived,
          rawPermitPayout,
          rawPermitScopedTags,
          0
        );
        if (!slotCheck.ok) {
          throw new Error(slotCheck.error);
        }
        const patchedCb = await patchCalldataWithSlots({
          network: targetNet,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          rawPayload: rawCbBytes,
          origin: req.peer.url || req.peer.name,
          derivedSlots: slotCheck.derivedSlots,
          payoutSlots: slotCheck.payoutSlots,
          scopedTagSlots: slotCheck.scopedTagSlots,
          minOffset: 0,
        });
        // Persist derived claims to encrypted vault BEFORE broadcasting/returning permit (`WALLET-001`, `R4-6`)
        if (patchedCb.savedClaimsToPersist.length > 0) {
          await persistSavedClaims(patchedCb.savedClaimsToPersist);
        }
        finalCallbackDataHex = bytesToHex(patchedCb.payload);
        permitClaimsOut = patchedCb.claims;
      }
      const permit = await buildFrc2634ScopedPermit({
        network: targetNet,
        account: activeAccount.fortitude,
        chainId: identity.chainId,
        genesisHashHex: identity.genesisHash,
        tokenAddress,
        spenderAddress,
        maxAmount,
        amount: exactAmount,
        expiryMs,
        callbackDataHex: finalCallbackDataHex,
        operationHashHex:
          permitClaimsOut.length > 0 || rawPermitDerived || rawPermitPayout || rawPermitScopedTags
            ? undefined
            : p.operation_hash_hex ?? p.operationHashHex,
      });
      if (p.submit === true) {
        const gasLimit = Math.min(
          10_000_000,
          Math.max(100_000, Number(p.gas_limit ?? p.gasLimit ?? 6_000_000))
        );
        const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(
          targetNet,
          activeAccount.fortitude
        );
        const fee = fortShieldedCallFee(gasLimit);
        const chosen = selectFortNotesForSpend(notes, fee);
        const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
          targetNet,
          chosen,
          finality,
          commitments,
          commitmentsByEpoch
        );
        const env = buildFortShieldedContractCall({
          account: activeAccount.fortitude,
          spends,
          contractAddress: tokenAddress,
          payload: hexToBytes(permit.calldata_hex),
          attachedValue: 0n,
          fee,
          gasLimit,
          scoped: false,
          anchorRoot,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
        });
        const submitted = await submitFortitudeTx(targetNet, env);
        // Keep relay reply compact (< 1 KiB) so /api/wc/publish never drops it with 413
        result = {
          tx_hash: submitted.tx_hash,
          permit_nf_hex: permit.permit_nf_hex,
          operation_hash_hex: permit.operation_hash_hex,
          spender_hash_hex: permit.spender_hash_hex,
          token_address: permit.token_address,
          spender_address: permit.spender_address,
          amount: permit.amount,
          max_amount: permit.max_amount,
          expiry_ms: permit.expiry_ms,
          verifier_id_hex: permit.verifier_id_hex,
          ...(permitClaimsOut.length > 0 ? { claims: permitClaimsOut } : {}),
        };
      } else {
        // Omit duplicate `zk_proof_hex` (already embedded inside `calldata_hex`) to halve relay payload size
        const { zk_proof_hex: _omitDup, ...compactPermit } = permit;
        result =
          permitClaimsOut.length > 0
            ? { ...compactPermit, claims: permitClaimsOut }
            : compactPermit;
      }
    } else if (req.method === "fort_getClaimCommitment") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "fortitude" || targetNet.isComingSoon) {
        throw new Error(`Unsupported live Fortitude chain for fort_getClaimCommitment: ${req.chainId}`);
      }
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      const p = (req.params[0] ?? {}) as Record<string, any>;
      const contractAddress = String(p.contract_address ?? p.contractAddress ?? "").trim();
      const claimLabel = String(p.claim_label ?? p.claimLabel ?? "").trim();
      if (!isValidFortAddress(contractAddress)) {
        throw new Error("fort_getClaimCommitment requires a valid fort1... contract_address.");
      }
      const computed = await computeWalletClaimCommitment({
        network: targetNet,
        account: activeAccount.fortitude,
        contractAddress,
        claimLabel,
        origin: req.peer.url || req.peer.name,
        claimNonceHex: p.claim_nonce_hex ?? p.claimNonceHex,
      });
      await persistSavedClaims([
        {
          id: `claim_${targetNet.chainId}_${computed.claimCommitmentHex.slice(0, 16)}`,
          chainId: targetNet.chainId,
          accountId: activeAccount.id,
          contractAddress,
          kind: "vault",
          origin: req.peer.url || req.peer.name,
          claimLabel: computed.claimLabel,
          scopedLabel: computed.scopedLabel,
          domainSepHex: computed.domainSepHex,
          claimNonceHex: computed.claimNonceHex,
          claimCommitmentHex: computed.claimCommitmentHex,
          createdAt: Date.now(),
        },
      ]);
      result = {
        claim_commitment_hex: computed.claimCommitmentHex,
        claim_nonce_hex: computed.claimNonceHex,
        claim_label: computed.claimLabel,
        domain_sep_hex: computed.domainSepHex,
      };
    } else if (req.method === "fort_getShieldedBalance") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "fortitude" || targetNet.isComingSoon) {
        throw new Error(`Unsupported live Fortitude chain for fort_getShieldedBalance: ${req.chainId}`);
      }
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      const norm = normalizeShieldedBalanceRequests(req.params[0]);
      const scopeKey = `${req.sessionTopic}:${req.chainId}:${norm.mode}:${activeAccount.id}`;
      const consentState = balanceConsentRef.current.get(scopeKey) ?? {
        granted: new Set<string>(),
        decided: new Set<string>(),
      };
      const approvedNow = new Set(options?.consentedBalanceKeys ?? []);
      for (const it of norm.requests) {
        const k = shieldedBalanceConsentKey(it);
        consentState.decided.add(k);
        if (approvedNow.has(k)) consentState.granted.add(k);
        else consentState.granted.delete(k);
      }
      balanceConsentRef.current.set(scopeKey, consentState);
      const balancesOut = await evaluateShieldedBalances({
        network: targetNet,
        account: activeAccount.fortitude,
        requests: norm.requests,
        mode: norm.mode,
        consentedKeys: consentState.granted,
      });
      result = { balances: balancesOut };
    } else if (req.method === "fort_proveAndCallL2") {
      targetNet = findNetwork(req.chainId, allNetworks);
      if (!targetNet || targetNet.kind !== "fortitude" || targetNet.isComingSoon) {
        throw new Error(`Unsupported live Fortitude chain for fort_proveAndCallL2: ${req.chainId}`);
      }
      if (!activeAccount.fortitude) throw new Error("Active account has no Fortitude key.");
      assertSessionAccountAuthorized(req.chainId, activeAccount.fortitude.address);
      const p = (req.params[0] ?? {}) as Record<string, any>;
      const actionType = String(p.action_type ?? p.actionType ?? "").trim();
      const contractAddress = String(p.contract_address ?? p.contractAddress ?? "").trim();
      if (!isValidFortAddress(contractAddress)) {
        throw new Error("fort_proveAndCallL2 requires a valid fort1... contract_address.");
      }
      const sp = (p.params ?? {}) as Record<string, any>;
      const gasLimit = Math.min(
        10_000_000,
        Math.max(100_000, Number(p.gas_limit ?? p.gasLimit ?? 6_000_000))
      );
      const attached = sp.attached_value_base_units
        ? BigInt(String(sp.attached_value_base_units))
        : 0n;
      const peerOrigin = req.peer.url || req.peer.name;
      await ensureFortZkReady();
      const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
        getFortitudeUnspentNotes(targetNet, activeAccount.fortitude),
        getFortitudeStatus(targetNet),
        getFortitudeFinalityLatest(targetNet),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      if (identity.chainId !== targetNet.chainId) {
        throw new Error(`RPC chain_id ${identity.chainId} != ${targetNet.chainId}`);
      }
      if (targetNet.genesisHash) {
        const pinned = normalizeGenesisHash(targetNet.genesisHash);
        if (!pinned || pinned !== identity.genesisHash) {
          throw new Error("RPC genesis_hash mismatch.");
        }
      }

      if (actionType === "fortswap_redeem_claim") {
        const redeemRes = await executeResumableVaultRedeemClaim({
          network: targetNet,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
          vaultAddress: contractAddress,
          fromPool: String(sp.from_pool ?? sp.fromPool ?? ""),
          claimLabel: String(sp.claim_label ?? sp.claimLabel ?? ""),
          origin: peerOrigin,
          claimNonceHex: sp.claim_nonce_hex ?? sp.claimNonceHex,
          claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
          gasLimit,
          onStatus: (m) => flash(m),
          onPersistExit: persistPendingVaultExit,
          onMarkClaimRedeemed: markClaimRedeemed,
        });
        if (redeemRes.asset) void autoAddFrc34Token(targetNet, redeemRes.asset);
        result = {
          tx_hashes: redeemRes.tx_hashes,
          tx_hash: redeemRes.tx_hashes[redeemRes.tx_hashes.length - 1] || "",
          asset: redeemRes.asset,
          amount_base_units: redeemRes.amount_base_units,
        };
      } else {
        const fee = fortShieldedCallFee(gasLimit);
        const chosen = selectFortNotesForSpend(notes, attached + fee);
        const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
          targetNet,
          chosen,
          finality,
          commitments,
          commitmentsByEpoch
        );

        let env;
        let verifierIdHex = "";
        let codeHash = "";
        let extraRes: Record<string, unknown> = {};
        if (actionType === "frc34_transfer") {
          env = await buildFrc34ShieldedTransferEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            contractAddress,
            recipientShieldedAddress: String(sp.recipient),
            amount: BigInt(String(sp.amount_base_units ?? sp.amount ?? "0")),
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
        } else if (actionType === "frc34_mint") {
          const built = await buildFrc34MintEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            contractAddress,
            amount: sp.amount_base_units ?? sp.amount ? BigInt(String(sp.amount_base_units ?? sp.amount)) : undefined,
            testnetMinterSeedHex: sp.testnet_minter_seed_hex ?? sp.testnetMinterSeedHex,
            recipientShieldedAddress: sp.recipient ? String(sp.recipient) : undefined,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
          extraRes = { amount_base_units: built.amount.toString() };
          void autoAddFrc34Token(targetNet, contractAddress);
        } else if (actionType === "frc34_deposit_to_escrow") {
          const built = await buildFrc34DepositToEscrowEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            tokenAddress: contractAddress,
            targetContract: String(sp.target_contract ?? sp.targetContract),
            depositCommitmentHex: String(sp.deposit_commitment_hex ?? sp.depositCommitmentHex),
            amount: BigInt(String(sp.amount_base_units ?? sp.amount ?? "0")),
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
        } else if (actionType === "frc34_claim_from_escrow") {
          const built = await buildFrc34ClaimFromEscrowEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            tokenAddress: contractAddress,
            fromContract: String(sp.from_contract ?? sp.fromContract ?? ""),
            claimLabel: sp.claim_label ?? sp.claimLabel,
            origin: peerOrigin,
            claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
            claimNonceHex: sp.claim_nonce_hex ?? sp.claimNonceHex,
            amount:
              sp.amount_base_units ?? sp.amount
                ? BigInt(String(sp.amount_base_units ?? sp.amount))
                : undefined,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
          extraRes = { amount_base_units: built.amount.toString() };
          void autoAddFrc34Token(targetNet, contractAddress);
        } else if (actionType === "fortswap_claim_to_vault_note") {
          const built = await buildVaultClaimToNoteEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            vaultAddress: contractAddress,
            fromPool: String(sp.from_pool ?? sp.fromPool ?? ""),
            claimLabel: sp.claim_label ?? sp.claimLabel,
            origin: peerOrigin,
            claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
            claimNonceHex: sp.claim_nonce_hex ?? sp.claimNonceHex,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
          extraRes = {
            asset: built.assetAddress,
            amount_base_units: built.amount.toString(),
          };
        } else if (actionType === "fortswap_vault_withdraw") {
          const built = await buildVaultWithdrawEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            vaultAddress: contractAddress,
            assetAddress: String(sp.asset),
            amount: BigInt(String(sp.amount_base_units ?? sp.amount ?? "0")),
            recipientOrClaimHex: sp.recipient_or_claim_hex ?? sp.recipientOrClaimHex,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          // Persist FRC-34 token escrow claim BEFORE broadcasting step 1 so it is never lost (`WALLET-001`, `WALLET-005` B2)
          if (built.tokenClaim) {
            await persistSavedClaims([
              {
                id: `claim_${targetNet.chainId}_${built.tokenClaim.claimCommitmentHex.slice(0, 16)}`,
                chainId: targetNet.chainId,
                accountId: activeAccount.id,
                contractAddress: String(sp.asset),
                fromContract: contractAddress,
                kind: "frc34",
                origin: peerOrigin,
                claimLabel: built.tokenClaim.claimLabel,
                scopedLabel: built.tokenClaim.claimLabel,
                domainSepHex: built.tokenClaim.domainSepHex,
                claimNonceHex: built.tokenClaim.claimNonceHex,
                claimCommitmentHex: built.tokenClaim.claimCommitmentHex,
                createdAt: Date.now(),
              },
            ]);
          }
          const sub1 = await submitFortitudeTx(targetNet, built.envelope);
          let settleTxHash: string | undefined;
          if (
            sp.settle_to_wallet === true &&
            built.assetKind === VAULT_KIND_FRC34_ESCROW &&
            built.tokenClaim
          ) {
            await waitForFortitudeTxReceipt(targetNet, sub1.tx_hash, 60_000, 2_000);
            const [{ notes: n2, commitments: c2, commitmentsByEpoch: cbe2 }, fin2] = await Promise.all([
              getFortitudeUnspentNotes(targetNet, activeAccount.fortitude),
              getFortitudeFinalityLatest(targetNet),
            ]);
            const sel2 = selectFortNotesForSpend(n2, fortShieldedCallFee(gasLimit));
            const { anchorRoot: ar2, spends: sp2 } = await fetchFortConsistentMerklePaths(
              targetNet,
              sel2,
              fin2,
              c2,
              cbe2
            );
            const settleBuilt = await buildVaultSettleFrc34Envelope({
              network: targetNet,
              account: activeAccount.fortitude,
              tokenAddress: String(sp.asset),
              vaultAddress: contractAddress,
              fromContract: String(sp.from_contract ?? sp.fromContract ?? contractAddress),
              claimLabel: built.tokenClaim.claimLabel,
              claimNonceHex: built.tokenClaim.claimNonceHex,
              amount: built.amount,
              l1Spends: sp2,
              l1AnchorRoot: ar2,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              gasLimit,
            });
            const sub2 = await submitFortitudeTx(targetNet, settleBuilt.envelope);
            settleTxHash = sub2.tx_hash;
            void autoAddFrc34Token(targetNet, String(sp.asset));
          }
          result = {
            tx_hash: sub1.tx_hash,
            ...(settleTxHash ? { settle_tx_hash: settleTxHash } : {}),
            amount_base_units: built.amount.toString(),
            verifier_id_hex: built.verifierIdHex,
            code_hash: built.codeHash,
          };
          env = null;
        } else if (actionType === "verified_l2_call") {
          const built = await buildVerifiedGenericL2CallEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            params: {
              contractAddress,
              functionName: String(sp.function_name ?? sp.functionName),
              args: sp.args,
              calldataPrefixHex:
                sp.calldata_prefix_hex ?? sp.calldataPrefixHex
                  ? String(sp.calldata_prefix_hex ?? sp.calldataPrefixHex)
                  : undefined,
              calldataSlots: sp.calldata_slots ?? sp.calldataSlots,
              privateDigests: sp.private_digests ?? sp.privateDigests,
              privateU128s: sp.private_u128s ?? sp.privateU128s,
              privateBools: sp.private_bools ?? sp.privateBools,
              privateMerklePaths: sp.private_merkle_paths ?? sp.privateMerklePaths,
              publicBytes32: sp.public_bytes32 ?? sp.publicBytes32,
              publicU128s: sp.public_u128s ?? sp.publicU128s,
              publicU64s: sp.public_u64s ?? sp.publicU64s,
              gasLimit,
              scoped: sp.scoped !== false,
              attachedValue: attached,
              origin: peerOrigin,
              allowGlobalSpendSk: Boolean(options?.allowGlobalSpendSk),
              allowedScopedTagContracts: options?.allowedScopedTagContracts ?? [],
            },
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
          extraRes = { public_inputs: built.publicInputs };
        } else {
          throw new Error(`Unsupported fort_proveAndCallL2 action_type: ${actionType}`);
        }
        if (env) {
          const submitted = await submitFortitudeTx(targetNet, env);
          result = {
            tx_hash: submitted.tx_hash,
            verifier_id_hex: verifierIdHex,
            code_hash: codeHash,
            ...extraRes,
          };
        }
      }
    } else {
      throw new Error(`Unsupported WalletConnect method: ${req.method}`);
    }

    await wcRef.current.respondToRequest(req, { result });
    await persistPayload((prev) => ({
      ...prev,
      activity: [
        {
          id: `wc_${Date.now()}`,
          ts: Date.now(),
          chainKey: targetNet!.key,
          chainName: targetNet!.shortName,
          type: "wc" as const,
          summary: `${req.peer.name}: ${req.method}`,
          amount: "",
          symbol: targetNet!.symbol,
          from:
            targetNet!.kind === "fortitude"
              ? activeAccount.fortitude?.address ?? ""
              : activeAccount.evmAddress ?? "",
          txHash:
            typeof result === "string"
              ? result
              : typeof (result as any)?.tx_hash === "string"
                ? String((result as any).tx_hash)
                : undefined,
          status: "confirmed" as const,
        },
        ...prev.activity,
      ].slice(0, 60),
    }));
    popRequest();
    flash(`Confirmed ${req.method} for ${req.peer.name}`);
  };

  const handlePassConfirmSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passConfirmReq) return;
    const cur = latestSessionRef.current;
    if (!cur) {
      const req = passConfirmReq;
      setPassConfirmReq(null);
      req.reject(new Error("Honeypot is locked."));
      return;
    }
    setPassConfirmBusy(true);
    setPassConfirmErr(null);
    try {
      let ok = false;
      if (cur.passphrase) {
        ok = constantTimeStringEqual(passConfirmInput, cur.passphrase);
      } else if (cur.payload.revealPassphrase) {
        ok = await verifyRevealPassphrase(passConfirmInput, cur.payload.revealPassphrase);
      }
      if (!ok) {
        setPassConfirmErr("Incorrect vault passphrase.");
        setPassConfirmBusy(false);
        return;
      }
      const req = passConfirmReq;
      setPassConfirmReq(null);
      setPassConfirmInput("");
      setPassConfirmBusy(false);
      req.resolve();
    } catch (err: any) {
      setPassConfirmErr(err?.message || "Passphrase verification failed.");
      setPassConfirmBusy(false);
    }
  };

  const passConfirmModal = passConfirmReq ? (
    <div
      className="hp-modal-backdrop"
      style={{ zIndex: 1200 }}
      onClick={() => {
        if (passConfirmBusy) return;
        const req = passConfirmReq;
        setPassConfirmReq(null);
        setPassConfirmInput("");
        req.reject(new Error("Action cancelled by user."));
      }}
    >
      <div className="hp-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 400 }}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Lock size={17} color="#f5a623" />
            Confirm Vault Passphrase
          </div>
          <button
            className="hp-icon-btn"
            disabled={passConfirmBusy}
            onClick={() => {
              const req = passConfirmReq;
              setPassConfirmReq(null);
              setPassConfirmInput("");
              req.reject(new Error("Action cancelled by user."));
            }}
            aria-label="Cancel"
          >
            <X size={16} />
          </button>
        </div>
        <form className="hp-modal-body" onSubmit={handlePassConfirmSubmit}>
          <div className="hp-alert" style={{ fontSize: "0.78rem", marginBottom: 10 }}>
            Re-enter your vault passphrase to authorize: <strong>{passConfirmReq.actionLabel}</strong>
          </div>
          {passConfirmErr && <div className="hp-alert error">{passConfirmErr}</div>}
          <div className="hp-field">
            <input
              type="password"
              className="hp-input"
              placeholder="Vault passphrase"
              value={passConfirmInput}
              onChange={(e) => setPassConfirmInput(e.target.value)}
              autoFocus
              required
            />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            <button
              type="button"
              className="hp-btn-secondary"
              disabled={passConfirmBusy}
              onClick={() => {
                const req = passConfirmReq;
                setPassConfirmReq(null);
                setPassConfirmInput("");
                req.reject(new Error("Action cancelled by user."));
              }}
            >
              Cancel
            </button>
            <button type="submit" className="hp-btn-primary" disabled={passConfirmBusy}>
              {passConfirmBusy ? "Verifying..." : "Confirm"}
            </button>
          </div>
        </form>
      </div>
    </div>
  ) : null;

  const pathname = typeof window !== "undefined" ? window.location.pathname : "/";
  const isOracleBridge = pathname.startsWith("/oracle-bridge");
  const isDeployRoute = pathname === "/deploy" || pathname.startsWith("/deploy/");
  const isActionRoute = pathname === "/action" || pathname.startsWith("/action/");
  const isOAuthAuthorizeRoute = pathname === "/oauth/authorize";

  if (isDeployRoute) {
    return (
      <>
      <DeployIntentPanel
        unlocked={Boolean(session && activeAccount)}
        activeAccount={activeAccount}
        derivedAccounts={derivedAccounts}
        allNetworks={allNetworks}
        onSelectAccount={(accountId) => {
          void persistPayload((prev) => ({ ...prev, activeAccountId: accountId }));
        }}
        onAuthorizeAction={authorizeDestructiveAction}
        onLock={() => lockWallet("Honeypot locked.")}
        onRecordActivity={(entry) => {
          void persistPayload((prev) => ({
            ...prev,
            activity: [
              {
                id: `deploy_${Date.now()}`,
                ts: Date.now(),
                chainKey: entry.chainKey,
                chainName: entry.chainName,
                type: "send" as const,
                summary: entry.summary,
                amount: entry.amount,
                symbol: entry.symbol,
                from: entry.from,
                txHash: entry.txHash,
                status: "confirmed" as const,
              },
              ...prev.activity,
            ].slice(0, 60),
          }));
        }}
      >
        <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />
      </DeployIntentPanel>
      {passConfirmModal}
      </>
    );
  }

  if (isActionRoute) {
    return (
      <>
      <ActionIntentPanel
        unlocked={Boolean(session && activeAccount)}
        vaultId={session?.vaultId}
        authToken={session?.authToken}
        activeAccount={activeAccount}
        derivedAccounts={derivedAccounts}
        allNetworks={allNetworks}
        onSelectAccount={(accountId) => {
          void persistPayload((prev) => ({ ...prev, activeAccountId: accountId }));
        }}
        onAuthorizeAction={authorizeDestructiveAction}
        onLock={() => lockWallet("Honeypot locked.")}
        onSaveClaims={persistSavedClaims}
        onPersistPendingExit={persistPendingVaultExit}
        onMarkClaimRedeemed={markClaimRedeemed}
        onAutoAddToken={autoAddFrc34Token}
        onRecordActivity={(entry) => {
          void persistPayload((prev) => ({
            ...prev,
            activity: [
              {
                id: `act_${Date.now()}`,
                ts: Date.now(),
                chainKey: entry.chainKey,
                chainName: entry.chainName,
                type: "send" as const,
                summary: entry.summary,
                amount: entry.amount,
                symbol: entry.symbol,
                from: entry.from,
                txHash: entry.txHash,
                status: "confirmed" as const,
              },
              ...prev.activity,
            ].slice(0, 60),
          }));
        }}
      >
        <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />
      </ActionIntentPanel>
      {passConfirmModal}
      </>
    );
  }

  if (isOAuthAuthorizeRoute) {
    return (
      <>
      <McpAuthorizePanel
        unlocked={Boolean(session && activeAccount)}
        vaultId={session?.vaultId ?? ""}
        authToken={session?.authToken ?? ""}
        payload={session?.payload ?? null}
        activeAccount={activeAccount}
        derivedAccounts={derivedAccounts}
        activeNetwork={activeNetwork}
        onAuthorizeAction={authorizeDestructiveAction}
        onMcpLinked={async () => {
          await persistPayload((prev) => ({ ...prev, mcpLinked: true }));
        }}
        onLock={() => lockWallet("Honeypot locked.")}
      >
        <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />
      </McpAuthorizePanel>
      {passConfirmModal}
      </>
    );
  }

  if (isOracleBridge) {
    return (
      <>
      <OracleBridgePanel
        unlocked={Boolean(session && activeAccount)}
        activeAccount={activeAccount}
        derivedAccounts={derivedAccounts}
        allNetworks={allNetworks}
        onLock={() => lockWallet("Honeypot bridge locked.")}
        onAuthorizeAction={authorizeDestructiveAction}
        onSelectAccount={(accountId) => {
          void persistPayload((prev) => ({ ...prev, activeAccountId: accountId }));
        }}
        onRecordActivity={(entry) => {
          void persistPayload((prev) => ({
            ...prev,
            activity: [
              {
                id: `bridge_${Date.now()}`,
                ts: Date.now(),
                chainKey: entry.chainKey,
                chainName: entry.chainName,
                type: "wc" as const,
                summary: entry.summary,
                amount: entry.amount,
                symbol: entry.symbol,
                from: entry.from,
                txHash: entry.txHash,
                status: "confirmed" as const,
              },
              ...prev.activity,
            ].slice(0, 60),
          }));
        }}
      >
        <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />
      </OracleBridgePanel>
      {passConfirmModal}
      </>
    );
  }

  if (sessionRestoring && !session) {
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
          <div className="hp-wallet-card hp-onboard" style={{ textAlign: "center", padding: "36px 24px" }}>
            <img src="/logo.png" alt="Honeypot logo" className="hp-onboard-logo" />
            <h1>Honeypot Wallet</h1>
            <p className="tagline">Restoring your encrypted passkey session…</p>
          </div>
        </main>
      </div>
    );
  }

  if (!session || !activeAccount) {
    return <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />;
  }

  const activeAddress =
    activeNetwork.kind === "fortitude"
      ? activeAccount.fortitude?.address ?? ""
      : activeAccount.evmAddress ?? "";
  const accountSupportsActiveNetwork = Boolean(activeAddress);

  const nativeToken = activeTokens.find((t) => t.kind === "native") ?? activeTokens[0];
  const nativeBal = balances[nativeToken.address] ?? 0n;

  const totalUsd = activeTokens.reduce((sum, tok) => {
    const raw = balances[tok.address] ?? 0n;
    const price = tok.llamaPriceKey ? prices[tok.llamaPriceKey] ?? 0 : 0;
    return sum + Number(formatTokenBalance(raw, tok.decimals, 6)) * price;
  }, 0);

  const visibleNetworks = allNetworks.filter(
    (n) => !n.isTestnet || session.payload.showTestnets
  );

  const handleCopyActiveAddress = async () => {
    if (!activeAddress) return;
    let toCopy = activeAddress;
    if (activeNetwork.kind === "fortitude" && activeAccount.fortitude) {
      try {
        toCopy = await getFortShieldedAddressString(activeAccount.fortitude);
      } catch (err: any) {
        flash(
          err?.message ||
            "Fortitude shielded address (forts2:) is not ready yet. Wait for fort_zk.wasm to initialize."
        );
        return;
      }
    }
    await navigator.clipboard.writeText(toCopy);
    setCopiedAddr(true);
    setTimeout(() => setCopiedAddr(false), 1600);
  };

  const handleFortitudeFaucet = async (asset: "FORT" | "FRC20") => {
    if (!activeAccount.fortitude) {
      flash("Switch to a dual-chain or Fortitude account to use the Fortitude faucet.");
      return;
    }
    const fortAddr = activeAccount.fortitude.address;
    setFaucetBusy(true);
    let recipientToCopy = "";
    const redirectToGistFaucet = async () => {
      if (recipientToCopy) {
        try {
          await navigator.clipboard.writeText(recipientToCopy);
        } catch {}
      }
      try {
        window.open(FORTITUDE_WEBSITE_FAUCET_URL, "_blank", "noopener,noreferrer");
      } catch {}
      flash(
        recipientToCopy
          ? `Faucet now uses GitHub Gist verification. Copied your ${asset === "FORT" ? "forts2 address" : "tFRC20 owner tag"} and opened fortitude.grexie.com.`
          : "Faucet uses GitHub Gist verification. Opening fortitude.grexie.com/engineering/faucet/."
      );
    };
    try {
      await ensureFortZkReady();
      const frc20Contract =
        asset === "FRC20"
          ? resolvePinnedFortFrc20Contract(activeNetwork, DEFAULT_FORT_TFRC20_ADDR)
          : "";
      recipientToCopy =
        asset === "FORT"
          ? await getFortShieldedAddressString(activeAccount.fortitude)
          : bytesToHex(await getFortShieldedContractTag(activeAccount.fortitude, frc20Contract));

      const info = await getFortitudeFaucetInfo(activeNetwork).catch(() => null);
      if (shouldRedirectFaucetToGistUi(info)) {
        await redirectToGistFaucet();
        return;
      }

      const res =
        asset === "FORT"
          ? await requestFortitudeFaucet(activeNetwork, {
              asset: "FORT_SHIELDED",
              shielded_address: await getFortShieldedAddress(activeAccount.fortitude),
            })
          : await requestFortitudeFaucet(activeNetwork, {
              asset: "FRC20",
              owner_tag_hex: recipientToCopy,
            });
      flash(res.message || `Dripped private testnet ${asset}!`);
      await persistPayload((prev) => ({
        ...prev,
        activity: [
          {
            id: `faucet_${Date.now()}`,
            ts: Date.now(),
            chainKey: activeNetwork.key,
            chainName: activeNetwork.shortName,
            type: "faucet" as const,
            summary: `Fortitude Shielded Faucet (${asset})`,
            amount: asset === "FORT" ? "0.5" : "10",
            symbol: asset === "FORT" ? "FORT" : "tFRC20",
            from: fortAddr,
            txHash: res.tx_hash,
            status: "confirmed" as const,
          },
          ...prev.activity,
        ].slice(0, 60),
      }));
      setTimeout(() => void refreshBalances(), 2000);
    } catch (e: any) {
      const msg = e?.message || "";
      if (shouldRedirectFaucetToGistUi(null, msg)) {
        await redirectToGistFaucet();
      } else {
        flash(msg || "Faucet request failed (cooldown active?)");
      }
    } finally {
      setFaucetBusy(false);
    }
  };

  return (
    <div className="hp-shell">
      {/* Unified Fortitude Ecosystem Top Header */}
      <header className="hp-site-header">
        <div className="hp-site-header-inner">
          <div className="hp-header-left">
            <a className="hp-brand" href="/" onClick={(e) => e.preventDefault()}>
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
              className="hp-pill-btn"
              onClick={() => setShowWcModal(true)}
              title="WalletConnect E2E Sessions"
            >
              <Link2 size={14} color={wcSessions.length > 0 ? "var(--success)" : "currentColor"} />
              {wcSessions.length > 0 ? `WC (${wcSessions.length})` : "Connect"}
            </button>

            <button
              className="hp-theme-btn"
              onClick={theme.toggle}
              title={theme.title}
              aria-label={theme.title}
            >
              {theme.resolved === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>

            <button
              className="hp-icon-btn"
              title={
                session.cloudSynced
                  ? "Encrypted Cloud Backup Synced"
                  : "Local Cache Only — Click to retry cloud backup sync"
              }
              onClick={() => setShowSeedVault(true)}
            >
              <Cloud
                size={15}
                color={session.cloudSynced ? "var(--success)" : "var(--honey)"}
              />
            </button>

            <button
              className="hp-icon-btn"
              title="Lock Honeypot"
              onClick={() => lockWallet()}
            >
              <Lock size={15} />
            </button>
          </div>
        </div>
      </header>

      <main className="hp-main">
      {toast && (
        <div
          className="hp-alert success"
          style={{ width: "100%", maxWidth: 500, marginBottom: 12 }}
        >
          {toast}
        </div>
      )}

      {/* Main Wallet Card */}
      <div className="hp-wallet-card">
        {/* Wallet Header: Network Selector (left) + Account Picker & Seed Key (right-aligned) */}
        <div className="hp-wallet-header">
          <button className="hp-pill-btn" onClick={() => setShowNetworks(true)}>
            <span className="hp-dot" style={{ background: activeNetwork.color }} />
            <span>{activeNetwork.shortName}</span>
            {activeNetwork.isTestnet && <span className="hp-pill-testnet">Testnet</span>}
            <ChevronDown size={14} />
          </button>

          <div className="hp-wallet-header-right">
            <button className="hp-pill-btn" onClick={() => setShowAccounts(true)}>
              <Users size={14} />
              <span>{activeAccount.label}</span>
              <ChevronDown size={14} />
            </button>

            <button
              className="hp-icon-btn"
              title="24-Word Seed, Export Key and Cloud Vault"
              onClick={() => setShowSeedVault(true)}
            >
              <KeyRound size={15} />
            </button>
          </div>
        </div>

        {/* Hero Balance Area */}
        <div className="hp-hero">
          <div className="hp-balance-usd">
            {isInitialScopeLoading ? (
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 10,
                }}
              >
                <span className="hp-skeleton" style={{ width: 190, height: 34 }} />
                <RefreshCw size={18} className="spin" style={{ color: "var(--text-muted)" }} />
              </span>
            ) : activeNetwork.isTestnet ? (
              `${formatTokenBalance(nativeBal, nativeToken.decimals, 4)} ${nativeToken.symbol}`
            ) : (
              `$${totalUsd.toLocaleString(undefined, {
                minimumFractionDigits: 2,
                maximumFractionDigits: 2,
              })}`
            )}
          </div>

          <div className="hp-balance-native">
            {isInitialScopeLoading
              ? `Loading ${activeAccount.label} balances on ${activeNetwork.name}…`
              : activeNetwork.isTestnet
                ? `${activeNetwork.name}, Chain ID ${activeNetwork.chainId}`
                : `${formatTokenBalance(nativeBal, nativeToken.decimals, 5)} ${nativeToken.symbol} on ${activeNetwork.shortName}`}
          </div>

          <div>
            {accountSupportsActiveNetwork ? (
              <button className="hp-addr-row" onClick={handleCopyActiveAddress} title="Copy shielded address">
                {activeNetwork.kind === "fortitude" && <Shield size={13} color="var(--fortitude-soft)" />}
                <span>
                  {activeNetwork.kind === "fortitude"
                    ? fortShieldedAddress
                      ? `${fortShieldedAddress.slice(0, 13)}…${fortShieldedAddress.slice(-8)}`
                      : "forts2:loading…"
                    : `${activeAddress.slice(0, 10)}…${activeAddress.slice(-8)}`}
                </span>
                {copiedAddr ? <Check size={13} color="var(--success)" /> : <Copy size={13} />}
              </button>
            ) : (
              <div className="hp-alert" style={{ marginTop: 12, marginBottom: 0, textAlign: "center" }}>
                <strong>{activeAccount.label}</strong> is an imported{" "}
                {activeAccount.source === "imported-evm" ? "EVM-only" : "Fortitude-only"} key.
                Switch accounts or networks to use {activeNetwork.shortName}.
              </div>
            )}
          </div>

          {activeNetwork.key === "fortitude-testnet" && (
            <div style={{ display: "flex", justifyContent: "center", gap: 8, marginTop: 12 }}>
              <button
                className="hp-pill-btn"
                disabled={faucetBusy}
                onClick={() => handleFortitudeFaucet("FORT")}
              >
                <Droplets size={13} />
                {faucetBusy ? "Dripping..." : "Faucet +0.5 FORT"}
              </button>
              <button
                className="hp-pill-btn"
                disabled={faucetBusy}
                onClick={() => handleFortitudeFaucet("FRC20")}
              >
                <Droplets size={13} />
                Faucet +tFRC20
              </button>
            </div>
          )}
        </div>

        {/* 5 Primary MetaMask-Style Actions */}
        <div className="hp-actions-grid">
          <button
            className="hp-action-btn"
            onClick={() => {
              setSendInitialToken(undefined);
              setShowSend(true);
            }}
          >
            <span className="hp-action-circle">
              <ArrowUpRight size={18} />
            </span>
            Send
          </button>

          <button
            className="hp-action-btn"
            onClick={() => {
              setReceiveInitialTab(undefined);
              setReceiveInitialTargetId(undefined);
              setShowReceive(true);
            }}
          >
            <span className="hp-action-circle">
              <ArrowDownLeft size={18} />
            </span>
            Receive
          </button>

          <button className="hp-action-btn" onClick={() => setMainTab("swap")}>
            <span className="hp-action-circle">
              <ArrowDownUp size={18} />
            </span>
            Swap
          </button>

          <button className="hp-action-btn" onClick={() => setMainTab("bridge")}>
            <span className="hp-action-circle">
              <ArrowRightLeft size={18} />
            </span>
            Bridge
          </button>

          <button className="hp-action-btn" onClick={() => setShowWcModal(true)}>
            <span className="hp-action-circle">
              <Link2 size={18} />
            </span>
            Connect
          </button>
        </div>

        {/* Tabs */}
        <div className="hp-tabs">
          <button
            className={`hp-tab ${mainTab === "tokens" ? "active" : ""}`}
            onClick={() => setMainTab("tokens")}
          >
            Tokens
          </button>
          <button
            className={`hp-tab ${mainTab === "swap" ? "active" : ""}`}
            onClick={() => setMainTab("swap")}
          >
            Swap
          </button>
          <button
            className={`hp-tab ${mainTab === "bridge" ? "active" : ""}`}
            onClick={() => setMainTab("bridge")}
          >
            Bridge
          </button>
          <button
            className={`hp-tab ${mainTab === "activity" ? "active" : ""}`}
            onClick={() => setMainTab("activity")}
          >
            Activity
          </button>
        </div>

        {/* Tab Body */}
        <div className="hp-section">
          {mainTab === "tokens" && (
            <>
              <div className="hp-row" style={{ marginBottom: 8 }}>
                <span className="hp-muted" style={{ fontSize: "0.77rem" }}>
                  {activeNetwork.name} Assets
                </span>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    className="hp-pill-btn"
                    style={{ padding: "4px 9px", fontSize: "0.73rem" }}
                    onClick={() => void refreshBalances()}
                  >
                    <RefreshCw size={12} className={loadingBal ? "spin" : ""} />
                    Refresh
                  </button>
                  <button
                    className="hp-pill-btn"
                    style={{ padding: "4px 9px", fontSize: "0.73rem" }}
                    onClick={() => setShowAddToken((v) => !v)}
                  >
                    <Plus size={12} /> Import
                  </button>
                </div>
              </div>

              {showAddToken && (
                <form
                  className="hp-card-box"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const addr = customTokAddr.trim();
                    const sym = customTokSym.trim().toUpperCase();
                    if (!addr || !sym) return;
                    if (activeNetwork.kind === "fortitude") {
                      if (!isValidFortAddress(addr)) {
                        flash("Enter a valid Fortitude FRC-20 contract address (fort1...).");
                        return;
                      }
                    } else if (!isValidEvmAddress(addr)) {
                      flash("Enter a valid EVM ERC-20 contract address (0x...).");
                      return;
                    }
                    const decTrimmed = customTokDec.trim();
                    const parsedDec = decTrimmed === "" ? 18 : Number(decTrimmed);
                    if (!Number.isInteger(parsedDec) || parsedDec < 0 || parsedDec > 36) {
                      flash("Token decimals must be an integer between 0 and 36.");
                      return;
                    }
                    let detectedKind: "erc20" | "frc20" | "frc34" =
                      activeNetwork.kind === "fortitude" ? "frc20" : "erc20";
                    let finalName = sym;
                    let finalDec = parsedDec;
                    let finalIconUrl: string | undefined;
                    if (activeNetwork.kind === "fortitude") {
                      try {
                        const meta = await detectFortTokenMetadata(activeNetwork, addr);
                        detectedKind = meta.kind;
                        if (meta.name) finalName = meta.name;
                        if (typeof meta.decimals === "number" && decTrimmed === "") {
                          finalDec = meta.decimals;
                        }
                        if (meta.iconUrl) finalIconUrl = meta.iconUrl;
                      } catch {
                        // Keep manual FRC-20 defaults if contract metadata probe fails
                      }
                    }
                    await persistPayload((prev) => ({
                      ...prev,
                      customTokens: [
                        ...prev.customTokens.filter(
                          (t) =>
                            !(
                              t.chainKey === activeNetwork.key &&
                              t.address.toLowerCase() === addr.toLowerCase()
                            )
                        ),
                        {
                          chainKey: activeNetwork.key,
                          address: addr,
                          symbol: sym,
                          name: finalName,
                          decimals: finalDec,
                          kind: detectedKind,
                          ...(finalIconUrl ? { iconUrl: finalIconUrl } : {}),
                        },
                      ],
                    }));
                    setCustomTokAddr("");
                    setCustomTokSym("");
                    setCustomTokDec("18");
                    setShowAddToken(false);
                    flash(
                      detectedKind === "frc34"
                        ? `Private FRC-34 token (${sym}) added to your encrypted vault.`
                        : "Custom token added to your encrypted vault."
                    );
                  }}
                >
                  <div className="hp-field">
                    <label className="hp-label">
                      Token Contract ({activeNetwork.kind === "fortitude" ? "FRC-34 / FRC-20 fort1..." : "ERC-20 0x..."})
                    </label>
                    <input
                      className="hp-input hp-mono"
                      value={customTokAddr}
                      onChange={(e) => setCustomTokAddr(e.target.value)}
                      required
                    />
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginBottom: 10 }}>
                    <input
                      className="hp-input"
                      placeholder="Symbol (e.g. UNI)"
                      value={customTokSym}
                      onChange={(e) => setCustomTokSym(e.target.value)}
                      required
                    />
                    <input
                      className="hp-input"
                      placeholder="Decimals (18)"
                      value={customTokDec}
                      onChange={(e) => setCustomTokDec(e.target.value)}
                    />
                  </div>
                  <button className="hp-btn-primary" type="submit" style={{ padding: "9px 14px" }}>
                    Save Token
                  </button>
                </form>
              )}

              <div>
                {activeTokens.map((tok) => {
                  const raw = balances[tok.address] ?? 0n;
                  const isReputation = tok.kind === "reputation" || Boolean(tok.nonTransferable);
                  const formatted = isReputation
                    ? raw.toLocaleString("en-US")
                    : formatTokenBalance(raw, tok.decimals, 5);
                  const spot = tok.llamaPriceKey ? prices[tok.llamaPriceKey] ?? 0 : 0;
                  const usdVal = isReputation ? 0 : Number(formatted) * spot;
                  return (
                    <div
                      key={tok.address}
                      className="hp-token-row"
                      onClick={() => {
                        if (isReputation) {
                          setReceiveInitialTab("frc20tag");
                          setReceiveInitialTargetId(
                            activeNetwork.chainId === 4134 ? "dao:mainnet" : "dao:maranaia"
                          );
                          setShowReceive(true);
                          return;
                        }
                        setSendInitialToken(tok);
                        setShowSend(true);
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 11 }}>
                        <TokenIcon token={tok} network={activeNetwork} size={38} />
                        <div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 650, fontSize: "0.93rem" }}>
                            <span>{tok.name}</span>
                            {isReputation && <span className="hp-badge purple">Reputation</span>}
                          </div>
                          <div className="hp-muted" style={{ fontSize: "0.76rem" }}>
                            {isReputation
                              ? `${tok.symbol} · Non-transferable`
                              : `${tok.symbol}${spot > 0 ? ` ($${spot.toLocaleString(undefined, { maximumFractionDigits: 2 })})` : ""}`}
                          </div>
                        </div>
                      </div>

                      <div style={{ textAlign: "right" }}>
                        {isInitialScopeLoading ? (
                          <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 4 }}>
                            <span className="hp-skeleton" style={{ width: 92, height: 15 }} />
                            <span className="hp-skeleton" style={{ width: 56, height: 11 }} />
                          </div>
                        ) : (
                          <>
                            <div className="hp-mono" style={{ fontWeight: 650, fontSize: "0.92rem" }}>
                              {formatted} {tok.symbol}
                            </div>
                            {isReputation ? (
                              <div className="hp-muted" style={{ fontSize: "0.75rem" }}>
                                Voting Power
                              </div>
                            ) : (
                              spot > 0 && (
                                <div className="hp-muted" style={{ fontSize: "0.75rem" }}>
                                  ${usdVal.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}
                                </div>
                              )
                            )}
                          </>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {activeNetwork.kind === "fortitude" &&
                (() => {
                  const openClaims = (session.payload.savedClaims ?? []).filter(
                    (c) =>
                      c.chainId === activeNetwork.chainId &&
                      c.accountId === activeAccount.id &&
                      !c.redeemedTxHash
                  );
                  const pendingExits = (session.payload.pendingVaultExits ?? []).filter(
                    (e) =>
                      e.chainId === activeNetwork.chainId &&
                      e.accountId === activeAccount.id &&
                      e.step !== "done"
                  );
                  if (openClaims.length === 0 && pendingExits.length === 0) return null;
                  return (
                    <div className="hp-card-box" style={{ marginTop: 12, fontSize: "0.78rem" }}>
                      <div className="hp-row" style={{ marginBottom: 8 }}>
                        <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <Shield size={14} color="#9340ff" />
                          Open Shielded Claims &amp; Exits ({openClaims.length + pendingExits.length})
                        </strong>
                        <span className="hp-badge purple">Seed-Recoverable</span>
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                        {pendingExits.map((ex) => (
                          <div
                            key={ex.id}
                            style={{
                              padding: "8px 10px",
                              borderRadius: 8,
                              background: "rgba(245, 166, 35, 0.08)",
                              border: "1px solid rgba(245, 166, 35, 0.3)",
                            }}
                          >
                            <div className="hp-row" style={{ marginBottom: 4 }}>
                              <strong>Resume Exit: {ex.claimLabel}</strong>
                              <span className="hp-badge">{ex.step}</span>
                            </div>
                            <div className="hp-muted hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                              Vault: {ex.vaultAddress}
                            </div>
                            <button
                              className="hp-btn-primary"
                              style={{ marginTop: 8, padding: "6px 10px", fontSize: "0.76rem" }}
                              disabled={redeemingClaimId !== null}
                              onClick={() => void handleResumePendingExitInWallet(ex)}
                            >
                              {redeemingClaimId === ex.id ? "Resuming..." : "Resume Exit in Wallet"}
                            </button>
                          </div>
                        ))}
                        {openClaims.map((cl) => (
                          <div
                            key={cl.id}
                            style={{
                              padding: "8px 10px",
                              borderRadius: 8,
                              background: "rgba(147, 64, 255, 0.06)",
                            }}
                          >
                            <div className="hp-row" style={{ marginBottom: 3 }}>
                              <strong>{cl.claimLabel}</strong>
                              {cl.origin && (
                                <span className="hp-muted" style={{ fontSize: "0.68rem" }}>
                                  {cl.origin}
                                </span>
                              )}
                            </div>
                            <div className="hp-muted hp-mono" style={{ fontSize: "0.68rem", wordBreak: "break-all" }}>
                              Commitment: 0x{cl.claimCommitmentHex.slice(0, 20)}…
                            </div>
                            <button
                              className="hp-btn-secondary"
                              style={{ marginTop: 6, padding: "5px 10px", fontSize: "0.74rem" }}
                              disabled={redeemingClaimId !== null}
                              onClick={() => void handleRedeemSavedClaimInWallet(cl)}
                            >
                              {redeemingClaimId === cl.id ? "Redeeming..." : "Redeem Claim"}
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })()}
            </>
          )}

          {(mainTab === "swap" || mainTab === "bridge") && (
            <SwapBridgePanel
              mode={mainTab}
              activeNetwork={activeNetwork}
              account={activeAccount}
              balances={balances}
              customTokens={session.payload.customTokens}
              onAuthorizeAction={authorizeDestructiveAction}
              onTxSubmitted={async (rec) => {
                await persistPayload((prev) => ({
                  ...prev,
                  activity: [
                    {
                      id: `tx_${Date.now()}`,
                      ts: Date.now(),
                      chainKey: rec.chainKey,
                      chainName: rec.chainName,
                      type: rec.type,
                      summary: rec.summary,
                      amount: rec.amount,
                      symbol: rec.symbol,
                      from: activeAccount.evmAddress ?? "",
                      txHash: rec.txHash,
                      status: "confirmed" as const,
                    },
                    ...prev.activity,
                  ].slice(0, 60),
                }));
                flash(`${rec.summary} broadcast!`);
                setTimeout(() => void refreshBalances(), 3000);
              }}
            />
          )}

          {mainTab === "activity" && (
            <>
              {session.payload.activity.length === 0 ? (
                <div className="hp-card-box hp-muted" style={{ textAlign: "center", fontSize: "0.83rem" }}>
                  <ActivityIcon size={20} style={{ marginBottom: 6, opacity: 0.6 }} />
                  <div>No transactions recorded in this Honeypot yet.</div>
                </div>
              ) : (
                session.payload.activity.map((ev) => {
                  const net = findNetwork(ev.chainKey, allNetworks);
                  return (
                    <div key={ev.id} className="hp-card-box">
                      <div className="hp-row" style={{ marginBottom: 4 }}>
                        <strong style={{ fontSize: "0.85rem" }}>{ev.summary}</strong>
                        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                          {ev.status === "pending" && <span className="hp-badge">Pending</span>}
                          {ev.status === "failed" && <span className="hp-badge red">Failed</span>}
                          <span className="hp-badge green">{ev.chainName}</span>
                        </div>
                      </div>
                      <div className="hp-row hp-muted" style={{ fontSize: "0.74rem" }}>
                        <span>{new Date(ev.ts).toLocaleString()}</span>
                        {ev.txHash && net && isSafeCustomHttpsUrl(net.explorerUrl) && (
                          <a
                            href={`${net.explorerUrl}/tx/${encodeURIComponent(ev.txHash)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{ display: "inline-flex", alignItems: "center", gap: 3 }}
                          >
                            {ev.txHash.slice(0, 10)}… <ExternalLink size={11} />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </>
          )}
        </div>
      </div>
      </main>

      {/* Unified Ecosystem Footer */}
      <footer className="hp-footer">
        <div className="hp-footer-inner">
          <span>Honeypot Wallet by Grexie</span>
          <div className="hp-footer-links">
            <a href="https://fortitude.grexie.com/">Fortitude</a>
            <a href="https://fortscan.grexie.com/">Explorer</a>
            <a href="https://grants.fortitude.grexie.com/">Grants</a>
            <a href="https://vesting.fortitude.grexie.com/">Vesting</a>
            <a href="/dapp" target="_blank" rel="noopener noreferrer">WalletConnect Tester</a>
          </div>
        </div>
      </footer>

      {/* Network Switcher Modal */}
      {showNetworks && (
        <div className="hp-modal-backdrop" onClick={() => setShowNetworks(false)}>
          <div className="hp-modal" onClick={(e) => e.stopPropagation()}>
            <div className="hp-modal-header">
              <div className="hp-modal-title">Select Network</div>
              <button className="hp-icon-btn" onClick={() => setShowNetworks(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="hp-modal-body">
              <div className="hp-row" style={{ marginBottom: 12 }}>
                <IosSwitch
                  checked={session.payload.showTestnets}
                  onChange={(checked) =>
                    void persistPayload((prev) => ({
                      ...prev,
                      showTestnets: checked,
                    }))
                  }
                  label="Show test networks"
                />
                <button
                  className="hp-pill-btn"
                  style={{ fontSize: "0.74rem", padding: "4px 9px" }}
                  onClick={() => setShowAddNet((v) => !v)}
                >
                  <Plus size={12} /> Custom
                </button>
              </div>

              {showAddNet && (
                <form
                  className="hp-card-box"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const cid = Number(customNetChainId);
                    if (
                      !customNetName.trim() ||
                      !Number.isSafeInteger(cid) ||
                      cid <= 0 ||
                      cid > 2_147_483_647 ||
                      !isSafeCustomHttpsUrl(customNetRpc)
                    ) {
                      flash("Enter a name, valid positive chain ID, and public HTTPS RPC URL.");
                      return;
                    }
                    const key = `custom-${cid}-${Date.now()}`;
                    await persistPayload((prev) => ({
                      ...prev,
                      customNetworks: [
                        ...prev.customNetworks,
                        {
                          key,
                          name: customNetName.trim(),
                          chainId: cid,
                          symbol: customNetSym.trim() || "ETH",
                          rpcUrl: customNetRpc.trim(),
                          explorerUrl: "https://etherscan.io",
                          isTestnet: customNetTestnet,
                          kind: "evm",
                        },
                      ],
                      activeChainKey: key,
                    }));
                    setShowAddNet(false);
                    setShowNetworks(false);
                  }}
                >
                  <div className="hp-field">
                    <input
                      className="hp-input"
                      placeholder="Network Name"
                      value={customNetName}
                      onChange={(e) => setCustomNetName(e.target.value)}
                      required
                    />
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginBottom: 8 }}>
                    <input
                      className="hp-input"
                      placeholder="Chain ID"
                      value={customNetChainId}
                      onChange={(e) => setCustomNetChainId(e.target.value)}
                      required
                    />
                    <input
                      className="hp-input"
                      placeholder="Symbol (ETH)"
                      value={customNetSym}
                      onChange={(e) => setCustomNetSym(e.target.value)}
                    />
                  </div>
                  <div className="hp-field">
                    <input
                      className="hp-input"
                      placeholder="https://rpc.example.com"
                      value={customNetRpc}
                      onChange={(e) => setCustomNetRpc(e.target.value)}
                      required
                    />
                  </div>
                  <div style={{ marginBottom: 10 }}>
                    <IosSwitch
                      checked={customNetTestnet}
                      onChange={setCustomNetTestnet}
                      label="Testnet"
                    />
                  </div>
                  <button className="hp-btn-primary" type="submit" style={{ padding: "9px 14px" }}>
                    Add &amp; Switch
                  </button>
                </form>
              )}

              <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                {visibleNetworks.map((net) => {
                  const selected = net.key === activeNetwork.key;
                  const comingSoon = Boolean(net.isComingSoon);
                  return (
                    <button
                      key={net.key}
                      disabled={comingSoon}
                      className="hp-card-box hp-row"
                      style={{
                        marginBottom: 0,
                        cursor: comingSoon ? "not-allowed" : "pointer",
                        opacity: comingSoon ? 0.65 : 1,
                        width: "100%",
                        borderColor: selected ? "var(--honey)" : "var(--border)",
                        background: selected ? "rgba(245,166,35,0.1)" : "rgba(255,255,255,0.025)",
                      }}
                      onClick={async () => {
                        if (comingSoon) return;
                        await persistPayload((prev) => ({ ...prev, activeChainKey: net.key }));
                        setShowNetworks(false);
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <span className="hp-dot" style={{ background: net.color, width: 10, height: 10 }} />
                        <div style={{ textAlign: "left" }}>
                          <div style={{ fontWeight: 650, fontSize: "0.9rem" }}>{net.name}</div>
                          <div className="hp-muted" style={{ fontSize: "0.73rem" }}>
                            {net.symbol}, Chain ID {net.chainId}
                            {net.kind === "fortitude" ? ", Post-Quantum ML-DSA-65" : ""}
                          </div>
                        </div>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        {comingSoon && <span className="hp-badge muted">Coming Soon</span>}
                        {net.isTestnet && <span className="hp-badge purple">Testnet</span>}
                        {selected && <Check size={16} color="#f5a623" />}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Accounts Modal */}
      {showAccounts && (
        <AccountsModal
          accounts={derivedAccounts}
          activeAccountId={activeAccount.id}
          onSelect={(id) => void persistPayload((prev) => ({ ...prev, activeAccountId: id }))}
          onCreateAccount={(label, customEvmPath) => {
            void persistPayload((prev) => {
              const src = prev.wordCount === 24 ? "primary24" : "legacy12";
              const primaryIndices = prev.accounts
                .filter((a) => a.source === src && !a.legacyId)
                .map((a) => a.index);
              const nextIdx = primaryIndices.length ? Math.max(...primaryIndices) + 1 : 0;
              return {
                ...prev,
                accounts: [
                  ...prev.accounts,
                  { index: nextIdx, label, source: src, customEvmPath },
                ],
                activeAccountId: `${src}:${nextIdx}`,
              };
            });
            flash(`Derived ${label} (EVM + Fortitude BIP-44) & synced backup.`);
          }}
          onImportEvmKey={(label, privateKeyHex) => {
            const id = `evm_${Date.now()}`;
            void persistPayload((prev) => ({
              ...prev,
              importedKeys: [
                ...(prev.importedKeys ?? []),
                { id, label, kind: "evm", privateKeyHex, importedAt: Date.now() },
              ],
              activeAccountId: `imp_evm:${id}`,
            }));
            flash(`Imported EVM key "${label}" into encrypted vault.`);
          }}
          onImportFortKey={(label, keyHex) => {
            const id = `fort_${Date.now()}`;
            void persistPayload((prev) => ({
              ...prev,
              importedKeys: [
                ...(prev.importedKeys ?? []),
                { id, label, kind: "fortitude", privateKeyHex: keyHex, importedAt: Date.now() },
              ],
              activeAccountId: `imp_fort:${id}`,
            }));
            flash(`Imported Fortitude key "${label}" into encrypted vault.`);
          }}
          onImportSeedWallet={(label, mnemonic, wordCount) => {
            const id = `seed_${Date.now()}`;
            void persistPayload((prev) => ({
              ...prev,
              importedWallets: [
                ...(prev.importedWallets ?? []),
                {
                  id,
                  label,
                  mnemonic,
                  wordCount,
                  importedAt: Date.now(),
                  accountIndices: [0],
                },
              ],
              activeAccountId: `imp_seed:${id}:0`,
            }));
            flash(`Imported ${wordCount}-word seed wallet "${label}" (EVM + Fortitude).`);
          }}
          onRenameAccount={(acct, newLabel) => {
            const clean = newLabel.trim().slice(0, 80);
            if (!clean) return;
            void persistPayload((prev) => {
              if (acct.source === "imported-evm" || acct.source === "imported-fort") {
                return {
                  ...prev,
                  importedKeys: (prev.importedKeys ?? []).map((k) =>
                    k.id === acct.walletId ? { ...k, label: clean } : k
                  ),
                };
              }
              if (acct.source === "imported-seed") {
                return {
                  ...prev,
                  importedWallets: (prev.importedWallets ?? []).map((w) =>
                    w.id === acct.walletId ? { ...w, label: clean } : w
                  ),
                };
              }
              if (acct.source === "legacy12" && acct.walletId) {
                return {
                  ...prev,
                  accounts: prev.accounts.map((a) =>
                    a.source === "legacy12" && a.legacyId === acct.walletId && a.index === acct.index
                      ? { ...a, label: clean }
                      : a
                  ),
                };
              }
              return {
                ...prev,
                accounts: prev.accounts.map((a) =>
                  a.source === acct.source && !a.legacyId && a.index === acct.index
                    ? { ...a, label: clean }
                    : a
                ),
              };
            });
            flash(`Renamed account to "${clean}".`);
          }}
          onDeleteAccount={async (acct) => {
            await authorizeDestructiveAction(`Delete account "${acct.label}"`);
            const remaining = derivedAccounts.filter((a) => a.id !== acct.id);
            await persistPayload((prev) => {
              const nextActiveId =
                prev.activeAccountId === acct.id
                  ? remaining[0]?.id ?? "primary24:0"
                  : prev.activeAccountId;

              if (acct.source === "imported-evm" || acct.source === "imported-fort") {
                return {
                  ...prev,
                  importedKeys: (prev.importedKeys ?? []).filter(
                    (k) => k.id !== acct.walletId
                  ),
                  activeAccountId: nextActiveId,
                };
              }
              if (acct.source === "imported-seed") {
                return {
                  ...prev,
                  importedWallets: (prev.importedWallets ?? []).filter(
                    (w) => w.id !== acct.walletId
                  ),
                  activeAccountId: nextActiveId,
                };
              }
              if (acct.source === "legacy12" && acct.walletId) {
                return {
                  ...prev,
                  accounts: prev.accounts.filter(
                    (a) => !(a.source === "legacy12" && a.legacyId === acct.walletId && a.index === acct.index)
                  ),
                  activeAccountId: nextActiveId,
                };
              }
              return {
                ...prev,
                accounts: prev.accounts.filter(
                  (a) => !(a.source === acct.source && !a.legacyId && a.index === acct.index)
                ),
                activeAccountId: nextActiveId,
              };
            });
            flash(`Deleted account "${acct.label}".`);
          }}
          onClose={() => setShowAccounts(false)}
        />
      )}

      {/* Send Modal */}
      {showSend && (
        <SendModal
          network={activeNetwork}
          account={activeAccount}
          tokens={activeTokens.filter((t) => t.kind !== "reputation" && !t.nonTransferable)}
          balances={balances}
          initialToken={
            sendInitialToken && sendInitialToken.kind !== "reputation" && !sendInitialToken.nonTransferable
              ? sendInitialToken
              : undefined
          }
          onAuthorizeAction={authorizeDestructiveAction}
          onClose={() => setShowSend(false)}
          onSuccess={async (rec) => {
            const actId = `send_${Date.now()}`;
            const isFort = activeNetwork.kind === "fortitude";
            const netSnapshot = activeNetwork;
            await persistPayload((prev) => ({
              ...prev,
              activity: [
                {
                  id: actId,
                  ts: Date.now(),
                  chainKey: netSnapshot.key,
                  chainName: netSnapshot.shortName,
                  type: "send" as const,
                  summary: `Sent ${rec.amount} ${rec.symbol}`,
                  amount: rec.amount,
                  symbol: rec.symbol,
                  to: rec.to,
                  from: activeAddress,
                  txHash: rec.txHash,
                  status: isFort ? ("pending" as const) : ("confirmed" as const),
                },
                ...prev.activity,
              ].slice(0, 60),
            }));
            flash(
              isFort
                ? `Submitted ${rec.amount} ${rec.symbol} — awaiting finality… Tx: ${rec.txHash.slice(0, 14)}…`
                : `Sent ${rec.amount} ${rec.symbol}! Tx: ${rec.txHash.slice(0, 14)}…`
            );
            if (isFort && rec.txHash) {
              // Confirm Fortitude finality via `/tx/<hash>` and update activity status (`WALLET-001`)
              void waitForFortitudeTxReceipt(netSnapshot, rec.txHash, 60_000, 2_500)
                .then(async () => {
                  await persistPayload((prev) => ({
                    ...prev,
                    activity: prev.activity.map((ev) =>
                      ev.id === actId ? { ...ev, status: "confirmed" as const } : ev
                    ),
                  }));
                  flash(`Confirmed ${rec.amount} ${rec.symbol} on ${netSnapshot.shortName}!`);
                  void refreshBalances();
                })
                .catch(async (err: any) => {
                  await persistPayload((prev) => ({
                    ...prev,
                    activity: prev.activity.map((ev) =>
                      ev.id === actId ? { ...ev, status: "failed" as const } : ev
                    ),
                  }));
                  flash(err?.message || `Transaction ${rec.txHash.slice(0, 12)}… failed on-chain.`);
                });
            } else {
              setTimeout(() => void refreshBalances(), 2500);
            }
          }}
        />
      )}

      {/* Receive Modal */}
      {showReceive && (
        <ReceiveModal
          network={activeNetwork}
          account={activeAccount}
          tokens={activeTokens}
          initialTab={receiveInitialTab}
          initialContractTargetId={receiveInitialTargetId}
          onClose={() => {
            setShowReceive(false);
            setReceiveInitialTab(undefined);
            setReceiveInitialTargetId(undefined);
          }}
        />
      )}

      {/* Seed Vault, Private Key Export & 12w -> 24w Upgrade Modal */}
      {showSeedVault && (
        <SeedVaultModal
          payload={session.payload}
          cloudSynced={session.cloudSynced}
          vaultId={session.vaultId}
          authToken={session.authToken}
          activeNetwork={activeNetwork}
          activeAccount={activeAccount}
          primaryAccount={derivedAccounts[0]}
          sessionPassphrase={session.passphrase}
          credentialId={session.credentialId}
          onAuthorizeAction={authorizeDestructiveAction}
          onUpdatePayload={persistPayload}
          onRebindPasskey={handleRebindPasskey}
          onClose={() => setShowSeedVault(false)}
        />
      )}

      {/* WalletConnect Sessions Modal */}
      {showWcModal && (
        <WalletConnectModal
          sessions={wcSessions}
          onPairUri={async (uri) => {
            if (!wcRef.current) return;
            await wcRef.current.pairFromUri(uri);
            setShowWcModal(false);
          }}
          onDisconnect={async (topic) => {
            for (const key of Array.from(balanceConsentRef.current.keys())) {
              if (key === topic || key.startsWith(`${topic}:`)) {
                balanceConsentRef.current.delete(key);
              }
            }
            await wcRef.current?.disconnectSession(topic);
            flash("Disconnected WalletConnect session.");
          }}
          onClose={() => setShowWcModal(false)}
        />
      )}

      {/* WalletConnect Incoming Proposal Approval */}
      {wcProposal && (
        <WcProposalModal
          proposal={wcProposal}
          account={activeAccount}
          allNetworks={allNetworks}
          onApprove={async (approvedContractTagTargets) => {
            if (!wcRef.current) return;
            const approvedChains: string[] = [];
            const caipAccounts: string[] = [];
            for (const c of wcProposal.requiredChains) {
              if (c.startsWith("fortitude:")) {
                const cid = parseFortitudeCaip2(c);
                const supported =
                  cid !== null &&
                  allNetworks.some(
                    (n) => n.kind === "fortitude" && n.caip2 === c && n.chainId === cid
                  );
                if (supported && activeAccount.fortitude) {
                  approvedChains.push(c);
                  caipAccounts.push(`${c}:${activeAccount.fortitude.address}`);
                }
              } else if (c.startsWith("eip155:")) {
                const supported = allNetworks.some(
                  (n) => n.kind === "evm" && n.caip2 === c
                );
                if (supported && activeAccount.evmAddress) {
                  approvedChains.push(c);
                  caipAccounts.push(`${c}:${activeAccount.evmAddress}`);
                }
              }
            }
            const approvedMethods = wcProposal.methods.filter((m) =>
              DEFAULT_WC_METHODS.includes(m)
            );
            if (caipAccounts.length === 0 || approvedMethods.length === 0) {
              await wcRef.current.rejectProposal(wcProposal);
              setWcProposal(null);
              flash("Rejected session: no supported networks or methods for this account.");
              return;
            }
            let fortitudeMeta:
              | {
                  shieldedDisplayId?: string;
                  shieldedRecipientHash?: string;
                  publicKeyHex?: string;
                  contractTags?: Record<string, string>;
                }
              | undefined;
            if (
              approvedChains.some((c) => c.startsWith("fortitude:")) &&
              activeAccount.fortitude
            ) {
              try {
                await ensureFortZkReady();
                const sh = await getFortShieldedAddress(activeAccount.fortitude);
                const payloadBytes = new Uint8Array(sh.spend_pk.length + sh.viewing_ek.length);
                payloadBytes.set(sh.spend_pk, 0);
                payloadBytes.set(sh.viewing_ek, sh.spend_pk.length);
                const hashBuf = await crypto.subtle.digest("SHA-256", payloadBytes);
                const shieldedRecipientHash = bytesToHex(new Uint8Array(hashBuf));
                const contractTags: Record<string, string> = {};
                for (const target of approvedContractTagTargets) {
                  const tagBytes = await getFortShieldedContractTag(
                    activeAccount.fortitude,
                    target
                  );
                  contractTags[target] = bytesToHex(tagBytes);
                }
                fortitudeMeta = {
                  shieldedDisplayId: sh.display_id,
                  shieldedRecipientHash,
                  publicKeyHex: bytesToHex(activeAccount.fortitude.publicKey),
                  ...(Object.keys(contractTags).length > 0 ? { contractTags } : {}),
                };
              } catch {
                // Non-fatal: continue settling session with CAIP-10 account list
              }
            }
            const s = await wcRef.current.approveProposal(
              wcProposal,
              caipAccounts,
              approvedChains,
              approvedMethods,
              fortitudeMeta
            );
            setWcProposal(null);
            flash(`Connected to ${s.peer.name} (E2E Code: ${s.safetyCode})`);
          }}
          onReject={async () => {
            await wcRef.current?.rejectProposal(wcProposal);
            setWcProposal(null);
          }}
        />
      )}

      {/* WalletConnect Incoming Tx / Signature Confirmation */}
      {wcRequest && (
        <WcRequestModal
          key={wcRequest.id}
          request={wcRequest}
          account={activeAccount}
          activeNetwork={activeNetwork}
          allNetworks={allNetworks}
          initialGrantedBalanceKeys={(() => {
            if (wcRequest.method !== "fort_getShieldedBalance") return [];
            try {
              const norm = normalizeShieldedBalanceRequests(wcRequest.params[0]);
              const scopeKey = `${wcRequest.sessionTopic}:${wcRequest.chainId}:${norm.mode}:${activeAccount.id}`;
              return Array.from(balanceConsentRef.current.get(scopeKey)?.granted ?? []);
            } catch {
              return [];
            }
          })()}
          onConfirm={handleConfirmWcRequest}
          onReject={async () => {
            const rejectedId = wcRequest.id;
            await wcRef.current?.respondToRequest(wcRequest, {
              error: { code: 4001, message: "User rejected request in Honeypot Wallet" },
            });
            setWcRequestQueue((prev) => prev.filter((item) => item.id !== rejectedId));
          }}
        />
      )}
      {passConfirmModal}
    </div>
  );
};

export default App;
