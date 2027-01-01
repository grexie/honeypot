import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { sha256 } from "@noble/hashes/sha256";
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
  inspectTypedDataRequest,
  parseEvmHexQuantity,
  parseStrictDomainChainId,
} from "./services/calldataDecoders";
import {
  EVM_GAS_LIMIT_CAPS,
  formatNativeWei,
  setActiveEvmFeeCapOverrides,
  type EvmFeeConfirmation,
} from "./services/evmFeePolicy";
import {
  buildFortShieldedContractCall,
  buildFortShieldedTransfer,
  buildFortZeroNoteSponsoredContractCall,
  ensureFortZkReady,
  FORT_SHIELDED_TRANSFER_FEE,
  fortShieldedCallFee,
  getFortShieldedAddress,
  getFortShieldedAddressString,
  getFortShieldedContractTag40,
  requestFortFeeSponsor,
  isValidFortAddress,
  signFortMessage,
} from "./crypto/fortitude";
import {
  authenticateWithPasskey,
  authorizeDestructiveActionWithSession,
  confirmPasskeyAction,
  createPasskeyWithPrf,
  DEFAULT_ARGON2_PARAMS,
  decryptVaultWithPassphrase,
  decryptVaultWithPrf,
  deriveCloudAuth,
  derivePassphraseCloudAuth,
  encryptVaultWithPassphrase,
  encryptVaultWithPrf,
  fromBase64Url,
  MIN_NEW_PASSPHRASE_LEN,
  rotateVaultPassphrase,
  toBase64Url,
  unlockAndUpgradePassphraseVault,
  unwrapSessionSecrets,
  verifyRevealPassphrase,
  wrapSessionSecrets,
  type AddressRequestItem,
  type SessionSecretsPlaintext,
  type VaultContactInboxKey,
  type VaultPayload,
} from "./crypto/passkey";
import {
  decryptConnectResponse,
  generateContactInboxKeypair,
} from "./crypto/contactCrypto";
import {
  ackConnectInboxApi,
  clearPendingConnectToken,
  clearPendingVerifyEmailToken,
  confirmEmailVerifyApi,
  extractApproveAddressBatchFromLocation,
  extractConnectTokenFromLocation,
  extractVerifyEmailTokenFromLocation,
  fetchConnectInboxApi,
  fetchEmailStatusApi,
  getVerifiedEmailsList,
  loadPendingConnectToken,
  loadPendingVerifyEmailToken,
  mergeDecryptedConnectResponseIntoVault,
  removeVerifiedEmailFromVault,
  savePendingConnectToken,
  savePendingVerifyEmailToken,
  setDefaultVerifiedEmailInVault,
  sha256EmailHex,
  upsertContactsForCreatedRequests,
  upsertVerifiedEmailInVault,
} from "./services/contacts";
import {
  parseScopedPermitRequest,
  parseShieldedL2ActionRequest,
  type NormalizedActionRequest,
  type NormalizedScopedPermitRequest,
} from "./services/actionIntentParser";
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
  syncFortitudeWsDelta,
  waitForFortitudeTxReceipt,
} from "./services/rpc";
import {
  extractWcUriFromLocation,
  FORTITUDE_WEBSITE_FAUCET_URL,
  normalizeGenesisHash,
  parseFortitudeCaip2,
  resolveLiveFortitudeIdentity,
  shouldRedirectFaucetToGistUi,
  validateFortGetTag40Request,
  validateFortSignTransactionRequest,
  validateSlotSpecsForBytes,
} from "./services/wcGuard";
import {
  clearPendingTag40Request,
  extractTag40RequestFromLocation,
  loadPendingTag40Request,
  savePendingTag40Request,
  type PendingTag40Request,
} from "./services/tag40Request";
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
  savedClaimBindingKey,
  shieldedBalanceConsentKey,
  type PendingVaultExitEntry,
  type SavedClaimBindingKey,
  type SavedClaimEntry,
} from "./services/shieldedActions";
import { clearVolatileNoteSyncCache } from "./services/noteSyncCache";
import {
  DEFAULT_FORT_TFRC20_ADDR,
  getKnownFortitudeContract,
  getTokensForChain,
  type TokenConfig,
} from "./services/tokens";
import {
  clearSessionStorageRecord,
  createApiSession,
  deleteEncryptedVaultFromCloud,
  fetchEncryptedVaultFromCloud,
  LOCAL_VAULT_KEY,
  loadLocalVaultRecord,
  loadLocalVaultRecordForCredential,
  loadSessionStorageRecord,
  pushEncryptedVaultToCloud,
  reconcileVaultRecords,
  resumeApiSession,
  revokeApiSession,
  saveLocalVaultRecord,
  saveSessionStorageRecord,
  type StoredVaultRecord,
} from "./services/vaultApi";
import { mergeVaultPayloads } from "./services/vaultMerge";
import { FortitudeWsDeltaPacer, SelfHealingFortitudeWs } from "./services/fortitudeWs";
import {
  clearWcSessions,
  DEFAULT_WC_METHODS,
  HoneypotWcWalletEngine,
  type WcActiveSession,
  type WcContractTagEntry,
  type WcFortitudeMeta,
  type WcPendingRequest,
  type WcSessionProposal,
} from "./services/walletConnect";
import { resolveWcSessionAccount } from "./services/accountSelection";
import { AccountsModal } from "./components/AccountsModal";
import { BulkAddressRequestApprovalPanel } from "./components/BulkAddressRequestApprovalPanel";
import { ConnectApprovalModal } from "./components/ConnectApprovalModal";
import { ContactsModal } from "./components/ContactsModal";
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
import { Tag40RequestModal } from "./components/Tag40RequestModal";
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
const MAX_WC_EVM_GAS_LIMIT = EVM_GAS_LIMIT_CAPS.wc_contract_call;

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
  const lastSyncedPayloadRef = useRef<VaultPayload | null>(null);
  const sessionWrapMetaRef = useRef<{
    sessionId: string;
    sessionToken: string;
    wrapSecret: string;
    vaultId: string;
    credentialId?: string;
    expiresAt: number;
  } | null>(null);
  const lastCloudCheckAtRef = useRef<number>(0);
  const [staleSyncNotice, setStaleSyncNotice] = useState<string | null>(null);
  const [pendingWcUri, setPendingWcUri] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    return extractWcUriFromLocation(window.location).uri;
  });
  const [pendingTag40Request, setPendingTag40Request] = useState<PendingTag40Request | null>(() => {
    if (typeof window === "undefined") return null;
    const extracted = extractTag40RequestFromLocation(window.location);
    if (extracted.hadTag40Param) {
      if (extracted.request) {
        savePendingTag40Request(extracted.request);
        return extracted.request;
      }
      return null;
    }
    return loadPendingTag40Request();
  });
  const [pendingTag40Error, setPendingTag40Error] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    const extracted = extractTag40RequestFromLocation(window.location);
    return extracted.hadTag40Param ? extracted.error : null;
  });
  const [pendingConnectToken, setPendingConnectToken] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    const extracted = extractConnectTokenFromLocation(window.location);
    if (extracted.hadConnectPath) {
      if (extracted.token) {
        savePendingConnectToken(extracted.token);
        return extracted.token;
      }
      return null;
    }
    return loadPendingConnectToken();
  });
  const [pendingConnectError, setPendingConnectError] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    const extracted = extractConnectTokenFromLocation(window.location);
    return extracted.hadConnectPath ? extracted.error : null;
  });
  const [pendingApproveBatchId] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    return extractApproveAddressBatchFromLocation(window.location).batchId;
  });
  const [pendingVerifyEmailToken, setPendingVerifyEmailToken] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    const extracted = extractVerifyEmailTokenFromLocation(window.location);
    if (extracted.hadVerifyParam) {
      if (extracted.token) {
        savePendingVerifyEmailToken(extracted.token);
        return extracted.token;
      }
      return null;
    }
    return loadPendingVerifyEmailToken();
  });
  const verifyingEmailTokenRef = useRef<string | null>(null);
  const emailAutoReconciledRef = useRef<string | null>(null);
  const [showContacts, setShowContacts] = useState(false);
  const [contactsInitialTab, setContactsInitialTab] = useState<
    "book" | "request" | "bulk" | "email"
  >("book");
  const [contactsInitialPreset, setContactsInitialPreset] = useState<
    AddressRequestItem | undefined
  >(undefined);
  const inboxAutoSyncedVaultRef = useRef<string | null>(null);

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

  // Passphrase re-auth confirmation modal for non-passkey fallback vaults (`WALLET-011`, `Grok WALLET-006`)
  const [passConfirmReq, setPassConfirmReq] = useState<{
    actionLabel: string;
    resolve: () => void;
    reject: (err: Error) => void;
  } | null>(null);
  const passConfirmReqRef = useRef(passConfirmReq);
  passConfirmReqRef.current = passConfirmReq;
  const reauthVaultKeyRef = useRef<Promise<UnlockedSession> | null>(null);
  const [passConfirmInput, setPassConfirmInput] = useState("");
  const [passConfirmErr, setPassConfirmErr] = useState<string | null>(null);
  const [passConfirmBusy, setPassConfirmBusy] = useState(false);

  // Non-dismissible passphrase-strength upgrade modal for legacy <12-char passphrases (`Grok WALLET-005`)
  const [weakUpgradeInput, setWeakUpgradeInput] = useState("");
  const [weakUpgradeConfirm, setWeakUpgradeConfirm] = useState("");
  const [weakUpgradeErr, setWeakUpgradeErr] = useState<string | null>(null);
  const [weakUpgradeBusy, setWeakUpgradeBusy] = useState(false);

  // WalletConnect E2E engine
  const wcRef = useRef<HoneypotWcWalletEngine | null>(null);
  const balanceConsentRef = useRef<Map<string, { granted: Set<string>; decided: Set<string> }>>(
    new Map()
  );
  const activeAccountRef = useRef<DerivedWalletAccount | null>(null);
  const derivedAccountsRef = useRef<DerivedWalletAccount[]>([]);
  const allNetworksRef = useRef<NetworkConfig[]>(DEFAULT_NETWORKS);
  const [wcSessions, setWcSessions] = useState<WcActiveSession[]>([]);
  const [wcProposal, setWcProposal] = useState<WcSessionProposal | null>(null);
  const [wcRequestQueue, setWcRequestQueue] = useState<WcPendingRequest[]>([]);
  const [redeemingClaimId, setRedeemingClaimId] = useState<string | null>(null);
  const [claimFromContractInputs, setClaimFromContractInputs] = useState<Record<string, string>>({});
  const wcRequest = wcRequestQueue[0] ?? null;

  const flash = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3800);
  }, []);

  // Immediately strip `#wc=` / `?wc=` pairing secrets and `?action=request-tag40&...`
  // parameters from the URL bar before unlock, and handle subsequent same-tab `#wc=` hash updates.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const stripIfNeeded = () => {
      const extracted = extractWcUriFromLocation(window.location);
      if (extracted.hadWcParam) {
        try {
          window.history.replaceState(null, "", extracted.cleanUrl);
        } catch {}
      }
      const extractedTag40 = extractTag40RequestFromLocation(window.location);
      if (extractedTag40.hadTag40Param) {
        try {
          window.history.replaceState(null, "", extractedTag40.cleanUrl);
        } catch {}
        if (extractedTag40.request) {
          savePendingTag40Request(extractedTag40.request);
          setPendingTag40Request(extractedTag40.request);
          setPendingTag40Error(null);
        } else if (extractedTag40.error) {
          setPendingTag40Error(extractedTag40.error);
        }
      }
      const extractedConnect = extractConnectTokenFromLocation(window.location);
      if (extractedConnect.hadConnectPath) {
        try {
          window.history.replaceState(null, "", extractedConnect.cleanUrl);
        } catch {}
        if (extractedConnect.token) {
          savePendingConnectToken(extractedConnect.token);
          setPendingConnectToken(extractedConnect.token);
          setPendingConnectError(null);
        } else if (extractedConnect.error) {
          setPendingConnectError(extractedConnect.error);
        }
      }
      const extractedEmail = extractVerifyEmailTokenFromLocation(window.location);
      if (extractedEmail.hadVerifyParam) {
        try {
          window.history.replaceState(null, "", extractedEmail.cleanUrl);
        } catch {}
        if (extractedEmail.token) {
          // Defer server confirmation until the user unlocks their Passkey vault so the
          // token is never burned before the verified email can be saved into the vault.
          savePendingVerifyEmailToken(extractedEmail.token);
          setPendingVerifyEmailToken(extractedEmail.token);
        }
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

  useEffect(() => {
    if (session && pendingTag40Error) {
      flash(`Invalid tag40 request link: ${pendingTag40Error}`);
      setPendingTag40Error(null);
    }
  }, [session, pendingTag40Error, flash]);

  useEffect(() => {
    if (session && pendingConnectError) {
      flash(pendingConnectError);
      setPendingConnectError(null);
    }
  }, [session, pendingConnectError, flash]);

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
      ephemeralPayload: unlocked.payload,
      serverUpdatedAt: unlocked.serverUpdatedAt ?? unlocked.payload.updatedAt,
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
      created.sessionId,
      unlocked.vaultId
    );
    sessionWrapMetaRef.current = {
      sessionId: created.sessionId,
      sessionToken: created.sessionToken,
      wrapSecret: created.wrapSecret,
      vaultId: unlocked.vaultId,
      credentialId: unlocked.credentialId,
      expiresAt: created.expiresAt,
    };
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

  /**
   * Re-wraps the latest `ephemeralPayload` into this tab's `sessionStorage` locally (~0.2ms, zero network
   * roundtrips, never storing permanent PRF/passphrase keys per `WALLET-005`) so refreshing this tab
   * NEVER reverts contacts, address requests, verified email, or synced cloud updates.
   */
  const refreshStoredSessionPayload = useCallback(
    async (unlocked: UnlockedSession) => {
      const meta = sessionWrapMetaRef.current;
      if (!meta || meta.vaultId !== unlocked.vaultId) {
        await establishBrowserSession(unlocked);
        return;
      }
      try {
        const secrets: SessionSecretsPlaintext = {
          ephemeralPayload: unlocked.payload,
          serverUpdatedAt: unlocked.serverUpdatedAt ?? unlocked.payload.updatedAt,
          ...(unlocked.passphraseSaltB64 ? { passphraseSaltB64: unlocked.passphraseSaltB64 } : {}),
          ...(unlocked.passphraseScheme ? { passphraseScheme: unlocked.passphraseScheme } : {}),
          ...(unlocked.passphraseKdfParams
            ? { passphraseKdfParams: unlocked.passphraseKdfParams }
            : {}),
          authToken: unlocked.authToken,
          authHash: unlocked.authHash,
        };
        const wrappedSession = await wrapSessionSecrets(
          secrets,
          meta.wrapSecret,
          meta.sessionToken,
          meta.sessionId,
          unlocked.vaultId
        );
        saveSessionStorageRecord({
          version: 1,
          sessionId: meta.sessionId,
          sessionToken: meta.sessionToken,
          vaultId: unlocked.vaultId,
          credentialId: unlocked.credentialId ?? meta.credentialId,
          wrappedSession,
          expiresAt: meta.expiresAt,
        });
      } catch {
        // Non-fatal: fall back to minting a fresh wrapped session if local re-wrap fails
        await establishBrowserSession(unlocked);
      }
    },
    [establishBrowserSession]
  );

  const handleSessionUnlocked = useCallback(
    (unlocked: UnlockedSession) => {
      const normalized: UnlockedSession = {
        ...unlocked,
        serverUpdatedAt: unlocked.serverUpdatedAt ?? unlocked.payload.updatedAt,
        remoteUpdateAvailable: false,
      };
      setStaleSyncNotice(null);
      lastSyncedPayloadRef.current = normalized.payload;
      latestSessionRef.current = normalized;
      setSession(normalized);
      void establishBrowserSession(normalized);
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
          stored.sessionId,
          stored.vaultId
        );
        const cloudRec = await fetchEncryptedVaultFromCloud({
          vaultId: stored.vaultId,
          credentialId: stored.credentialId,
          authToken: secrets.authToken,
        });
        const localRec = loadLocalVaultRecordForCredential(stored.credentialId);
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
        let cloudSynced = !needsCloudPush;
        let resolvedServerUpdatedAt = cloudRec?.updatedAt ?? rec.updatedAt ?? 0;
        let resolvedScheme = secrets.passphraseScheme ?? rec.envelope.scheme;
        let resolvedKdfParams = secrets.passphraseKdfParams ?? rec.envelope.kdfParams;
        let resolvedAuthToken = secrets.authToken;
        let resolvedAuthHash = secrets.authHash;
        let pendingLegacyAuthToken: string | undefined;
        let requiresPassphraseStrengthUpgrade = false;

        if (prfSecret) {
          payload = await decryptVaultWithPrf(rec.envelope, prfSecret);
          if (needsCloudPush) {
            if (cloudRec && localRec && cloudRec.vaultId === localRec.vaultId) {
              try {
                const cloudPayload = await decryptVaultWithPrf(cloudRec.envelope, prfSecret);
                payload = mergeVaultPayloads(null, cloudPayload, payload);
              } catch {}
            }
            const nextTs = Math.max(
              Date.now(),
              (rec.updatedAt || 0) + 1,
              (cloudRec?.updatedAt || 0) + 1,
              (payload.updatedAt || 0) + 1
            );
            payload = { ...payload, updatedAt: nextTs };
            const reEnvelope = await encryptVaultWithPrf(payload, prfSecret, { vaultId: rec.vaultId });
            const pushed = await pushEncryptedVaultToCloud({
              vaultId: rec.vaultId,
              credentialId: stored.credentialId,
              seedFingerprint: computeSeedFingerprint(payload.mnemonic),
              authHash: resolvedAuthHash,
              authToken: resolvedAuthToken,
              envelope: reEnvelope,
              updatedAt: nextTs,
              ...(cloudRec?.updatedAt ? { expectedUpdatedAt: cloudRec.updatedAt } : {}),
            });
            cloudSynced = pushed.synced;
            if (pushed.synced) resolvedServerUpdatedAt = nextTs;
          } else {
            resolvedServerUpdatedAt = rec.updatedAt || payload.updatedAt || 0;
          }
        } else if (secrets.passphrase) {
          // Always upgrade any legacy PBKDF2 envelope (even 8..=11 char passphrases) to Argon2id (`Grok WALLET-005`)
          const upgraded = await unlockAndUpgradePassphraseVault(rec.envelope, secrets.passphrase);
          payload = upgraded.payload;
          resolvedScheme = upgraded.scheme;
          resolvedKdfParams = upgraded.kdfParams;
          resolvedAuthToken = upgraded.authToken;
          resolvedAuthHash = upgraded.authHash;
          requiresPassphraseStrengthUpgrade = upgraded.requiresPassphraseStrengthUpgrade;
          if (upgraded.upgradedFromLegacyKdf || needsCloudPush) {
            const nextTs = Math.max(Date.now(), (rec.updatedAt || 0) + 1, (payload.updatedAt || 0) + 1);
            payload = { ...payload, updatedAt: nextTs };
            const envelopeToPush = await encryptVaultWithPassphrase(
              payload,
              secrets.passphrase,
              upgraded.saltB64,
              {
                scheme: "passphrase-argon2id-hkdf-aes256gcm",
                kdfParams: upgraded.kdfParams,
                enforceMinLength: false,
                vaultId: rec.vaultId,
              }
            );
            const pushed = await pushEncryptedVaultToCloud({
              vaultId: rec.vaultId,
              credentialId: stored.credentialId,
              seedFingerprint: computeSeedFingerprint(payload.mnemonic),
              authHash: resolvedAuthHash,
              authToken: resolvedAuthToken,
              ...(upgraded.previousAuthToken
                ? { previousAuthToken: upgraded.previousAuthToken }
                : {}),
              envelope: envelopeToPush,
              updatedAt: nextTs,
              ...(cloudRec?.updatedAt ? { expectedUpdatedAt: cloudRec.updatedAt } : {}),
            });
            cloudSynced = pushed.synced;
            if (pushed.synced) resolvedServerUpdatedAt = nextTs;
            if (!pushed.synced && upgraded.previousAuthToken) {
              // Cloud still stores the legacy PBKDF2 authHash; retain previousAuthToken so
              // the next cloud sync completes migration cleanly instead of hitting 403.
              pendingLegacyAuthToken = upgraded.previousAuthToken;
            }
          } else {
            resolvedServerUpdatedAt = rec.updatedAt || payload.updatedAt || 0;
          }
        } else if (secrets.ephemeralPayload) {
          // WALLET-005: Ephemeral session-copy resume without storing permanent PRF/passphrase in sessionStorage.
          const sessionRev = secrets.serverUpdatedAt ?? secrets.ephemeralPayload.updatedAt ?? 0;
          const latestRev = rec.updatedAt ?? 0;
          if (latestRev > sessionRev) {
            // Another tab or device wrote a strictly newer encrypted vault! Never trap the user on
            // an outdated cached snapshot across reloads — prompt a quick Passkey unlock to decrypt it.
            clearSessionStorageRecord();
            void revokeApiSession({
              sessionId: stored.sessionId,
              sessionToken: stored.sessionToken,
            });
            if (!cancelled) {
              setStaleSyncNotice(
                "Your vault was updated in another tab or device — unlock with your Passkey to load the latest contacts and vault data."
              );
            }
            return;
          }
          payload = secrets.ephemeralPayload;
          resolvedServerUpdatedAt = Math.max(sessionRev, latestRev, payload.updatedAt || 0);
          cloudSynced = true;
        } else {
          clearSessionStorageRecord();
          return;
        }
        if (cancelled) {
          prfSecret?.fill(0);
          return;
        }
        const restored: UnlockedSession = {
          vaultId: rec.vaultId,
          credentialId: stored.credentialId,
          prfSecret,
          passphrase: secrets.passphrase,
          passphraseSaltB64: secrets.passphraseSaltB64 ?? rec.envelope.saltB64,
          passphraseScheme: resolvedScheme,
          passphraseKdfParams: resolvedKdfParams,
          requiresPassphraseStrengthUpgrade,
          ...(pendingLegacyAuthToken ? { pendingLegacyAuthToken } : {}),
          authToken: resolvedAuthToken,
          authHash: resolvedAuthHash,
          payload,
          cloudSynced,
          serverUpdatedAt: resolvedServerUpdatedAt || payload.updatedAt,
          remoteUpdateAvailable: false,
        };
        sessionWrapMetaRef.current = {
          sessionId: stored.sessionId,
          sessionToken: stored.sessionToken,
          wrapSecret: resumed.wrapSecret,
          vaultId: rec.vaultId,
          credentialId: stored.credentialId,
          expiresAt: resumed.expiresAt,
        };
        lastSyncedPayloadRef.current = payload;
        const authHashRotated = resolvedAuthHash !== secrets.authHash;
        const kdfMetadataChanged =
          resolvedScheme !== secrets.passphraseScheme ||
          JSON.stringify(resolvedKdfParams ?? null) !==
            JSON.stringify(secrets.passphraseKdfParams ?? null);
        if (authHashRotated && cloudSynced) {
          // Server-side `VAULT#<vaultId>` now pins the rotated Argon2id `resolvedAuthHash`,
          // so `SESS#<stored.sessionId>` (bound to the old PBKDF2 hash per `WALLET-012`) would
          // fail with 403 on the next reload; mint a fresh server session and revoke the old one!
          saveSessionStorageRecord({
            ...stored,
            expiresAt: resumed.expiresAt,
          });
          void establishBrowserSession(restored);
        } else if (
          !authHashRotated &&
          (resolvedAuthToken !== secrets.authToken ||
            kdfMetadataChanged ||
            secrets.prfSecretB64 ||
            secrets.passphrase ||
            secrets.serverUpdatedAt !== restored.serverUpdatedAt)
        ) {
          const updatedWrappedSession = await wrapSessionSecrets(
            {
              ephemeralPayload: payload,
              serverUpdatedAt: restored.serverUpdatedAt,
              ...(resolvedScheme ? { passphraseScheme: resolvedScheme } : {}),
              ...(resolvedKdfParams ? { passphraseKdfParams: resolvedKdfParams } : {}),
              authToken: resolvedAuthToken,
              authHash: resolvedAuthHash,
            },
            resumed.wrapSecret,
            stored.sessionToken,
            stored.sessionId,
            rec.vaultId
          );
          saveSessionStorageRecord({
            ...stored,
            wrappedSession: updatedWrappedSession,
            expiresAt: resumed.expiresAt,
          });
        } else {
          // Keep stored.wrappedSession aligned with the live server session's authHash when
          // cloud rotation has not yet succeeded (`!cloudSynced`), preventing reload 403 loops.
          saveSessionStorageRecord({
            ...stored,
            expiresAt: resumed.expiresAt,
          });
        }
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

  const promptPassphraseReauth = useCallback((actionLabel: string): Promise<void> => {
    if (passConfirmReqRef.current) {
      return Promise.reject(new Error("Another authorization prompt is already open."));
    }
    return new Promise<void>((resolve, reject) => {
      setPassConfirmInput("");
      setPassConfirmErr(null);
      setPassConfirmBusy(false);
      setPassConfirmReq({ actionLabel, resolve, reject });
    });
  }, []);

  const hydratePasskeyPrfForSession = useCallback(async (cur: UnlockedSession): Promise<UnlockedSession> => {
    const boundId = cur.credentialId?.trim();
    if (!boundId) {
      throw new Error("Security block: passkey re-authentication requires a bound credentialId.");
    }
    const auth = await authenticateWithPasskey(boundId);
    if (auth.credentialId !== boundId) {
      auth.prfSecret?.fill(0);
      throw new Error("Passkey credential did not match the unlocked Honeypot vault.");
    }
    if (!auth.prfSecret) {
      throw new Error(
        "Passkey verification failed: authenticator did not return required WebAuthn PRF output."
      );
    }
    const derived = await deriveCloudAuth(auth.prfSecret);
    if (!constantTimeStringEqual(derived.authHash, cur.authHash)) {
      auth.prfSecret.fill(0);
      throw new Error("Passkey verification failed: authenticator PRF secret does not match unlocked vault.");
    }
    const latest = latestSessionRef.current;
    if (!latest || latest.vaultId !== cur.vaultId) {
      auth.prfSecret.fill(0);
      throw new Error("Honeypot session changed during Passkey re-authentication.");
    }
    const hydrated: UnlockedSession = {
      ...latest,
      prfSecret: auth.prfSecret,
      authToken: derived.authToken,
      authHash: derived.authHash,
    };
    latestSessionRef.current = hydrated;
    setSession(hydrated);
    return hydrated;
  }, []);

  const ensureVaultEncryptionKey = useCallback(
    async (actionLabel: string): Promise<UnlockedSession> => {
      const cur = latestSessionRef.current;
      if (!cur) {
        throw new Error("Honeypot is locked. Unlock your vault first.");
      }
      if (cur.prfSecret || cur.passphrase) {
        return cur;
      }
      if (reauthVaultKeyRef.current) {
        return reauthVaultKeyRef.current;
      }
      const p = (async () => {
        if (cur.credentialId && cur.credentialId.trim()) {
          return await hydratePasskeyPrfForSession(cur);
        }
        await promptPassphraseReauth(actionLabel);
        const after = latestSessionRef.current;
        if (!after || after.vaultId !== cur.vaultId || (!after.prfSecret && !after.passphrase)) {
          throw new Error("Vault encryption key was not restored after re-authentication.");
        }
        return after;
      })().finally(() => {
        reauthVaultKeyRef.current = null;
      });
      reauthVaultKeyRef.current = p;
      return p;
    },
    [hydratePasskeyPrfForSession, promptPassphraseReauth]
  );

  const authorizeDestructiveAction = useCallback(async (actionLabel: string): Promise<void> => {
    const cur = latestSessionRef.current;
    await authorizeDestructiveActionWithSession({
      actionLabel,
      session: cur,
      confirmPasskey: async (credentialId, expectedPrfSecret) => {
        if (expectedPrfSecret) {
          await confirmPasskeyAction(credentialId, expectedPrfSecret);
          return;
        }
        const live = latestSessionRef.current;
        if (!live || live.credentialId?.trim() !== credentialId) {
          throw new Error("Honeypot is locked. Unlock with your Passkey first.");
        }
        // WALLET-006: On a resumed Passkey session (`!prfSecret`), live Passkey verification
        // verifies derived `authHash` AND hydrates `prfSecret` in RAM for subsequent vault persistence.
        await hydratePasskeyPrfForSession(live);
      },
      requestPassphraseReauth: promptPassphraseReauth,
    });
  }, [hydratePasskeyPrfForSession, promptPassphraseReauth]);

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
      sessionWrapMetaRef.current = null;
      lastSyncedPayloadRef.current = null;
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

  // Sync decrypted per-chain EVM fee cap overrides into `evmFeePolicy` (cleared automatically on lock!)
  useEffect(() => {
    setActiveEvmFeeCapOverrides(session?.payload.evmFeeCapOverrides ?? null);
  }, [session?.payload.evmFeeCapOverrides]);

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
  derivedAccountsRef.current = derivedAccounts;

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

  const encryptPayloadForSession = useCallback(
    async (active: UnlockedSession, payloadToEncrypt: VaultPayload) => {
      // NEVER encrypt or sync passphrase vaults under legacy PBKDF2 (`Grok WALLET-005`)!
      return active.prfSecret
        ? await encryptVaultWithPrf(payloadToEncrypt, active.prfSecret, {
            vaultId: active.vaultId,
          })
        : await encryptVaultWithPassphrase(
            payloadToEncrypt,
            active.passphrase ?? "",
            active.passphraseSaltB64,
            {
              scheme: "passphrase-argon2id-hkdf-aes256gcm",
              kdfParams: active.passphraseKdfParams ?? { ...DEFAULT_ARGON2_PARAMS },
              enforceMinLength: false,
              vaultId: active.vaultId,
            }
          );
    },
    []
  );

  const decryptRecordForSession = useCallback(
    async (active: UnlockedSession, rec: StoredVaultRecord): Promise<VaultPayload> => {
      if (active.prfSecret) {
        return await decryptVaultWithPrf(rec.envelope, active.prfSecret);
      }
      if (active.passphrase) {
        return await decryptVaultWithPassphrase(rec.envelope, active.passphrase);
      }
      throw new Error("Vault encryption key is not loaded in memory.");
    },
    []
  );

  /**
   * Pulls and decrypts a newer encrypted vault revision written by another tab (`localStorage`
   * `"storage"` event) or another device (`/api/vault/get`).
   * - When `prfSecret` / `passphrase` is in RAM, decrypts & adopts seamlessly with zero prompts!
   * - When resumed from `sessionStorage` without `prfSecret`, flags `remoteUpdateAvailable: true`
   *   on background checks, or prompts Passkey once when `interactive: true` (hydrating RAM for
   *   subsequent silent cross-tab syncs).
   * - If this tab had unsynced local edits, merges non-destructively via 3-way `mergeVaultPayloads`
   *   and pushes the merged result so neither tab loses contacts, requests, or claims.
   */
  const syncVaultFromRemote = useCallback(
    async (opts?: {
      interactive?: boolean;
      preferredRec?: StoredVaultRecord | null;
      skipCloudFetch?: boolean;
    }): Promise<{ updated: boolean; needsUnlock?: boolean }> => {
      const result: { updated: boolean; needsUnlock?: boolean } = { updated: false };
      const job = persistQueueRef.current.then(async () => {
        let cur = latestSessionRef.current;
        if (!cur) return;

        let bestRec: StoredVaultRecord | null = null;
        const consider = (cand: StoredVaultRecord | null | undefined) => {
          if (!cand || cand.vaultId !== cur!.vaultId || !cand.envelope) return;
          if (!bestRec || (Number(cand.updatedAt) || 0) > (Number(bestRec.updatedAt) || 0)) {
            bestRec = cand;
          }
        };

        consider(opts?.preferredRec);
        consider(loadLocalVaultRecord());
        if (!opts?.skipCloudFetch) {
          const cloudRec = await fetchEncryptedVaultFromCloud({
            vaultId: cur.vaultId,
            credentialId: cur.credentialId,
            authToken: cur.authToken,
          });
          consider(cloudRec);
        }

        const currentRev = cur.serverUpdatedAt ?? cur.payload.updatedAt ?? 0;
        const bestRev = bestRec ? Number((bestRec as StoredVaultRecord).updatedAt) || 0 : 0;
        if (!bestRec || bestRev <= currentRev) {
          if (cur.remoteUpdateAvailable) {
            const cleared: UnlockedSession = {
              ...cur,
              remoteUpdateAvailable: false,
              cloudSynced:
                lastSyncedPayloadRef.current?.updatedAt === cur.payload.updatedAt
                  ? true
                  : cur.cloudSynced,
            };
            latestSessionRef.current = cleared;
            setSession(cleared);
          }
          return;
        }

        const targetRec = bestRec as StoredVaultRecord;
        if (!cur.prfSecret && !cur.passphrase) {
          if (!opts?.interactive) {
            if (!cur.remoteUpdateAvailable || cur.cloudSynced) {
              const flagged: UnlockedSession = {
                ...cur,
                cloudSynced: false,
                remoteUpdateAvailable: true,
              };
              latestSessionRef.current = flagged;
              setSession(flagged);
            }
            result.needsUnlock = true;
            return;
          }
          cur = await ensureVaultEncryptionKey("Sync latest encrypted vault from cloud");
        }

        const remotePayload = await decryptRecordForSession(cur, targetRec);
        // Mirror newer cloud ciphertext into localStorage so other same-origin tabs see it too.
        const curLocal = loadLocalVaultRecord();
        if (
          !curLocal ||
          curLocal.vaultId !== targetRec.vaultId ||
          (Number(curLocal.updatedAt) || 0) < bestRev
        ) {
          saveLocalVaultRecord(targetRec);
        }

        const liveNow = latestSessionRef.current;
        if (!liveNow || liveNow.vaultId !== cur.vaultId) return;
        const active: UnlockedSession = {
          ...liveNow,
          prfSecret: liveNow.prfSecret ?? cur.prfSecret,
          passphrase: liveNow.passphrase ?? cur.passphrase,
          authToken: cur.authToken,
          authHash: cur.authHash,
        };

        const hasUnsyncedLocalEdits =
          active.cloudSynced === false &&
          !active.remoteUpdateAvailable &&
          (active.payload.updatedAt || 0) > (lastSyncedPayloadRef.current?.updatedAt ?? 0);

        if (hasUnsyncedLocalEdits) {
          const merged = mergeVaultPayloads(
            lastSyncedPayloadRef.current,
            remotePayload,
            active.payload
          );
          merged.updatedAt = Math.max(Date.now(), bestRev + 1, merged.updatedAt);
          const env = await encryptPayloadForSession(active, merged);
          const pushed = await pushEncryptedVaultToCloud({
            vaultId: active.vaultId,
            credentialId: active.credentialId,
            seedFingerprint: computeSeedFingerprint(merged.mnemonic),
            authHash: active.authHash,
            authToken: active.authToken,
            ...(active.pendingLegacyAuthToken
              ? { previousAuthToken: active.pendingLegacyAuthToken }
              : {}),
            envelope: env,
            updatedAt: merged.updatedAt,
            expectedUpdatedAt: bestRev,
          });
          const nextRev = pushed.synced ? merged.updatedAt : bestRev;
          if (pushed.synced) lastSyncedPayloadRef.current = merged;
          const updated: UnlockedSession = {
            ...active,
            payload: merged,
            serverUpdatedAt: nextRev,
            cloudSynced: pushed.synced,
            remoteUpdateAvailable: false,
            ...(active.pendingLegacyAuthToken && pushed.synced
              ? { pendingLegacyAuthToken: undefined }
              : {}),
          };
          latestSessionRef.current = updated;
          setSession(updated);
          void refreshStoredSessionPayload(updated);
          result.updated = true;
          return;
        }

        lastSyncedPayloadRef.current = remotePayload;
        const adopted: UnlockedSession = {
          ...active,
          payload: remotePayload,
          serverUpdatedAt: Math.max(bestRev, remotePayload.updatedAt || 0),
          cloudSynced: true,
          remoteUpdateAvailable: false,
        };
        latestSessionRef.current = adopted;
        setSession(adopted);
        void refreshStoredSessionPayload(adopted);
        result.updated = true;
      });
      persistQueueRef.current = job.catch(() => {});
      await job;
      return result;
    },
    [
      decryptRecordForSession,
      encryptPayloadForSession,
      ensureVaultEncryptionKey,
      refreshStoredSessionPayload,
    ]
  );

  // Live cross-tab sync: whenever another Honeypot tab writes an encrypted vault update to
  // `localStorage`, decrypt & apply it in real time (zero plaintext ever crosses storage!).
  useEffect(() => {
    if (!session || typeof window === "undefined") return;
    const onStorage = (e: StorageEvent) => {
      if (e.key !== LOCAL_VAULT_KEY || !e.newValue) return;
      try {
        const parsed = JSON.parse(e.newValue) as StoredVaultRecord;
        const cur = latestSessionRef.current;
        if (!cur || !parsed || parsed.vaultId !== cur.vaultId) return;
        const curRev = cur.serverUpdatedAt ?? cur.payload.updatedAt ?? 0;
        if ((Number(parsed.updatedAt) || 0) <= curRev) return;
        void syncVaultFromRemote({
          interactive: false,
          preferredRec: parsed,
          skipCloudFetch: true,
        }).catch(() => {});
      } catch {}
    };
    const onFocusOrVisible = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      const now = Date.now();
      if (now - lastCloudCheckAtRef.current < 5_000) return;
      lastCloudCheckAtRef.current = now;
      void syncVaultFromRemote({ interactive: false }).catch(() => {});
    };
    window.addEventListener("storage", onStorage);
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
    };
  }, [session?.vaultId, syncVaultFromRemote]);

  // Persist encrypted vault to localStorage + cloud backup on every state mutation.
  // Serialized via `persistQueueRef` and `latestSessionRef` so rapid updates never race or drop fields.
  // Automatically resolves 409 conflicts from other tabs/devices via 3-way merge + retry!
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
        let active = latestSessionRef.current;
        if (!active || active.vaultId !== cur.vaultId) return;
        let reauthenticatedNow = false;
        if (!active.prfSecret && !active.passphrase) {
          // WALLET-006: Never silently drop savedClaims, pendingVaultExits, or account edits
          // during a resumed ephemeral session — prompt for Passkey PRF / passphrase re-authentication!
          try {
            active = await ensureVaultEncryptionKey("Save encrypted vault changes");
            reauthenticatedNow = true;
          } catch (reauthErr: any) {
            const latestNow = latestSessionRef.current;
            if (latestNow && latestNow.vaultId === cur.vaultId) {
              const unsynced: UnlockedSession = { ...latestNow, cloudSynced: false };
              latestSessionRef.current = unsynced;
              setSession(unsynced);
              void refreshStoredSessionPayload(unsynced);
            }
            flash(
              reauthErr?.message
                ? `Re-authentication required to persist vault changes: ${reauthErr.message}`
                : "Re-authenticate with your Passkey or passphrase to persist vault changes."
            );
            return;
          }
        }

        let payloadToPush = active.payload;
        let expectedRev = active.serverUpdatedAt && active.serverUpdatedAt > 0
          ? active.serverUpdatedAt
          : undefined;
        let sync: { ok: boolean; synced: boolean; conflict?: boolean; error?: string } = {
          ok: false,
          synced: false,
        };

        for (let attempt = 0; attempt < 3; attempt++) {
          const envelope = await encryptPayloadForSession(active, payloadToPush);
          const seedFingerprint = computeSeedFingerprint(payloadToPush.mnemonic);
          sync = await pushEncryptedVaultToCloud({
            vaultId: active.vaultId,
            credentialId: active.credentialId,
            seedFingerprint,
            authHash: active.authHash,
            authToken: active.authToken,
            ...(active.pendingLegacyAuthToken
              ? { previousAuthToken: active.pendingLegacyAuthToken }
              : {}),
            envelope,
            updatedAt: payloadToPush.updatedAt,
            ...(expectedRev !== undefined ? { expectedUpdatedAt: expectedRev } : {}),
          });

          if (sync.synced || !sync.conflict || attempt === 2) {
            break;
          }

          // 409 conflict: another tab or device pushed a newer revision — fetch, decrypt, 3-way merge & retry!
          const cloudRec = await fetchEncryptedVaultFromCloud({
            vaultId: active.vaultId,
            credentialId: active.credentialId,
            authToken: active.authToken,
          });
          const localRec = loadLocalVaultRecord();
          const latestRec =
            cloudRec &&
            localRec &&
            localRec.vaultId === active.vaultId &&
            (Number(localRec.updatedAt) || 0) > (Number(cloudRec.updatedAt) || 0)
              ? localRec
              : (cloudRec ?? (localRec?.vaultId === active.vaultId ? localRec : null));
          if (!latestRec) break;
          try {
            const remotePayload = await decryptRecordForSession(active, latestRec);
            const merged = mergeVaultPayloads(
              lastSyncedPayloadRef.current,
              remotePayload,
              latestSessionRef.current?.payload ?? payloadToPush
            );
            const remoteRev = Number(latestRec.updatedAt) || remotePayload.updatedAt || 0;
            merged.updatedAt = Math.max(Date.now(), remoteRev + 1, merged.updatedAt);
            payloadToPush = merged;
            expectedRev = remoteRev > 0 ? remoteRev : undefined;
            lastSyncedPayloadRef.current = remotePayload;
          } catch {
            break;
          }
        }

        const migratedLegacyNow = Boolean(active.pendingLegacyAuthToken && sync.synced);
        if (sync.synced) {
          lastSyncedPayloadRef.current = payloadToPush;
        }
        const liveBeforeUpdate = latestSessionRef.current;
        const sessionSnapshot: UnlockedSession = {
          ...(liveBeforeUpdate && liveBeforeUpdate.vaultId === active.vaultId
            ? liveBeforeUpdate
            : active),
          prfSecret: liveBeforeUpdate?.prfSecret ?? active.prfSecret,
          passphrase: liveBeforeUpdate?.passphrase ?? active.passphrase,
          payload: sync.synced ? payloadToPush : (liveBeforeUpdate?.payload ?? active.payload),
          serverUpdatedAt: sync.synced
            ? payloadToPush.updatedAt
            : (expectedRev ?? liveBeforeUpdate?.serverUpdatedAt ?? active.serverUpdatedAt),
          cloudSynced: sync.synced,
          remoteUpdateAvailable: sync.synced ? false : Boolean(sync.conflict),
          ...(migratedLegacyNow ? { pendingLegacyAuthToken: undefined } : {}),
        };
        if (liveBeforeUpdate && liveBeforeUpdate.vaultId === active.vaultId) {
          latestSessionRef.current = sessionSnapshot;
          setSession(sessionSnapshot);
        }
        if (!sync.synced) {
          if (sync.conflict) {
            flash(
              "Cloud vault has a newer update from another tab/device — tap Sync Latest to reconcile."
            );
          } else {
            flash(`Saved locally — cloud sync failed (${sync.error || "retry needed"}).`);
          }
        }
        if (payloadToPush.autoLockMinutes !== prevAutoLock || migratedLegacyNow) {
          void establishBrowserSession(sessionSnapshot);
        } else if (sync.synced || reauthenticatedNow) {
          void refreshStoredSessionPayload(sessionSnapshot);
        }
      });
      persistQueueRef.current = job.catch(() => {});
      await job;
    },
    [
      decryptRecordForSession,
      encryptPayloadForSession,
      ensureVaultEncryptionKey,
      establishBrowserSession,
      flash,
      refreshStoredSessionPayload,
    ]
  );

  // Complete email verification link AFTER Passkey unlock so we bind it to the unlocked
  // vault and immediately persist `verifiedEmail` inside the Passkey-encrypted payload.
  useEffect(() => {
    if (!session || !pendingVerifyEmailToken) return;
    if (verifyingEmailTokenRef.current === pendingVerifyEmailToken) return;
    verifyingEmailTokenRef.current = pendingVerifyEmailToken;
    const tok = pendingVerifyEmailToken;
    let cancelled = false;
    void (async () => {
      try {
        const res = await confirmEmailVerifyApi({
          token: tok,
          vaultId: session.vaultId,
          authToken: session.authToken,
        });
        if (cancelled) return;
        clearPendingVerifyEmailToken();
        setPendingVerifyEmailToken(null);
        const pending = session.payload.pendingEmailVerification;
        const existingList = getVerifiedEmailsList(session.payload);
        if (pending && res.emailHash && (await sha256EmailHex(pending.email)) === res.emailHash) {
          const normEmail = pending.email.trim().toLowerCase();
          await persistPayload((prev) => ({
            ...prev,
            ...upsertVerifiedEmailInVault(prev, {
              email: normEmail,
              verifiedAt: res.verifiedAtMs,
              displayName: pending.displayName || undefined,
            }),
          }));
          setContactsInitialTab("email");
          setShowContacts(true);
          flash(`Verified ${normEmail} and saved it in your Passkey vault!`);
        } else {
          let matchedExisting: string | null = null;
          if (res.emailHash) {
            for (const em of existingList) {
              if ((await sha256EmailHex(em.email)) === res.emailHash) {
                matchedExisting = em.email;
                break;
              }
            }
          }
          if (matchedExisting) {
            setContactsInitialTab("email");
            setShowContacts(true);
            flash(`${matchedExisting} is verified in your Passkey vault.`);
          } else {
            setContactsInitialTab("email");
            setShowContacts(true);
            flash(
              "Email verified on the server! Enter your email address once below to save it in your encrypted vault."
            );
          }
        }
      } catch (err: any) {
        if (cancelled) return;
        clearPendingVerifyEmailToken();
        setPendingVerifyEmailToken(null);
        flash(err?.message || "Email verification link is invalid or expired.");
      } finally {
        if (verifyingEmailTokenRef.current === tok) {
          verifyingEmailTokenRef.current = null;
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [session, pendingVerifyEmailToken, persistPayload, flash]);

  // If the user started verification in one tab and clicked the email link in another tab,
  // auto-promote `pendingEmailVerification` into `verifiedEmails` on vault unlock / sync
  // (works for 1st, 2nd, or Nth verified sender email!).
  useEffect(() => {
    if (!session) return;
    const pending = session.payload.pendingEmailVerification;
    if (!pending?.email) return;
    const normPending = pending.email.trim().toLowerCase();
    const existingList = getVerifiedEmailsList(session.payload);
    if (existingList.some((e) => e.email === normPending)) return;
    const key = `${session.vaultId}:${normPending}`;
    if (emailAutoReconciledRef.current === key) return;
    emailAutoReconciledRef.current = key;
    let cancelled = false;
    void fetchEmailStatusApi({
      vaultId: session.vaultId,
      authToken: session.authToken,
      email: normPending,
    })
      .then(async (st) => {
        if (cancelled || !st.verified) return;
        await persistPayload((prev) => ({
          ...prev,
          ...upsertVerifiedEmailInVault(prev, {
            email: normPending,
            verifiedAt: st.verifiedAtMs ?? Date.now(),
            displayName: pending.displayName || undefined,
          }),
        }));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [session, persistPayload]);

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

  const balancesScopeRef = useRef(balancesScope);
  balancesScopeRef.current = balancesScope;

  // Fetch balances + USD prices when account or network changes (`[C2]` preserves last-known
  // balance for the SAME account/network on transient RPC 503 instead of silently overwriting with 0!)
  const refreshBalances = useCallback(
    async (options?: { silent?: boolean }) => {
      if (!activeAccount) return;
      const scope = `${activeAccount.id}:${activeNetwork.key}`;
      const seq = ++balanceFetchSeqRef.current;
      const silent = options?.silent === true;
      if (!silent) setLoadingBal(true);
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
          const sameScope = balancesScopeRef.current === scope;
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
        balancesScopeRef.current = scope;
        setBalancesScope(scope);
        const firstErr = Object.values(balRes.errors)[0];
        if (firstErr && !silent) {
          flash(`RPC temporarily unavailable (${firstErr}), showing last-known balance`);
        }
        setPrices((prev) => ({ ...prev, ...priceMap }));
      } finally {
        if (!silent && seq === balanceFetchSeqRef.current) {
          setLoadingBal(false);
        }
      }
    },
    [activeAccount, activeNetwork, activeTokens, flash]
  );

  const refreshBalancesRef = useRef(refreshBalances);
  refreshBalancesRef.current = refreshBalances;

  useEffect(() => {
    void refreshBalances();
  }, [refreshBalances]);

  // Self-healing Fortitude RPC WebSocket head tracker with single-flight burst-paced delta sync:
  // - Uses active JSON-RPC `fort_blockNumber` heartbeat (never spuriously disconnects on 60s empty blocks).
  // - Pauses while tab is hidden and paces bursts (>= 4s cooldown, single-flight, compact nullifiers).
  // - Skips full `refreshBalances()`, `/api/prices`, and contract `fort_call` queries on unrelated traffic!
  const activeFortAccountId = activeAccount?.fortitude ? activeAccount.id : null;
  useEffect(() => {
    if (
      !session ||
      !activeFortAccountId ||
      activeNetwork.kind !== "fortitude" ||
      activeNetwork.isComingSoon
    ) {
      return;
    }
    let disposed = false;
    const expectedScope = `${activeFortAccountId}:${activeNetwork.key}`;
    const pacer = new FortitudeWsDeltaPacer({
      initialDebounceMs: 400,
      minIntervalMs: 4_000,
      onSync: async (signal) => {
        if (disposed) return;
        const liveAcct = activeAccountRef.current;
        if (!liveAcct?.fortitude || liveAcct.id !== activeFortAccountId) return;
        const delta = await syncFortitudeWsDelta(activeNetwork, liveAcct.fortitude, {
          noteRootChanged: signal.noteRootChanged,
          nullifierRootChanged: signal.nullifierRootChanged,
          tipHeight: signal.tipHeight > 0 ? signal.tipHeight : undefined,
        });
        if (disposed || !delta.fortChanged) return;
        // Immediately reflect native FORT change without flashing the loading spinner,
        // then quietly refresh any tracked Fortitude tokens (with 60s cached USD prices).
        setBalances((prev) =>
          balancesScopeRef.current === expectedScope
            ? { ...prev, native: delta.totalBalance }
            : prev
        );
        void refreshBalancesRef.current({ silent: true });
      },
    });
    const fortWs = new SelfHealingFortitudeWs({
      rpcUrl: activeNetwork.rpcUrl,
      expectedChainId: activeNetwork.chainId,
      onStateRootsChanged: (ev, changes) => {
        pacer.notify({
          noteRootChanged: changes.noteRootChanged,
          nullifierRootChanged: changes.nullifierRootChanged,
          tipHeight: ev.finalized_height > 0 ? ev.finalized_height : ev.height,
        });
      },
    });
    fortWs.start();
    return () => {
      disposed = true;
      pacer.dispose();
      fortWs.close();
    };
  }, [
    session?.vaultId,
    activeFortAccountId,
    activeNetwork.key,
    activeNetwork.kind,
    activeNetwork.isComingSoon,
    activeNetwork.rpcUrl,
    activeNetwork.chainId,
  ]);

  // Scrub legacy global `honeypot:mcp_linked` localStorage flag on boot so a second vault on the
  // same browser never silently publishes its addresses (`WALLET-015`).
  useEffect(() => {
    try {
      localStorage.removeItem("honeypot:mcp_linked");
    } catch {}
  }, []);

  // Keep read-only public MCP account directory synced ONLY when THIS vault explicitly opted in (`payload.mcpLinked === true`).
  const ensureContactInboxKey = useCallback(async (): Promise<VaultContactInboxKey> => {
    const cur = latestSessionRef.current;
    if (!cur) throw new Error("Honeypot is locked.");
    if (cur.payload.contactInboxKey?.publicJwk && cur.payload.contactInboxKey?.privateJwk) {
      return cur.payload.contactInboxKey;
    }
    const generated = await generateContactInboxKeypair();
    await persistPayload((prev) => ({
      ...prev,
      contactInboxKey: prev.contactInboxKey ?? generated,
    }));
    return latestSessionRef.current?.payload.contactInboxKey ?? generated;
  }, [persistPayload]);

  const syncConnectInbox = useCallback(async (): Promise<{ merged: number; rejected: number }> => {
    const cur = latestSessionRef.current;
    if (!cur || !cur.payload.contactInboxKey?.privateJwk) {
      return { merged: 0, rejected: 0 };
    }
    const entries = await fetchConnectInboxApi({
      vaultId: cur.vaultId,
      authToken: cur.authToken,
    });
    if (entries.length === 0) return { merged: 0, rejected: 0 };

    const privJwk = cur.payload.contactInboxKey.privateJwk;
    const processedSks: string[] = [];
    const decryptedUpdates: Array<{
      token: string;
      status: "approved" | "rejected";
      respondedAtMs: number;
      fallbackContactName?: string;
      approvedItems?: Awaited<ReturnType<typeof decryptConnectResponse>>["items"];
    }> = [];

    for (const entry of entries) {
      if (entry.status === "rejected") {
        decryptedUpdates.push({
          token: entry.token,
          status: "rejected",
          respondedAtMs: entry.respondedAtMs,
        });
        processedSks.push(entry.sk);
      } else if (entry.status === "approved" && entry.encryptedPayload) {
        try {
          const plain = await decryptConnectResponse(
            privJwk,
            entry.encryptedPayload,
            entry.token
          );
          decryptedUpdates.push({
            token: entry.token,
            status: "approved",
            respondedAtMs: entry.respondedAtMs,
            fallbackContactName: plain.responderLabel,
            approvedItems: plain.items,
          });
          processedSks.push(entry.sk);
        } catch {
          // Skip entries that fail decryption without ACKing so no data is lost
        }
      }
    }

    let totalMerged = 0;
    let totalRejected = 0;
    if (decryptedUpdates.length > 0) {
      await persistPayload((prev) => {
        let contacts = prev.contacts ?? [];
        let pendingAddressRequests = prev.pendingAddressRequests ?? [];
        for (const upd of decryptedUpdates) {
          const res = mergeDecryptedConnectResponseIntoVault(
            { contacts, pendingAddressRequests },
            upd
          );
          contacts = res.contacts;
          pendingAddressRequests = res.pendingAddressRequests;
          totalMerged += res.mergedCount;
          totalRejected += res.rejectedCount;
        }
        return {
          ...prev,
          contacts,
          pendingAddressRequests,
        };
      });
    }

    if (processedSks.length > 0) {
      await ackConnectInboxApi({
        vaultId: cur.vaultId,
        authToken: cur.authToken,
        sks: processedSks,
      }).catch(() => {});
    }
    return { merged: totalMerged, rejected: totalRejected };
  }, [persistPayload]);

  // Auto-sync E2E-encrypted connect inbox once per unlock
  useEffect(() => {
    if (!session) {
      inboxAutoSyncedVaultRef.current = null;
      return;
    }
    if (!session.payload.contactInboxKey?.privateJwk) return;
    if (inboxAutoSyncedVaultRef.current === session.vaultId) return;
    inboxAutoSyncedVaultRef.current = session.vaultId;
    void syncConnectInbox()
      .then((res) => {
        if (res.merged > 0) {
          flash(`Synced ${res.merged} new encrypted contact address(es) from inbox!`);
        }
      })
      .catch(() => {});
  }, [session, syncConnectInbox, flash]);

  useEffect(() => {
    if (!session || !activeAccount) return;
    if (session.payload.mcpLinked !== true) return;
    let cancelled = false;
    void buildPublicMcpProfile({
      payload: session.payload,
      activeAccount,
      derivedAccounts,
      activeNetwork,
      sharedAccountIds: session.payload.mcpSharedAccountIds,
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
        const liveMatch = resolveWcSessionAccount(
          liveSess,
          r.chainId,
          derivedAccountsRef.current,
          activeAccountRef.current
        );
        const liveAcct = liveMatch?.account ?? null;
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
    const envelope = await encryptVaultWithPrf(stampedPayload, prf, { vaultId });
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
      serverUpdatedAt: sync.synced ? stampedPayload.updatedAt : cur.serverUpdatedAt,
      remoteUpdateAvailable: false,
    };
    if (sync.synced) lastSyncedPayloadRef.current = stampedPayload;
    latestSessionRef.current = nextUnlocked;
    setSession(nextUnlocked);
    void establishBrowserSession(nextUnlocked);
  };

  const persistSavedClaims = useCallback(
    async (incoming: SavedClaimEntry[]) => {
      if (!incoming.length) return;
      await persistPayload((prev) => {
        const existing = prev.savedClaims ?? [];
        // WALLET-002: Strictly key persisted claims by `(contract, chainId, genesisHash, sessionTopic, claimCommitment)`
        const byBinding = new Map<string, SavedClaimEntry>();
        for (const c of existing) {
          byBinding.set(
            savedClaimBindingKey({
              contractAddress: c.contractAddress,
              chainId: c.chainId,
              genesisHash: c.genesisHash,
              sessionTopic: c.sessionTopic,
              claimCommitmentHex: c.claimCommitmentHex,
            }),
            c
          );
        }
        for (const c of incoming) {
          const k = savedClaimBindingKey({
            contractAddress: c.contractAddress,
            chainId: c.chainId,
            genesisHash: c.genesisHash,
            sessionTopic: c.sessionTopic,
            claimCommitmentHex: c.claimCommitmentHex,
          });
          const prevEntry = byBinding.get(k);
          const mergedFrom = c.fromContract || prevEntry?.fromContract;
          byBinding.set(
            k,
            prevEntry
              ? { ...prevEntry, ...c, ...(mergedFrom ? { fromContract: mergedFrom } : {}) }
              : c
          );
        }
        return {
          ...prev,
          savedClaims: Array.from(byBinding.values())
            .sort((a, b) => b.createdAt - a.createdAt)
            .slice(0, 200),
        };
      });
    },
    [persistPayload]
  );

  const markClaimRedeemed = useCallback(
    async (claimCommitmentHex: string, txHash: string, binding?: SavedClaimBindingKey) => {
      const target = claimCommitmentHex.replace(/^0x/i, "").toLowerCase();
      const targetKey = binding
        ? savedClaimBindingKey({ ...binding, claimCommitmentHex: target })
        : null;
      await persistPayload((prev) => ({
        ...prev,
        savedClaims: (prev.savedClaims ?? []).map((c) => {
          const matched = targetKey
            ? savedClaimBindingKey({
                contractAddress: c.contractAddress,
                chainId: c.chainId,
                genesisHash: c.genesisHash,
                sessionTopic: c.sessionTopic,
                claimCommitmentHex: c.claimCommitmentHex,
              }) === targetKey
            : c.claimCommitmentHex.toLowerCase() === target;
          return matched ? { ...c, redeemedTxHash: txHash } : c;
        }),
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

  const handleRedeemSavedClaimInWallet = async (
    claim: SavedClaimEntry,
    overrideFromContract?: string
  ) => {
    if (!activeAccount?.fortitude || activeNetwork.kind !== "fortitude") return;
    const effectiveFromContract = (overrideFromContract ?? claim.fromContract ?? "").trim();
    if (!isValidFortAddress(effectiveFromContract)) {
      flash(
        "Please enter a valid Bech32m fort1... source pool/contract (fromContract) to redeem this claim."
      );
      return;
    }
    setRedeemingClaimId(claim.id);
    try {
      await authorizeDestructiveAction(`Redeem shielded claim "${claim.claimLabel}"`);
      if (!claim.fromContract && effectiveFromContract) {
        await persistSavedClaims([{ ...claim, fromContract: effectiveFromContract }]);
      }
      await ensureFortZkReady();
      const [status, finality] = await Promise.all([
        getFortitudeStatus(activeNetwork),
        getFortitudeFinalityLatest(activeNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      if (claim.chainId !== identity.chainId) {
        throw new Error(
          `Saved claim chainId (${claim.chainId}) does not match live Fortitude RPC chainId (${identity.chainId}).`
        );
      }
      const claimGenesis = claim.genesisHash ? normalizeGenesisHash(claim.genesisHash) : null;
      if (claimGenesis && claimGenesis !== identity.genesisHash) {
        throw new Error(
          "Saved claim genesisHash does not match live Fortitude RPC genesisHash."
        );
      }
      try {
        // Try full Vault resumable exit first (internal pre-scoped label + persisted sessionTopic — `WALLET-002`, `WALLET-005` B2)
        const res = await executeResumableVaultRedeemClaim({
          network: activeNetwork,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
          vaultAddress: claim.contractAddress,
          fromPool: effectiveFromContract,
          claimLabel: claim.scopedLabel,
          sessionTopic: claim.sessionTopic,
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
            fromContract: effectiveFromContract,
            claimLabel: claim.scopedLabel,
            sessionTopic: claim.sessionTopic,
            allowInternalPreScoped: true,
            claimNonceHex: claim.claimNonceHex,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          const sub = await submitFortitudeTx(activeNetwork, built.envelope);
          await markClaimRedeemed(claim.claimCommitmentHex, sub.tx_hash, {
            contractAddress: claim.contractAddress,
            chainId: claim.chainId,
            genesisHash: claim.genesisHash,
            sessionTopic: claim.sessionTopic,
            claimCommitmentHex: claim.claimCommitmentHex,
          });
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

  const handleResumePendingExitInWallet = async (
    exitEntry: PendingVaultExitEntry,
    overrideFromPool?: string
  ) => {
    if (!activeAccount?.fortitude || activeNetwork.kind !== "fortitude") return;
    const effectiveFromPool = (overrideFromPool ?? exitEntry.fromPool ?? "").trim();
    if (exitEntry.step === "claim_to_note" && !isValidFortAddress(effectiveFromPool)) {
      flash(
        "Please enter a valid Bech32m fort1... source pool/router (fromPool) to resume this Vault exit."
      );
      return;
    }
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
      if (exitEntry.chainId !== identity.chainId) {
        throw new Error(
          `Pending Vault exit chainId (${exitEntry.chainId}) does not match live Fortitude RPC chainId (${identity.chainId}).`
        );
      }
      const exitGenesis = exitEntry.genesisHash ? normalizeGenesisHash(exitEntry.genesisHash) : null;
      if (exitGenesis && exitGenesis !== identity.genesisHash) {
        throw new Error("Pending Vault exit genesisHash does not match live Fortitude RPC genesisHash.");
      }
      const res = await executeResumableVaultRedeemClaim({
        network: activeNetwork,
        account: activeAccount.fortitude,
        accountId: activeAccount.id,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
        vaultAddress: exitEntry.vaultAddress,
        fromPool: effectiveFromPool || undefined,
        claimLabel: exitEntry.claimLabel,
        sessionTopic: exitEntry.sessionTopic,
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
    normalizedAction?: NormalizedActionRequest;
    normalizedPermit?: NormalizedScopedPermitRequest;
    evmFeeConfirmation?: EvmFeeConfirmation;
    evmRevertAck?: boolean;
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
    // Resolve the exact account bound to this WalletConnect session (may differ from Honeypot's globally selected account).
    const sessionAcctMatch = resolveWcSessionAccount(
      wcSession,
      req.chainId,
      derivedAccounts,
      activeAccount
    );
    const runWithSessionAccount = async (activeAccount: DerivedWalletAccount) => {
    if (!wcRef.current) return;
    let targetNet: NetworkConfig | undefined;
    let result: unknown;

    const assertSessionAccountAuthorized = (caipChain: string, addr: string) => {
      const expectedCaip10 = `${caipChain}:${addr}`.toLowerCase();
      if (!wcSession.accounts.some((a) => a.toLowerCase() === expectedCaip10)) {
        throw new Error(
          `Account (${addr}) is not authorized in this WalletConnect session for ${caipChain}.`
        );
      }
    };

    if (req.method !== "wallet_switchEthereumChain") {
      await authorizeDestructiveAction(`Approve ${req.method} (${activeAccount.label}) for ${req.peer.name}`);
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
          sessionTopic: req.sessionTopic,
          genesisHash: validation.genesisHash,
          defaultFromContract: validation.to,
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
      const isDoubleSpendErr = (err: unknown): boolean =>
        /double-spend|nullifier already spent/i.test(
          String((err as any)?.message ?? err ?? "")
        );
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
          for (let attempt = 0; attempt < 2; attempt++) {
            const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(validatedNet, activeAccount.fortitude);
            const chosen = selectFortNotesForSpend(notes, attachedValue);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              validatedNet,
              chosen,
              attempt === 0 ? finality : undefined,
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
            try {
              const submitted = await submitFortitudeTx(validatedNet, env);
              submittedTxHash = submitted.tx_hash;
              break;
            } catch (err) {
              if (attempt === 0 && isDoubleSpendErr(err)) continue;
              throw err;
            }
          }
        }
      } else {
        for (let attempt = 0; attempt < 2; attempt++) {
          const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(validatedNet, activeAccount.fortitude);
          if (patchedPayload.length > 0) {
            const attachedValue = validation.value;
            const callFee = fortShieldedCallFee(validation.gasLimit);
            const chosen = selectFortNotesForSpend(notes, callFee + attachedValue);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              validatedNet,
              chosen,
              attempt === 0 ? finality : undefined,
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
            try {
              const submitted = await submitFortitudeTx(validatedNet, env);
              submittedTxHash = submitted.tx_hash;
              break;
            } catch (err) {
              if (attempt === 0 && isDoubleSpendErr(err)) continue;
              throw err;
            }
          } else {
            const chosen = selectFortNotesForSpend(notes, validation.value + FORT_SHIELDED_TRANSFER_FEE);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              validatedNet,
              chosen,
              attempt === 0 ? finality : undefined,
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
            try {
              const submitted = await submitFortitudeTx(validatedNet, env);
              submittedTxHash = submitted.tx_hash;
              break;
            } catch (err) {
              if (attempt === 0 && isDoubleSpendErr(err)) continue;
              throw err;
            }
          }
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
      const domainChainId = parseStrictDomainChainId(parsedTyped?.domain?.chainId);
      if (domainChainId === null) {
        throw new Error(
          `Security block (${req.method}): EIP-712 domain.chainId is required (strict positive integer, no booleans) and must match requested chain (${targetNet.chainId}) to prevent cross-chain signature replay.`
        );
      }
      if (domainChainId !== targetNet.chainId) {
        throw new Error(
          `Typed data domain chainId (${domainChainId}) does not match requested chain (${targetNet.chainId}).`
        );
      }
      const typedInspection = inspectTypedDataRequest(req.params, req.chainId);
      if (!typedInspection || typedInspection.malformedPermit || typedInspection.blockReasons.length > 0) {
        throw new Error(
          `Security block (${req.method}): ${typedInspection?.blockReasons.join(" ") || "Malformed EIP-712 typed data payload."}`
        );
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
      const feeConfirmation = options?.evmFeeConfirmation;
      if (!feeConfirmation) {
        throw new Error(
          "Security block: WalletConnect eth_sendTransaction requires a pre-sign EVM fee confirmation."
        );
      }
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
      let to: `0x${string}` | undefined;
      if (txObj.to !== undefined && txObj.to !== null && String(txObj.to).trim() !== "") {
        const cleanTo = String(txObj.to).trim();
        if (!isValidEvmAddress(cleanTo)) {
          throw new Error(`Invalid EVM recipient address (${cleanTo}).`);
        }
        to = cleanTo as `0x${string}`;
      }
      const value = parseEvmHexQuantity(txObj.value, "value");
      const data = (txObj.data || "0x") as `0x${string}`;

      let reqGasOverride: bigint | undefined;
      if (txObj.gas !== undefined && txObj.gas !== null && String(txObj.gas).trim() !== "") {
        const reqGas = parseEvmHexQuantity(txObj.gas, "gas");
        if (reqGas <= 0n || reqGas > MAX_WC_EVM_GAS_LIMIT) {
          throw new Error(
            `Requested EVM gas limit (${reqGas.toString()}) is outside safe bounds (1..${MAX_WC_EVM_GAS_LIMIT.toString()}).`
          );
        }
        reqGasOverride = reqGas;
      }

      const params = await getEvmTxParams(
        targetNet,
        activeAccount.evmAddress,
        { to, value, data },
        {
          txType: "wc_contract_call",
          gasOverride: reqGasOverride,
          transferValueWei: value > 0n ? value : undefined,
          allowRevertFallback: Boolean(options?.evmRevertAck),
        }
      );

      // Enforce gas cap EVEN when `txObj.gas` was omitted (`H2` / `P1-5`)
      const boundedGas = reqGasOverride ?? params.gas;
      if (boundedGas <= 0n || boundedGas > MAX_WC_EVM_GAS_LIMIT) {
        throw new Error(
          `Estimated EVM gas limit (${boundedGas.toString()}) exceeds safe ceiling (${MAX_WC_EVM_GAS_LIMIT.toString()}).`
        );
      }
      if (params.maxFeeWei > feeConfirmation.confirmedMaxFeeWei) {
        throw new Error(
          `Network fee increased from ${formatNativeWei(feeConfirmation.confirmedMaxFeeWei, targetNet.symbol)} to ${formatNativeWei(params.maxFeeWei, targetNet.symbol)}. Refresh fees and confirm again.`
        );
      }

      const signed = await signEvmTransaction(
        activeAccount.evmPrivateKeyHex,
        {
          chainId: targetNet.chainId,
          to,
          value,
          data,
          nonce: params.nonce,
          gas: boundedGas,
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
      const parsedPermit =
        options?.normalizedPermit ??
        parseScopedPermitRequest(req.params[0], { defaultSubmit: false });
      const tokenAddress = parsedPermit.tokenAddress;
      const spenderAddress = parsedPermit.spenderAddress;
      const maxAmount = parsedPermit.maxAmount;
      const exactAmount = parsedPermit.amount;
      const expiryMs = parsedPermit.expiryMs ?? Date.now() + 1_800_000;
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
      let finalCallbackDataHex: string | undefined = parsedPermit.callbackDataHex ?? undefined;
      let permitClaimsOut: Array<Record<string, any>> = [];
      const hasPermitSlots = Boolean(
        parsedPermit.derivedSlots?.length ||
          parsedPermit.payoutSlots?.length ||
          parsedPermit.scopedTagSlots?.length
      );
      if (hasPermitSlots) {
        if (!finalCallbackDataHex) {
          throw new Error(
            "fort_signScopedPermit requires valid hex callback_data_hex when derived_slots/payout_slots/scoped_tag_slots are provided."
          );
        }
        const rawCbBytes = hexToBytes(finalCallbackDataHex);
        const slotCheck = validateSlotSpecsForBytes(
          rawCbBytes,
          parsedPermit.derivedSlots,
          parsedPermit.payoutSlots,
          parsedPermit.scopedTagSlots,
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
          sessionTopic: req.sessionTopic,
          genesisHash: identity.genesisHash,
          defaultFromContract: spenderAddress,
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
          permitClaimsOut.length > 0 || hasPermitSlots
            ? undefined
            : parsedPermit.operationHashHex ?? undefined,
      });
      if (parsedPermit.submit) {
        const gasLimit = parsedPermit.gasLimit;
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
      const rawFromContract = String(p.from_contract ?? p.fromContract ?? "").trim();
      if (!isValidFortAddress(contractAddress)) {
        throw new Error("fort_getClaimCommitment requires a valid fort1... contract_address.");
      }
      if (rawFromContract && !isValidFortAddress(rawFromContract)) {
        throw new Error("fort_getClaimCommitment from_contract must be a valid fort1... address.");
      }
      const resolvedClaimGenesis =
        normalizeGenesisHash(targetNet.genesisHash) ??
        normalizeGenesisHash((await getFortitudeStatus(targetNet).catch(() => null))?.genesis_hash) ??
        undefined;
      const computed = await computeWalletClaimCommitment({
        network: targetNet,
        account: activeAccount.fortitude,
        contractAddress,
        claimLabel,
        origin: req.peer.url || req.peer.name,
        sessionTopic: req.sessionTopic,
        claimNonceHex: p.claim_nonce_hex ?? p.claimNonceHex,
      });
      await persistSavedClaims([
        {
          id: `claim_${targetNet.chainId}_${computed.claimCommitmentHex.slice(0, 16)}`,
          chainId: targetNet.chainId,
          ...(resolvedClaimGenesis ? { genesisHash: resolvedClaimGenesis } : {}),
          accountId: activeAccount.id,
          contractAddress,
          ...(rawFromContract ? { fromContract: rawFromContract } : {}),
          kind: "vault",
          origin: req.peer.url || req.peer.name,
          sessionTopic: req.sessionTopic,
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
      // WALLET-002: Consume the EXACT immutable NormalizedActionRequest shown in WcRequestModal — NEVER re-read raw req.params[0]!
      const act = options?.normalizedAction ?? parseShieldedL2ActionRequest(req.params[0]);
      const gasLimit = act.gasLimit;
      const attached = act.attachedValue;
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

      if (act.actionType === "fortswap_redeem_claim") {
        const redeemRes = await executeResumableVaultRedeemClaim({
          network: targetNet,
          account: activeAccount.fortitude,
          accountId: activeAccount.id,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
          vaultAddress: act.contractAddress,
          fromPool: act.fromPool,
          claimLabel: act.claimLabel ?? "",
          origin: peerOrigin,
          sessionTopic: req.sessionTopic,
          claimNonceHex: act.claimNonceHex ?? undefined,
          claimSecretHex: act.claimSecretHex ?? undefined,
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
        if (act.actionType === "frc34_transfer") {
          env = await buildFrc34ShieldedTransferEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            contractAddress: act.contractAddress,
            recipientShieldedAddress: act.recipient,
            amount: act.amount,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
        } else if (act.actionType === "frc34_mint") {
          const built = await buildFrc34MintEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            contractAddress: act.contractAddress,
            amount: act.amount ?? undefined,
            testnetMinterSeedHex: act.testnetMinterSeedHex ?? undefined,
            recipientShieldedAddress: act.recipient ?? undefined,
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
          void autoAddFrc34Token(targetNet, act.contractAddress);
        } else if (act.actionType === "frc34_deposit_to_escrow") {
          const built = await buildFrc34DepositToEscrowEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            tokenAddress: act.contractAddress,
            targetContract: act.targetContract,
            depositCommitmentHex: act.depositCommitmentHex,
            amount: act.amount,
            l1Spends: spends,
            l1AnchorRoot: anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            gasLimit,
          });
          env = built.envelope;
          verifierIdHex = built.verifierIdHex;
          codeHash = built.codeHash;
        } else if (act.actionType === "frc34_claim_from_escrow") {
          const built = await buildFrc34ClaimFromEscrowEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            tokenAddress: act.contractAddress,
            fromContract: act.fromContract,
            claimLabel: act.claimLabel ?? undefined,
            origin: peerOrigin,
            sessionTopic: req.sessionTopic,
            claimSecretHex: act.claimSecretHex ?? undefined,
            claimNonceHex: act.claimNonceHex ?? undefined,
            amount: act.amount ?? undefined,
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
          void autoAddFrc34Token(targetNet, act.contractAddress);
        } else if (act.actionType === "fortswap_claim_to_vault_note") {
          const built = await buildVaultClaimToNoteEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            vaultAddress: act.contractAddress,
            fromPool: act.fromPool,
            claimLabel: act.claimLabel ?? undefined,
            origin: peerOrigin,
            sessionTopic: req.sessionTopic,
            claimSecretHex: act.claimSecretHex ?? undefined,
            claimNonceHex: act.claimNonceHex ?? undefined,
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
        } else if (act.actionType === "fortswap_vault_withdraw") {
          const built = await buildVaultWithdrawEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            vaultAddress: act.contractAddress,
            assetAddress: act.asset,
            amount: act.amount,
            recipientOrClaimHex: act.recipientOrClaimHex ?? undefined,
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
                genesisHash: identity.genesisHash,
                accountId: activeAccount.id,
                contractAddress: act.asset,
                fromContract: act.contractAddress,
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
            act.settleToWallet &&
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
              tokenAddress: act.asset,
              vaultAddress: act.contractAddress,
              fromContract: act.fromContract ?? act.contractAddress,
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
            void autoAddFrc34Token(targetNet, act.asset);
          }
          result = {
            tx_hash: sub1.tx_hash,
            ...(settleTxHash ? { settle_tx_hash: settleTxHash } : {}),
            amount_base_units: built.amount.toString(),
            verifier_id_hex: built.verifierIdHex,
            code_hash: built.codeHash,
          };
          env = null;
        } else {
          const built = await buildVerifiedGenericL2CallEnvelope({
            network: targetNet,
            account: activeAccount.fortitude,
            params: {
              contractAddress: act.contractAddress,
              functionName: act.functionName,
              args: act.args ? { ...act.args } : undefined,
              calldataPrefixHex: act.calldataPrefixHex,
              calldataSlots: act.calldataSlots ? [...act.calldataSlots] : undefined,
              privateDigests: act.privateDigests ? { ...act.privateDigests } : undefined,
              privateU128s: act.privateU128s ? { ...act.privateU128s } : undefined,
              privateBools: act.privateBools ? { ...act.privateBools } : undefined,
              privateMerklePaths: act.privateMerklePaths
                ? Object.fromEntries(
                    Object.entries(act.privateMerklePaths).map(([k, steps]) => [
                      k,
                      steps.map(([dir, sib]): [boolean, string] => [dir, sib]),
                    ])
                  )
                : undefined,
              publicBytes32: act.publicBytes32 ? { ...act.publicBytes32 } : undefined,
              publicU128s: act.publicU128s ? { ...act.publicU128s } : undefined,
              publicU64s: act.publicU64s ? { ...act.publicU64s } : undefined,
              gasLimit,
              scoped: act.scoped,
              attachedValue: attached,
              origin: peerOrigin,
              sessionTopic: req.sessionTopic,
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
    } else if (req.method === "fort_getTag40" || req.method === "fort_getContractTag") {
      if (!activeAccount.fortitude) {
        throw new Error("Active account has no Fortitude key.");
      }
      const validated = validateFortGetTag40Request({
        reqChainId: req.chainId,
        paramObj: req.params[0],
      });
      if (!validated.ok) {
        await wcRef.current.respondToRequest(req, {
          error: { code: validated.code, message: validated.error },
        });
        popRequest();
        flash(validated.error);
        return;
      }
      const reqCaip2 = req.chainId.startsWith("fortitude:")
        ? req.chainId
        : `fortitude:${validated.chainId}`;
      assertSessionAccountAuthorized(reqCaip2, activeAccount.fortitude.address);
      targetNet =
        allNetworks.find(
          (n) => n.kind === "fortitude" && n.chainId === validated.chainId
        ) ?? activeNetwork;
      const derived = await getFortShieldedContractTag40(
        activeAccount.fortitude,
        validated.contract,
        validated.chainId
      );
      result = {
        tag40: derived.tag40,
        tag40_hex: derived.tag40Hex,
        raw_tag_hex: derived.rawTagHex,
        contract: derived.contract,
        chain_id: derived.chainId,
        chainId: derived.chainId,
      };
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
    await runWithSessionAccount(sessionAcctMatch?.account ?? activeAccount);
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
      } else {
        // WALLET-006: Support passphrase re-verification cleanly during a resumed passphrase session
        // (and hydrate `passphrase` into RAM so vault encryption/persistence can proceed cleanly).
        if (cur.passphraseSaltB64) {
          try {
            const derived = await derivePassphraseCloudAuth(
              passConfirmInput,
              cur.passphraseSaltB64,
              cur.passphraseScheme,
              cur.passphraseKdfParams
            );
            if (constantTimeStringEqual(derived.authHash, cur.authHash)) {
              ok = true;
              const hydrated: UnlockedSession = {
                ...cur,
                passphrase: passConfirmInput,
                authToken: derived.authToken,
                authHash: derived.authHash,
              };
              latestSessionRef.current = hydrated;
              setSession(hydrated);
            }
          } catch {
            // Fall through to envelope / revealPassphrase verification below
          }
        }
        if (!ok) {
          try {
            const localRec = loadLocalVaultRecord();
            const vaultRec =
              localRec && localRec.vaultId === cur.vaultId
                ? localRec
                : await fetchEncryptedVaultFromCloud({
                    vaultId: cur.vaultId,
                    authToken: cur.authToken,
                  });
            if (vaultRec && vaultRec.envelope.scheme.startsWith("passphrase-")) {
              const upgraded = await unlockAndUpgradePassphraseVault(
                vaultRec.envelope,
                passConfirmInput
              );
              if (
                constantTimeStringEqual(upgraded.authHash, cur.authHash) ||
                (upgraded.previousAuthToken &&
                  constantTimeStringEqual(upgraded.previousAuthToken, cur.authToken))
              ) {
                ok = true;
                const hydrated: UnlockedSession = {
                  ...cur,
                  passphrase: passConfirmInput,
                  passphraseSaltB64: upgraded.saltB64,
                  passphraseScheme: upgraded.scheme,
                  passphraseKdfParams: upgraded.kdfParams,
                  requiresPassphraseStrengthUpgrade: upgraded.requiresPassphraseStrengthUpgrade,
                  authToken: upgraded.authToken,
                  authHash: upgraded.authHash,
                  ...(upgraded.previousAuthToken
                    ? { pendingLegacyAuthToken: upgraded.previousAuthToken }
                    : {}),
                };
                latestSessionRef.current = hydrated;
                setSession(hydrated);
              }
            }
          } catch {
            // Fall through to revealPassphrase check below
          }
        }
        if (!ok && cur.payload.revealPassphrase) {
          ok = await verifyRevealPassphrase(passConfirmInput, cur.payload.revealPassphrase);
        }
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

  const needsWeakPassphraseUpgrade = Boolean(
    session &&
      !session.credentialId &&
      (session.requiresPassphraseStrengthUpgrade ||
        (session.passphrase !== undefined && session.passphrase.length < MIN_NEW_PASSPHRASE_LEN))
  );

  const handleWeakPassphraseUpgradeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cur = latestSessionRef.current;
    if (!cur) return;
    setWeakUpgradeErr(null);
    if (weakUpgradeInput.length < MIN_NEW_PASSPHRASE_LEN) {
      setWeakUpgradeErr(
        `New passphrase must be at least ${MIN_NEW_PASSPHRASE_LEN} characters long.`
      );
      return;
    }
    if (weakUpgradeInput !== weakUpgradeConfirm) {
      setWeakUpgradeErr("Passphrases do not match.");
      return;
    }
    setWeakUpgradeBusy(true);
    try {
      const nextPayload: VaultPayload = {
        ...cur.payload,
        updatedAt: Math.max(Date.now(), (cur.payload.updatedAt || 0) + 1),
      };
      const rotated = await rotateVaultPassphrase(nextPayload, weakUpgradeInput);
      const sync = await pushEncryptedVaultToCloud({
        vaultId: cur.vaultId,
        seedFingerprint: computeSeedFingerprint(nextPayload.mnemonic),
        authHash: rotated.authHash,
        authToken: rotated.authToken,
        previousAuthToken: cur.pendingLegacyAuthToken ?? cur.authToken,
        envelope: rotated.envelope,
        updatedAt: nextPayload.updatedAt,
      });
      const upgradedSession: UnlockedSession = {
        ...cur,
        passphrase: weakUpgradeInput,
        passphraseSaltB64: rotated.saltB64,
        passphraseScheme: rotated.scheme,
        passphraseKdfParams: rotated.kdfParams,
        requiresPassphraseStrengthUpgrade: false,
        pendingLegacyAuthToken: sync.synced
          ? undefined
          : (cur.pendingLegacyAuthToken ?? cur.authToken),
        authToken: rotated.authToken,
        authHash: rotated.authHash,
        payload: nextPayload,
        cloudSynced: sync.synced,
        serverUpdatedAt: sync.synced ? nextPayload.updatedAt : cur.serverUpdatedAt,
        remoteUpdateAvailable: false,
      };
      if (sync.synced) lastSyncedPayloadRef.current = nextPayload;
      latestSessionRef.current = upgradedSession;
      setSession(upgradedSession);
      void establishBrowserSession(upgradedSession);
      setWeakUpgradeInput("");
      setWeakUpgradeConfirm("");
      flash("Upgraded vault passphrase to 12+ characters with Argon2id encryption!");
    } catch (err: any) {
      setWeakUpgradeErr(err?.message || "Failed to upgrade vault passphrase.");
    } finally {
      setWeakUpgradeBusy(false);
    }
  };

  // Non-dismissible security modal whenever a legacy <12-char passphrase unlocked a vault (`Grok WALLET-005`)
  const weakPassphraseModal = needsWeakPassphraseUpgrade ? (
    <div className="hp-modal-backdrop" style={{ zIndex: 1300 }}>
      <div
        className="hp-modal ph-no-capture"
        data-pii="true"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 430 }}
      >
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <Lock size={17} color="#f5a623" />
            Passphrase Upgrade Required
          </div>
          <span className="hp-badge purple">Argon2id Upgraded</span>
        </div>
        <form className="hp-modal-body" onSubmit={handleWeakPassphraseUpgradeSubmit}>
          <div className="hp-alert error" style={{ fontSize: "0.78rem", marginBottom: 10 }}>
            Your legacy vault encryption was immediately upgraded to memory-hard{" "}
            <strong>Argon2id (t=2, 19 MiB)</strong>, but your passphrase is shorter than{" "}
            <strong>{MIN_NEW_PASSPHRASE_LEN} characters</strong>. Set a stronger passphrase now to
            continue using Honeypot.
          </div>
          {weakUpgradeErr && <div className="hp-alert error">{weakUpgradeErr}</div>}
          <div className="hp-field">
            <label className="hp-label">
              New Vault Passphrase (min {MIN_NEW_PASSPHRASE_LEN} characters)
            </label>
            <input
              type="password"
              className="hp-input"
              placeholder={`At least ${MIN_NEW_PASSPHRASE_LEN} characters`}
              value={weakUpgradeInput}
              onChange={(e) => setWeakUpgradeInput(e.target.value)}
              autoComplete="new-password"
              autoFocus
              required
            />
          </div>
          <div className="hp-field">
            <label className="hp-label">Confirm New Passphrase</label>
            <input
              type="password"
              className="hp-input"
              placeholder="Re-enter new passphrase"
              value={weakUpgradeConfirm}
              onChange={(e) => setWeakUpgradeConfirm(e.target.value)}
              autoComplete="new-password"
              required
            />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            <button
              type="button"
              className="hp-btn-secondary"
              disabled={weakUpgradeBusy}
              onClick={() => lockWallet("Honeypot locked.")}
            >
              Lock Wallet
            </button>
            <button type="submit" className="hp-btn-primary" disabled={weakUpgradeBusy}>
              {weakUpgradeBusy ? "Re-encrypting..." : "Upgrade Passphrase"}
            </button>
          </div>
        </form>
      </div>
    </div>
  ) : null;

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
      <div
        className="hp-modal ph-no-capture"
        data-pii="true"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 400 }}
      >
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

  if (pendingApproveBatchId) {
    return (
      <>
        <BulkAddressRequestApprovalPanel
          batchId={pendingApproveBatchId}
          unlocked={Boolean(session && activeAccount)}
          vaultId={session?.vaultId}
          authToken={session?.authToken}
          requesterName={
            session?.payload.verifiedEmail?.displayName || activeAccount?.label || "Honeypot User"
          }
          verifiedEmail={session?.payload.verifiedEmail}
          verifiedEmails={session ? getVerifiedEmailsList(session.payload) : []}
          existingContacts={session?.payload.contacts ?? []}
          onEnsureInboxKey={ensureContactInboxKey}
          onRecordCreatedRequests={async (created) => {
            await persistPayload((prev) => {
              const merged = upsertContactsForCreatedRequests(prev, created);
              return {
                ...prev,
                contacts: merged.contacts,
                pendingAddressRequests: merged.pendingAddressRequests,
              };
            });
          }}
          onAuthorizeAction={authorizeDestructiveAction}
          onLock={() => lockWallet("Honeypot locked.")}
        >
          <Onboarding
            onUnlocked={handleSessionUnlocked}
            pendingWcUri={pendingWcUri}
            pendingTag40Request={pendingTag40Request}
            pendingConnectToken={pendingConnectToken}
            pendingBatchId={pendingApproveBatchId}
            pendingVerifyEmailToken={pendingVerifyEmailToken}
            staleSyncNotice={staleSyncNotice}
          />
        </BulkAddressRequestApprovalPanel>
        {weakPassphraseModal}
        {passConfirmModal}
      </>
    );
  }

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
      {weakPassphraseModal}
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
      {weakPassphraseModal}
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
        onMcpLinked={async (sharedAccountIds) => {
          await persistPayload((prev) => ({
            ...prev,
            mcpLinked: true,
            mcpSharedAccountIds: sharedAccountIds,
          }));
        }}
        onLock={() => lockWallet("Honeypot locked.")}
      >
        <Onboarding onUnlocked={handleSessionUnlocked} pendingWcUri={pendingWcUri} />
      </McpAuthorizePanel>
      {weakPassphraseModal}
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
      {weakPassphraseModal}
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
    return (
      <Onboarding
        onUnlocked={handleSessionUnlocked}
        pendingWcUri={pendingWcUri}
        pendingTag40Request={pendingTag40Request}
        pendingConnectToken={pendingConnectToken}
        pendingVerifyEmailToken={pendingVerifyEmailToken}
        staleSyncNotice={staleSyncNotice}
      />
    );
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
            "Fortitude shielded address (forts3:) is not ready yet. Wait for fort_zk.wasm to initialize."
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
          ? `Faucet uses GitHub login. Copied your ${asset === "FORT" ? "forts3 address" : "tFRC20 owner tag"} and opened fortitude.grexie.com.`
          : "Faucet uses GitHub login. Opening fortitude.grexie.com/engineering/faucet/."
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
          : (
              await getFortShieldedContractTag40(
                activeAccount.fortitude,
                frc20Contract,
                activeNetwork.chainId
              )
            ).tag40;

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
              onClick={() => {
                setContactsInitialTab("book");
                setContactsInitialPreset(undefined);
                setShowContacts(true);
              }}
              title="Passkey-Encrypted Address Book & Address Requests"
            >
              <Users size={14} />
              Contacts{(session.payload.contacts?.length ?? 0) > 0 ? ` (${session.payload.contacts!.length})` : ""}
            </button>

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
                session.remoteUpdateAvailable
                  ? "Newer vault update from another tab or device — Click to sync"
                  : session.cloudSynced
                    ? "Encrypted Cloud Backup Synced"
                    : "Local Cache Only — Click to retry cloud backup sync"
              }
              onClick={() => {
                if (session.remoteUpdateAvailable) {
                  void syncVaultFromRemote({ interactive: true })
                    .then((res) => {
                      if (res.updated) {
                        flash("Synced latest encrypted vault from cloud!");
                      }
                    })
                    .catch((err: any) =>
                      flash(err?.message || "Failed to sync latest cloud vault.")
                    );
                } else {
                  setShowSeedVault(true);
                }
              }}
            >
              <Cloud
                size={15}
                color={
                  session.cloudSynced && !session.remoteUpdateAvailable
                    ? "var(--success)"
                    : "var(--honey)"
                }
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
          className="hp-alert success ph-no-capture"
          data-pii="true"
          style={{ width: "100%", maxWidth: 500, marginBottom: 12 }}
        >
          {toast}
        </div>
      )}

      {session.remoteUpdateAvailable && (
        <div
          className="hp-alert ph-no-capture"
          data-pii="true"
          style={{
            width: "100%",
            maxWidth: 500,
            marginBottom: 12,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <span style={{ fontSize: "0.78rem" }}>
            Your vault was updated in another tab or device.
          </span>
          <button
            type="button"
            className="hp-btn-primary"
            style={{ width: "auto", padding: "6px 12px", fontSize: "0.75rem", flexShrink: 0 }}
            onClick={() => {
              void syncVaultFromRemote({ interactive: true })
                .then((res) => {
                  if (res.updated) {
                    flash("Synced latest encrypted vault from cloud!");
                  }
                })
                .catch((err: any) =>
                  flash(err?.message || "Failed to sync latest cloud vault.")
                );
            }}
          >
            <RefreshCw size={13} />
            Sync Latest
          </button>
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
            <button
              className="hp-pill-btn ph-no-capture"
              data-pii="true"
              onClick={() => setShowAccounts(true)}
            >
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
        <div className="hp-hero ph-no-capture" data-pii="true">
          <div className="hp-balance-usd ph-no-capture" data-pii="true">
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
              <button
                className="hp-addr-row ph-no-capture"
                data-pii="true"
                onClick={handleCopyActiveAddress}
                title="Copy shielded address"
              >
                {activeNetwork.kind === "fortitude" && <Shield size={13} color="var(--fortitude-soft)" />}
                <span>
                  {activeNetwork.kind === "fortitude"
                    ? fortShieldedAddress
                      ? `${fortShieldedAddress.slice(0, 13)}…${fortShieldedAddress.slice(-8)}`
                      : "forts3:loading…"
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
                      className="hp-token-row ph-no-capture"
                      data-pii="true"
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
                  const activeNetGen = activeNetwork.genesisHash
                    ? normalizeGenesisHash(activeNetwork.genesisHash)
                    : null;
                  const openClaims = (session.payload.savedClaims ?? []).filter(
                    (c) =>
                      c.chainId === activeNetwork.chainId &&
                      c.accountId === activeAccount.id &&
                      !c.redeemedTxHash &&
                      (!activeNetGen || !c.genesisHash || normalizeGenesisHash(c.genesisHash) === activeNetGen)
                  );
                  const pendingExits = (session.payload.pendingVaultExits ?? []).filter(
                    (e) =>
                      e.chainId === activeNetwork.chainId &&
                      e.accountId === activeAccount.id &&
                      e.step !== "done" &&
                      (!activeNetGen || !e.genesisHash || normalizeGenesisHash(e.genesisHash) === activeNetGen)
                  );
                  if (openClaims.length === 0 && pendingExits.length === 0) return null;
                  return (
                    <div
                      className="hp-card-box ph-no-capture"
                      data-pii="true"
                      style={{ marginTop: 12, fontSize: "0.78rem" }}
                    >
                      <div className="hp-row" style={{ marginBottom: 8 }}>
                        <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <Shield size={14} color="#9340ff" />
                          Open Shielded Claims &amp; Exits ({openClaims.length + pendingExits.length})
                        </strong>
                        <span className="hp-badge purple">Seed-Recoverable</span>
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                        {pendingExits.map((ex) => {
                          const needsExitPool = ex.step === "claim_to_note" && !ex.fromPool;
                          const enteredPool = (claimFromContractInputs[ex.id] ?? "").trim();
                          const exitPoolValid = !needsExitPool || isValidFortAddress(enteredPool);
                          return (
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
                              {ex.fromPool ? (
                                <div className="hp-muted hp-mono" style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 2 }}>
                                  From Pool: {ex.fromPool}
                                </div>
                              ) : needsExitPool ? (
                                <div style={{ marginTop: 6 }}>
                                  <label
                                    style={{
                                      display: "block",
                                      fontSize: "0.69rem",
                                      color: "#f5a623",
                                      marginBottom: 4,
                                    }}
                                  >
                                    Missing source pool/contract (<code>fromContract</code> / <code>fromPool</code>):
                                  </label>
                                  <input
                                    type="text"
                                    className="hp-input hp-mono"
                                    style={{ fontSize: "0.72rem", padding: "6px 8px" }}
                                    placeholder="fort1... (pool or router that opened this claim)"
                                    value={claimFromContractInputs[ex.id] ?? ""}
                                    onChange={(e) =>
                                      setClaimFromContractInputs((prev) => ({
                                        ...prev,
                                        [ex.id]: e.target.value,
                                      }))
                                    }
                                  />
                                  {enteredPool && !isValidFortAddress(enteredPool) && (
                                    <div style={{ fontSize: "0.68rem", color: "#ff6b6b", marginTop: 3 }}>
                                      Must be a valid Bech32m fort1... address.
                                    </div>
                                  )}
                                </div>
                              ) : null}
                              <button
                                className="hp-btn-primary"
                                style={{ marginTop: 8, padding: "6px 10px", fontSize: "0.76rem" }}
                                disabled={redeemingClaimId !== null || !exitPoolValid}
                                onClick={() =>
                                  void handleResumePendingExitInWallet(
                                    ex,
                                    needsExitPool ? enteredPool : undefined
                                  )
                                }
                              >
                                {redeemingClaimId === ex.id ? "Resuming..." : "Resume Exit in Wallet"}
                              </button>
                            </div>
                          );
                        })}
                        {openClaims.map((cl) => {
                          const missingFrom = !cl.fromContract;
                          const enteredFrom = (claimFromContractInputs[cl.id] ?? "").trim();
                          const effectiveFrom = (cl.fromContract || enteredFrom).trim();
                          const fromValid = isValidFortAddress(effectiveFrom);
                          return (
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
                                Contract: {cl.contractAddress}
                              </div>
                              {cl.fromContract ? (
                                <div className="hp-muted hp-mono" style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 2 }}>
                                  From: {cl.fromContract}
                                </div>
                              ) : (
                                <div style={{ marginTop: 6 }}>
                                  <label
                                    style={{
                                      display: "block",
                                      fontSize: "0.69rem",
                                      color: "#f5a623",
                                      marginBottom: 4,
                                    }}
                                  >
                                    Enter <code>fromContract</code> (<code>fort1...</code> pool, router, or vault that opened this claim):
                                  </label>
                                  <input
                                    type="text"
                                    className="hp-input hp-mono"
                                    style={{ fontSize: "0.72rem", padding: "6px 8px" }}
                                    placeholder="fort1... (required source contract / pool)"
                                    value={claimFromContractInputs[cl.id] ?? ""}
                                    onChange={(e) =>
                                      setClaimFromContractInputs((prev) => ({
                                        ...prev,
                                        [cl.id]: e.target.value,
                                      }))
                                    }
                                  />
                                  {enteredFrom && !isValidFortAddress(enteredFrom) && (
                                    <div style={{ fontSize: "0.68rem", color: "#ff6b6b", marginTop: 3 }}>
                                      Must be a valid Bech32m fort1... address.
                                    </div>
                                  )}
                                </div>
                              )}
                              <div className="hp-muted hp-mono" style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 2 }}>
                                Commitment: 0x{cl.claimCommitmentHex.slice(0, 20)}…
                              </div>
                              <button
                                className="hp-btn-secondary"
                                style={{ marginTop: 6, padding: "5px 10px", fontSize: "0.74rem" }}
                                disabled={redeemingClaimId !== null || !fromValid}
                                onClick={() =>
                                  void handleRedeemSavedClaimInWallet(
                                    cl,
                                    missingFrom ? enteredFrom : undefined
                                  )
                                }
                              >
                                {redeemingClaimId === cl.id ? "Redeeming..." : "Redeem Claim"}
                              </button>
                            </div>
                          );
                        })}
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
                    <div key={ev.id} className="hp-card-box ph-no-capture" data-pii="true">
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
            <a href="https://bounty.fortitude.grexie.com/">Security Bounties</a>
            <a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer">Support</a>
            <a href="/dapp" target="_blank" rel="noopener noreferrer">WalletConnect Tester</a>
          </div>
        </div>
      </footer>

      {/* Network Switcher Modal */}
      {showNetworks && (
        <div className="hp-modal-backdrop" onClick={() => setShowNetworks(false)}>
          <div className="hp-modal ph-no-capture" data-pii="true" onClick={(e) => e.stopPropagation()}>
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
          accounts={derivedAccounts}
          tokens={activeTokens.filter((t) => t.kind !== "reputation" && !t.nonTransferable)}
          balances={balances}
          contacts={session.payload.contacts ?? []}
          initialToken={
            sendInitialToken && sendInitialToken.kind !== "reputation" && !sendInitialToken.nonTransferable
              ? sendInitialToken
              : undefined
          }
          onRequestMissingTag40={(preset) => {
            setShowSend(false);
            setContactsInitialTab("request");
            setContactsInitialPreset(preset);
            setShowContacts(true);
          }}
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

      {/* Contacts & Address Requests Modal */}
      {showContacts && (
        <ContactsModal
          vaultId={session.vaultId}
          authToken={session.authToken}
          requesterName={
            session.payload.verifiedEmail?.displayName || activeAccount.label || "Honeypot User"
          }
          contacts={session.payload.contacts ?? []}
          pendingRequests={session.payload.pendingAddressRequests ?? []}
          verifiedEmail={session.payload.verifiedEmail}
          verifiedEmails={getVerifiedEmailsList(session.payload)}
          pendingEmailVerification={session.payload.pendingEmailVerification}
          walletFortitudeTokens={visibleNetworks
            .filter((n) => n.kind === "fortitude" && !n.isComingSoon)
            .flatMap((n) =>
              getTokensForChain(n.key, session.payload.customTokens ?? [])
                .filter((tok) => !tok.nonTransferable)
                .map((tok) => ({
                  chainId: n.chainId,
                  chainName: n.name,
                  token: tok,
                }))
            )}
          mcpShareContacts={Boolean(session.payload.mcpShareContacts)}
          remoteUpdateAvailable={Boolean(session.remoteUpdateAvailable)}
          initialTab={contactsInitialTab}
          initialRequestPreset={contactsInitialPreset}
          onUpdateContacts={async (nextContacts) => {
            await persistPayload((prev) => ({ ...prev, contacts: nextContacts }));
          }}
          onUpdatePendingRequests={async (nextReqs) => {
            await persistPayload((prev) => ({ ...prev, pendingAddressRequests: nextReqs }));
          }}
          onRecordCreatedRequests={async (created) => {
            await persistPayload((prev) => {
              const merged = upsertContactsForCreatedRequests(prev, created);
              return {
                ...prev,
                contacts: merged.contacts,
                pendingAddressRequests: merged.pendingAddressRequests,
              };
            });
          }}
          onUpdateVerifiedEmail={async (rec) => {
            await persistPayload((prev) => {
              if (!rec) {
                return {
                  ...prev,
                  verifiedEmail: undefined,
                  verifiedEmails: [],
                };
              }
              return {
                ...prev,
                ...upsertVerifiedEmailInVault(prev, rec),
              };
            });
          }}
          onAddOrUpdateVerifiedEmail={async (rec, makeDefault) => {
            await persistPayload((prev) => ({
              ...prev,
              ...upsertVerifiedEmailInVault(prev, rec, makeDefault),
            }));
          }}
          onRemoveVerifiedEmail={async (email) => {
            await persistPayload((prev) => ({
              ...prev,
              ...removeVerifiedEmailFromVault(prev, email),
            }));
          }}
          onSetDefaultVerifiedEmail={async (email) => {
            await persistPayload((prev) => ({
              ...prev,
              ...setDefaultVerifiedEmailInVault(prev, email),
            }));
          }}
          onUpdatePendingEmailVerification={async (rec) => {
            await persistPayload((prev) => ({
              ...prev,
              pendingEmailVerification: rec,
            }));
          }}
          onToggleMcpShareContacts={async (enabled) => {
            let inboxKey = session.payload.contactInboxKey;
            if (enabled && !inboxKey) {
              inboxKey = await ensureContactInboxKey();
            }
            await persistPayload((prev) => ({
              ...prev,
              mcpShareContacts: enabled,
              ...(inboxKey ? { contactInboxKey: prev.contactInboxKey ?? inboxKey } : {}),
            }));
          }}
          onEnsureInboxKey={ensureContactInboxKey}
          onSyncInbox={syncConnectInbox}
          onSyncCloudVault={syncVaultFromRemote}
          onAuthorizeAction={authorizeDestructiveAction}
          onClose={() => {
            setShowContacts(false);
            setContactsInitialPreset(undefined);
          }}
        />
      )}

      {/* Recipient /connect/XXXXX-XXXXX-XXXXX Approval Modal */}
      {pendingConnectToken && (
        <ConnectApprovalModal
          token={pendingConnectToken}
          account={activeAccount}
          accounts={derivedAccounts}
          onAuthorizeAction={authorizeDestructiveAction}
          onClose={() => {
            clearPendingConnectToken();
            setPendingConnectToken(null);
          }}
          onCompleted={(info) => {
            clearPendingConnectToken();
            flash(
              info.action === "approved"
                ? `Encrypted & shared ${info.sharedCount} address(es) with ${info.requesterName}.`
                : `Rejected address request from ${info.requesterName}.`
            );
            // If this vault also owns the connect inbox (e.g. approving own-org request), sync immediately!
            if (latestSessionRef.current?.payload.contactInboxKey?.privateJwk) {
              void syncConnectInbox().catch(() => {});
            }
          }}
        />
      )}

      {/* Deep-linked Contract Tag40 Request Consent Modal */}
      {pendingTag40Request && (
        <Tag40RequestModal
          request={pendingTag40Request}
          account={activeAccount}
          accounts={derivedAccounts}
          onAuthorizeAction={authorizeDestructiveAction}
          onClose={() => {
            clearPendingTag40Request();
            setPendingTag40Request(null);
          }}
          onApproved={(info) => {
            clearPendingTag40Request();
            const targetNet =
              allNetworks.find((n) => n.kind === "fortitude" && n.chainId === info.chainId) ??
              activeNetwork;
            void persistPayload((prev) => ({
              ...prev,
              activity: [
                {
                  id: `tag40_${Date.now()}`,
                  ts: Date.now(),
                  chainKey: targetNet.key,
                  chainName: targetNet.shortName,
                  type: "wc" as const,
                  summary: info.deliveredViaWebhook
                    ? `Shared Tag40 to ${info.webhookHost ?? "webhook"}`
                    : `Approved Tag40 (${info.contract.slice(0, 12)}…)`,
                  amount: "",
                  symbol: targetNet.symbol,
                  from: activeAccount.fortitude?.address ?? "",
                  status: "confirmed" as const,
                },
                ...prev.activity,
              ].slice(0, 60),
            }));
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
          remoteUpdateAvailable={Boolean(session.remoteUpdateAvailable)}
          vaultId={session.vaultId}
          authToken={session.authToken}
          activeNetwork={activeNetwork}
          activeAccount={activeAccount}
          primaryAccount={derivedAccounts[0]}
          sessionPassphrase={session.passphrase}
          credentialId={session.credentialId}
          onAuthorizeAction={authorizeDestructiveAction}
          onUpdatePayload={persistPayload}
          onSyncCloudVault={async () => {
            await syncVaultFromRemote({ interactive: true });
          }}
          onRebindPasskey={handleRebindPasskey}
          onClose={() => setShowSeedVault(false)}
        />
      )}

      {/* WalletConnect Sessions Modal */}
      {showWcModal && (
        <WalletConnectModal
          sessions={wcSessions}
          accounts={derivedAccounts}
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
          accounts={derivedAccounts}
          allNetworks={allNetworks}
          onApprove={async (approvedContractTagTargets, chosenAccount) => {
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
                if (supported && chosenAccount.fortitude) {
                  approvedChains.push(c);
                  caipAccounts.push(`${c}:${chosenAccount.fortitude.address}`);
                }
              } else if (c.startsWith("eip155:")) {
                const supported = allNetworks.some(
                  (n) => n.kind === "evm" && n.caip2 === c
                );
                if (supported && chosenAccount.evmAddress) {
                  approvedChains.push(c);
                  caipAccounts.push(`${c}:${chosenAccount.evmAddress}`);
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
            let fortitudeMeta: WcFortitudeMeta | undefined;
            if (
              approvedChains.some((c) => c.startsWith("fortitude:")) &&
              chosenAccount.fortitude
            ) {
              const fortAcct = chosenAccount.fortitude;
              fortitudeMeta = {
                publicKeyHex: bytesToHex(fortAcct.publicKey),
              };
              try {
                await ensureFortZkReady();
                const sh = await getFortShieldedAddress(fortAcct);
                const payloadBytes = new Uint8Array(sh.spend_pk.length + 1 + sh.viewing_ek.length);
                payloadBytes.set(sh.spend_pk, 0);
                payloadBytes[sh.spend_pk.length] = sh.kem_alg ?? 2;
                payloadBytes.set(sh.viewing_ek, sh.spend_pk.length + 1);
                const shieldedRecipientHash = bytesToHex(sha256(payloadBytes));
                fortitudeMeta.shieldedDisplayId = sh.display_id;
                fortitudeMeta.shieldedRecipientHash = shieldedRecipientHash;
              } catch (err) {
                console.error("[honeypot:wc] deriveShieldedMetadata failed", {
                  reason: err instanceof Error ? err.message : "unknown_error",
                });
              }
              if (approvedContractTagTargets.length > 0) {
                const approvedFortChainIds = approvedChains
                  .map((c) => parseFortitudeCaip2(c))
                  .filter((id): id is number => id === 4314 || id === 4134);
                const defaultFortChainId =
                  activeNetwork.kind === "fortitude" &&
                  approvedFortChainIds.includes(activeNetwork.chainId)
                    ? activeNetwork.chainId
                    : approvedFortChainIds[0] ?? 4314;

                const contractTags: Record<string, string> = {};
                const contractTagDetails: Record<string, WcContractTagEntry> = {};
                const contractRawTags: Record<string, string> = {};
                for (const target of approvedContractTagTargets) {
                  try {
                    const knownTarget = getKnownFortitudeContract(target);
                    const targetChainId =
                      approvedFortChainIds.length === 1
                        ? approvedFortChainIds[0]
                        : knownTarget && approvedFortChainIds.includes(knownTarget.chainId)
                          ? knownTarget.chainId
                          : defaultFortChainId;
                    const derived = await getFortShieldedContractTag40(
                      fortAcct,
                      target,
                      targetChainId
                    );
                    contractTags[target] = derived.tag40;
                    contractRawTags[target] = derived.rawTagHex;
                    contractTagDetails[target] = {
                      tag40: derived.tag40,
                      tag40_hex: derived.tag40Hex,
                      raw_tag_hex: derived.rawTagHex,
                      chain_id: derived.chainId,
                    };
                  } catch (err) {
                    console.error("[honeypot:wc] deriveContractTag failed", {
                      reason: err instanceof Error ? err.message : "unknown_error",
                    });
                  }
                }
                if (Object.keys(contractTags).length > 0) {
                  fortitudeMeta.contractTags = contractTags;
                  fortitudeMeta.contractTagDetails = contractTagDetails;
                  fortitudeMeta.contractTag40s = contractTagDetails;
                  fortitudeMeta.contractRawTags = contractRawTags;
                }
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
            flash(`Connected ${chosenAccount.label} to ${s.peer.name} (E2E Code: ${s.safetyCode})`);
          }}
          onReject={async () => {
            await wcRef.current?.rejectProposal(wcProposal);
            setWcProposal(null);
          }}
        />
      )}

      {/* WalletConnect Incoming Tx / Signature Confirmation */}
      {wcRequest && (() => {
        const reqSession = wcRef.current?.getSession(wcRequest.sessionTopic);
        const reqAcctMatch = resolveWcSessionAccount(
          reqSession,
          wcRequest.chainId,
          derivedAccounts,
          activeAccount
        );
        const modalAccount = reqAcctMatch?.account ?? activeAccount;
        return (
        <WcRequestModal
          key={wcRequest.id}
          request={wcRequest}
          account={modalAccount}
          isNonActiveSessionAccount={Boolean(reqAcctMatch?.isDifferentFromActive)}
          activeNetwork={activeNetwork}
          allNetworks={allNetworks}
          initialGrantedBalanceKeys={(() => {
            if (wcRequest.method !== "fort_getShieldedBalance") return [];
            try {
              const norm = normalizeShieldedBalanceRequests(wcRequest.params[0]);
              const scopeKey = `${wcRequest.sessionTopic}:${wcRequest.chainId}:${norm.mode}:${modalAccount.id}`;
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
        );
      })()}
      {weakPassphraseModal}
      {passConfirmModal}
    </div>
  );
};

export default App;
