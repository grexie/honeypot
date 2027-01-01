import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Eye,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";
import { zkDeriveSpendPk } from "libfortitude";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import {
  buildFortShieldedContractCall,
  ensureFortZkReady,
  FORT_FRC20_GAS_LIMIT,
  fortShieldedCallFee,
  getFortShieldedContractTag,
  isValidFortAddress,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import {
  fetchFortConsistentMerklePaths,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  resolveCertifiedRootForEpoch,
  selectFortNotesForSpend,
  submitFortitudeTx,
} from "../services/rpc";
import {
  assertDisclosureVerifiedForSigning,
  verifyGithubRationaleDisclosure,
  type RationaleVerificationResult,
} from "../services/githubRationale";
import { RationaleVerificationCard } from "./RationaleVerificationCard";
import {
  assembleAndValidateWriteCall,
  decryptShieldedContractActivity,
  decryptShieldedNoteViewingOnly,
  DEFAULT_VIEW_TTL_SECONDS,
  formatFortUnits,
  FORTSCAN_BRIDGE_PROTOCOL,
  isBridgeSessionValidForAccount,
  MAX_NOTES_PER_DECRYPT_REQUEST,
  MAX_VIEW_TTL_SECONDS,
  randomSessionId,
  resolveAllowedParentOrigin,
  simulateFortitudeWriteCall,
  validateContractActivityScope,
  verifyAndBuildAuditReceipt,
  verifyOracleBridgeChainIdentity,
  type DecryptedContractActivityView,
  type DecryptedNoteView,
  type EncryptedNoteWire,
  type ValidatedWriteCall,
  type ViewSessionGrant,
  type WalletBridgeRequest,
  type WalletBridgeResponse,
  type WriteCallReceipt,
  type WriteCallRequest,
  type WriteSessionGrant,
} from "../services/oracleBridge";

interface ActiveViewSession {
  accountId: string;
  grant: ViewSessionGrant;
  scope?: { minBlockHeight?: number; maxBlockHeight?: number; contractAddresses?: string[] };
  decryptedCount: number;
}

interface ActiveWriteSession {
  accountId: string;
  grant: WriteSessionGrant;
  contractAllowlist?: string[];
  submittedCount: number;
}

type PendingConsent =
  | {
      kind: "view_session";
      req: WalletBridgeRequest;
      chainId: number;
      ttlSeconds: number;
      scope?: { minBlockHeight?: number; maxBlockHeight?: number; contractAddresses?: string[] };
    }
  | {
      kind: "write_session";
      req: WalletBridgeRequest;
      chainId: number;
      contractAllowlist?: string[];
    }
  | {
      kind: "write_call";
      accountId: string;
      req: WalletBridgeRequest;
      call: WriteCallRequest;
      assembled: ValidatedWriteCall;
      chainId: number;
      simResult: { ok: boolean; outputHex?: string; error?: string } | null;
      simLoading: boolean;
      feeBaseUnits: bigint;
      attachedBaseUnits: bigint;
    }
  | {
      kind: "audit_receipt";
      accountId: string;
      req: WalletBridgeRequest;
      txHash: string;
      blockHeight: number;
      outputIndex: number;
      note: EncryptedNoteWire;
      merklePath?: { leafIndex: number; rootHex: string; siblingsHex: string[] };
    };

export interface OracleBridgePanelProps {
  unlocked: boolean;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  onSelectAccount?: (accountId: string) => void;
  allNetworks: NetworkConfig[];
  onLock?: () => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onRecordActivity?: (entry: {
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    from: string;
    txHash?: string;
  }) => void;
  children?: React.ReactNode; // Renders Onboarding unlock view while locked
}

export const OracleBridgePanel: React.FC<OracleBridgePanelProps> = ({
  unlocked,
  activeAccount,
  derivedAccounts,
  onSelectAccount,
  allNetworks,
  onLock,
  onAuthorizeAction,
  onRecordActivity,
  children,
}) => {
  const [parentOrigin] = useState<string | null>(() =>
    typeof window !== "undefined" ? resolveAllowedParentOrigin(window.location.search) : null
  );
  const [hasOpener] = useState<boolean>(() =>
    typeof window !== "undefined" ? Boolean(window.opener) : false
  );
  const [channelReady, setChannelReady] = useState(false);
  const [viewSession, setViewSession] = useState<ActiveViewSession | null>(null);
  const [writeSession, setWriteSession] = useState<ActiveWriteSession | null>(null);
  const [consentQueue, setConsentQueue] = useState<PendingConsent[]>([]);
  const [simFailAck, setSimFailAck] = useState(false);
  const [highRiskAck, setHighRiskAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [lastLog, setLastLog] = useState<string | null>(null);
  // EXPLORER-006: Plaintext decrypted note & shielded-contract views stay strictly inside Honeypot's wallet origin!
  const [localNotesView, setLocalNotesView] = useState<{
    txHash: string;
    blockHeight: number;
    notes: DecryptedNoteView[];
  } | null>(null);
  const [localActivityView, setLocalActivityView] =
    useState<DecryptedContractActivityView | null>(null);

  const prevAccountIdRef = useRef<string | null>(activeAccount?.id ?? null);

  useEffect(() => {
    // Zeroize wallet-origin decrypted views immediately on lock or view-session expiry/revoke.
    if (!unlocked || !viewSession) {
      setLocalNotesView(null);
      setLocalActivityView(null);
    }
    if (!unlocked) {
      setViewSession(null);
      setWriteSession(null);
    }
  }, [unlocked, viewSession]);

  useEffect(() => {
    // INTERCHAIN-001: Strictly bind viewSession and writeSession to activeAccountId —
    // automatically clear/revoke active sessions whenever the user switches accounts!
    const nextId = activeAccount?.id ?? null;
    if (prevAccountIdRef.current !== null && prevAccountIdRef.current !== nextId) {
      const hadActive = Boolean(viewSessionRef.current || writeSessionRef.current);
      setViewSession(null);
      setWriteSession(null);
      viewSessionRef.current = null;
      writeSessionRef.current = null;
      if (hadActive) {
        setLastLog("Active bridge sessions revoked automatically on account switch.");
      }
    }
    prevAccountIdRef.current = nextId;
    setLocalNotesView(null);
    setLocalActivityView(null);
  }, [activeAccount?.id]);

  const portRef = useRef<MessagePort | null>(null);
  const preUnlockQueueRef = useRef<WalletBridgeRequest[]>([]);
  const unlockedRef = useRef(unlocked);
  unlockedRef.current = unlocked;
  const accountRef = useRef(activeAccount);
  accountRef.current = activeAccount;
  const networksRef = useRef(allNetworks);
  networksRef.current = allNetworks;
  const viewSessionRef = useRef(viewSession);
  viewSessionRef.current = viewSession;
  const writeSessionRef = useRef(writeSession);
  writeSessionRef.current = writeSession;

  const sendResponse = useCallback((resp: WalletBridgeResponse) => {
    try {
      portRef.current?.postMessage(resp);
    } catch {
      // ignore if parent closed
    }
  }, []);

  const replyOk = useCallback(
    (id: string, result: unknown) => {
      sendResponse({ protocol: FORTSCAN_BRIDGE_PROTOCOL, id, ok: true, result });
    },
    [sendResponse]
  );

  const replyErr = useCallback(
    (id: string, code: string, message: string) => {
      sendResponse({
        protocol: FORTSCAN_BRIDGE_PROTOCOL,
        id,
        ok: false,
        error: { code, message },
      });
    },
    [sendResponse]
  );

  const findFortNetwork = useCallback((chainId: number): NetworkConfig | null => {
    const net = networksRef.current.find((n) => n.kind === "fortitude" && n.chainId === chainId);
    return net ?? null;
  }, []);

  // Process a single bridge JSON-RPC request once wallet is unlocked
  const dispatchBridgeRequest = useCallback(
    async (req: WalletBridgeRequest) => {
      const acct = accountRef.current;
      if (!unlockedRef.current || !acct) {
        preUnlockQueueRef.current.push(req);
        return;
      }
      if (!acct.fortitude) {
        replyErr(
          req.id,
          "NO_FORTITUDE_ACCOUNT",
          "Selected Honeypot account has no Fortitude key. Switch to a Fortitude account."
        );
        return;
      }

      const params = req.params ?? {};

      switch (req.method) {
        case "fort_connectViewSession": {
          const chainId = Number(params.chainId ?? 4314);
          const net = findFortNetwork(chainId);
          if (!net || net.isComingSoon) {
            replyErr(
              req.id,
              "UNSUPPORTED_CHAIN",
              `Unsupported or unlaunched Fortitude chainId ${chainId}`
            );
            return;
          }
          const rawTtl = Number(params.ttlSeconds ?? DEFAULT_VIEW_TTL_SECONDS);
          const ttlSeconds = Math.min(MAX_VIEW_TTL_SECONDS, Math.max(60, Math.floor(rawTtl)));
          setConsentQueue((q) => [
            ...q,
            {
              kind: "view_session",
              req,
              chainId,
              ttlSeconds,
              scope: params.scope,
            },
          ]);
          return;
        }

        case "fort_revokeViewSession": {
          setViewSession(null);
          setLocalNotesView(null);
          setLocalActivityView(null);
          setLastLog("Read-only view session revoked by Fortscan.");
          replyOk(req.id, { revoked: true });
          return;
        }

        case "fort_decryptNotes": {
          const vs = viewSessionRef.current;
          if (
            !vs ||
            !isBridgeSessionValidForAccount(
              {
                accountId: vs.accountId,
                sessionId: vs.grant.sessionId,
              },
              params.sessionId,
              acct.id
            )
          ) {
            replyErr(req.id, "UNAUTHORIZED", "Invalid, revoked, or wrong-account read-only view session.");
            return;
          }
          if (Date.now() >= vs.grant.expiresAtMs) {
            setViewSession(null);
            replyErr(req.id, "SESSION_EXPIRED", "Read-only view session expired.");
            return;
          }
          const notes: EncryptedNoteWire[] = Array.isArray(params.notes) ? params.notes : [];
          if (notes.length === 0 || notes.length > MAX_NOTES_PER_DECRYPT_REQUEST) {
            replyErr(
              req.id,
              "CAP_EXCEEDED",
              `decryptNotes accepts 1..${MAX_NOTES_PER_DECRYPT_REQUEST} notes per request.`
            );
            return;
          }
          const h = Number(params.blockHeight ?? 0);
          if (
            (vs.scope?.minBlockHeight !== undefined && h < vs.scope.minBlockHeight) ||
            (vs.scope?.maxBlockHeight !== undefined && h > vs.scope.maxBlockHeight)
          ) {
            replyErr(req.id, "OUT_OF_SCOPE", "Block height outside approved view session scope.");
            return;
          }

          // Pure viewing_dk ML-KEM-1024 decapsulation: ZERO spend_sk access!
          const results = notes.map((n) =>
            decryptShieldedNoteViewingOnly(acct.fortitude!.viewingDk, n, vs.grant.chainId)
          );
          const matched = results.filter((r) => r.matched).length;
          // EXPLORER-006: Render plaintext values, memos, and directions strictly inside the
          // Honeypot wallet origin; return only redacted match flags across MessageChannel.
          setLocalNotesView({
            txHash: String(params.txHash || ""),
            blockHeight: h,
            notes: results,
          });
          const redactedResults = results.map((r) => ({
            outputIndex: r.outputIndex,
            matched: Boolean(r.matched),
            renderedInWalletOrigin: true as const,
            ...(typeof r.leafIndex === "number" ? { leafIndex: r.leafIndex } : {}),
          }));
          setViewSession((prev) =>
            prev ? { ...prev, decryptedCount: prev.decryptedCount + notes.length } : null
          );
          setLastLog(
            `Scanned ${notes.length} note(s) at block #${h.toLocaleString()} (${matched} matched).`
          );
          replyOk(req.id, redactedResults);
          return;
        }

        case "fort_decryptContractActivity": {
          const vs = viewSessionRef.current;
          if (
            !vs ||
            !isBridgeSessionValidForAccount(
              {
                accountId: vs.accountId,
                sessionId: vs.grant.sessionId,
              },
              params.sessionId,
              acct.id
            )
          ) {
            replyErr(req.id, "UNAUTHORIZED", "Invalid, revoked, or wrong-account read-only view session.");
            return;
          }
          if (Date.now() >= vs.grant.expiresAtMs) {
            setViewSession(null);
            replyErr(req.id, "SESSION_EXPIRED", "Read-only view session expired.");
            return;
          }
          const net = findFortNetwork(vs.grant.chainId);
          if (!net) {
            replyErr(req.id, "UNSUPPORTED_CHAIN", `Fortitude chain ${vs.grant.chainId} not configured`);
            return;
          }
          try {
            // Enforce ViewSession contractAddresses, block range, and 64-log cap (`WALLET-003`)!
            validateContractActivityScope(
              {
                contractAddress: String(params.contractAddress || ""),
                logs: Array.isArray(params.logs) ? params.logs : [],
              },
              vs.scope
            );
            const view = await decryptShieldedContractActivity({
              network: net,
              account: acct.fortitude,
              contractAddress: String(params.contractAddress || ""),
              standard: params.standard,
              scope: vs.scope,
              logs: Array.isArray(params.logs) ? params.logs : [],
            });
            const hasHoldings =
              (typeof view.totalBalanceBaseUnits === "string" &&
                /^\d+$/.test(view.totalBalanceBaseUnits) &&
                BigInt(view.totalBalanceBaseUnits) > 0n) ||
              (Array.isArray(view.tokenIdsHex) && view.tokenIdsHex.length > 0);
            const hasMatchedActivity =
              view.matchedNotesCount > 0 || (Array.isArray(view.items) && view.items.length > 0);
            // EXPLORER-006: Render plaintext balances, token IDs, and per-tx items strictly
            // inside Honeypot; return only redacted summary flags over MessageChannel.
            setLocalActivityView(view);
            const redactedView = {
              contractAddress: view.contractAddress,
              standard: view.standard,
              renderedInWalletOrigin: true as const,
              matchedNotesCount: view.matchedNotesCount,
              summaryFlags: {
                hasHoldings,
                hasMatchedActivity,
              },
            };
            setLastLog(
              `Decrypted ${params.standard} activity (${view.matchedNotesCount} owned note(s)).`
            );
            replyOk(req.id, redactedView);
          } catch (err: any) {
            replyErr(req.id, "DECRYPT_FAILED", err?.message || "Failed to decrypt contract activity");
          }
          return;
        }

        case "fort_exportAuditReceipt": {
          const vs = viewSessionRef.current;
          if (
            !vs ||
            !isBridgeSessionValidForAccount(
              {
                accountId: vs.accountId,
                sessionId: vs.grant.sessionId,
              },
              params.sessionId,
              acct.id
            )
          ) {
            replyErr(req.id, "UNAUTHORIZED", "Invalid, revoked, or wrong-account read-only view session.");
            return;
          }
          if (Date.now() >= vs.grant.expiresAtMs) {
            setViewSession(null);
            setLocalNotesView(null);
            setLocalActivityView(null);
            replyErr(req.id, "SESSION_EXPIRED", "Read-only view session expired.");
            return;
          }
          const h = Number(params.blockHeight ?? 0);
          if (
            (vs.scope?.minBlockHeight !== undefined && h < vs.scope.minBlockHeight) ||
            (vs.scope?.maxBlockHeight !== undefined && h > vs.scope.maxBlockHeight)
          ) {
            replyErr(req.id, "OUT_OF_SCOPE", "Block height outside approved view session scope.");
            return;
          }
          setConsentQueue((q) => [
            ...q,
            {
              kind: "audit_receipt",
              accountId: acct.id,
              req,
              txHash: String(params.txHash || ""),
              blockHeight: h,
              outputIndex: Number(params.outputIndex ?? 0),
              note: params.note,
              merklePath: params.merklePath,
            },
          ]);
          return;
        }

        case "fort_connectWriteSession": {
          const chainId = Number(params.chainId ?? 4314);
          const net = findFortNetwork(chainId);
          if (!net || net.isComingSoon) {
            replyErr(
              req.id,
              "UNSUPPORTED_CHAIN",
              `Unsupported or unlaunched Fortitude chainId ${chainId}`
            );
            return;
          }
          const allowlist: string[] | undefined = Array.isArray(params.contractAllowlist)
            ? params.contractAllowlist
                .map((s: unknown) => String(s).trim().toLowerCase())
                .filter((s: string) => isValidFortAddress(s))
            : undefined;
          setConsentQueue((q) => [
            ...q,
            {
              kind: "write_session",
              req,
              chainId,
              contractAllowlist: allowlist && allowlist.length > 0 ? allowlist : undefined,
            },
          ]);
          return;
        }

        case "fort_revokeWriteSession": {
          setWriteSession(null);
          setLastLog("Contract write bridge session revoked.");
          replyOk(req.id, { revoked: true });
          return;
        }

        case "fort_requestWriteCall": {
          const ws = writeSessionRef.current;
          if (
            !ws ||
            !isBridgeSessionValidForAccount(
              {
                accountId: ws.accountId,
                sessionId: ws.grant.writeSessionId,
              },
              params.writeSessionId,
              acct.id
            )
          ) {
            replyErr(req.id, "UNAUTHORIZED", "Invalid, revoked, or wrong-account write session.");
            return;
          }
          const contractAddress = String(params.contractAddress || "").trim().toLowerCase();
          if (!isValidFortAddress(contractAddress)) {
            replyErr(req.id, "INVALID_ADDRESS", "Invalid Fortitude contract address.");
            return;
          }
          if (
            ws.contractAllowlist &&
            ws.contractAllowlist.length > 0 &&
            !ws.contractAllowlist.includes(contractAddress)
          ) {
            replyErr(
              req.id,
              "CONTRACT_NOT_ALLOWLISTED",
              `Contract ${contractAddress} is outside this write session's allowlist.`
            );
            return;
          }

          const call: WriteCallRequest = {
            writeSessionId: String(params.writeSessionId),
            contractAddress,
            methodSignature: String(params.methodSignature || ""),
            selectorHex: String(params.selectorHex || ""),
            calldataHex: String(params.calldataHex || ""),
            attachedFortBaseUnits: params.attachedFortBaseUnits
              ? String(params.attachedFortBaseUnits)
              : undefined,
            l2CircuitId: params.l2CircuitId ? String(params.l2CircuitId) : undefined,
            privateWitnessHint: params.privateWitnessHint,
          };

          // Strictly verify selectorHex === fip4Selector(methodSignature), reject l2CircuitId,
          // validate attachedFortBaseUnits, and prepend selectorHex to args-only calldataHex (`WALLET-003`)!
          let assembled: ValidatedWriteCall;
          try {
            assembled = assembleAndValidateWriteCall(call, { chainId: ws.grant.chainId });
          } catch (valErr: any) {
            replyErr(req.id, "INVALID_WRITE_CALL", valErr?.message || "Invalid contract write call");
            return;
          }

          const gasLimit = FORT_FRC20_GAS_LIMIT;
          const feeBaseUnits = fortShieldedCallFee(gasLimit);
          const attachedBaseUnits = assembled.attachedValue;

          setSimFailAck(false);
          setHighRiskAck(false);
          setConsentQueue((q) => [
            ...q,
            {
              kind: "write_call",
              accountId: acct.id,
              req,
              call,
              assembled,
              chainId: ws.grant.chainId,
              simResult: null,
              simLoading: true,
              feeBaseUnits,
              attachedBaseUnits,
            },
          ]);

          // Dry-run simulate the COMPLETE selector + args calldata immediately before user signs (`WALLET-003`)!
          const net = findFortNetwork(ws.grant.chainId);
          if (net) {
            void (async () => {
              let callerTagHex = "0".repeat(64);
              try {
                const tag = await getFortShieldedContractTag(acct.fortitude!, contractAddress);
                callerTagHex = bytesToHex(tag);
              } catch {
                // fallback to zero tag for simulation
              }
              const sim = await simulateFortitudeWriteCall({
                network: net,
                contractAddress,
                calldataHex: assembled.fullCalldataHex,
                callerTagHex,
              });
              setConsentQueue((q) =>
                q.map((item) =>
                  item.kind === "write_call" && item.req.id === req.id
                    ? { ...item, simResult: sim, simLoading: false }
                    : item
                )
              );
            })();
          }
          return;
        }

        default:
          replyErr(req.id, "METHOD_NOT_FOUND", `Unsupported bridge method: ${req.method}`);
      }
    },
    [findFortNetwork, replyErr, replyOk]
  );

  // Establish origin-isolated MessageChannel handshake immediately on mount (even before Passkey unlock!)
  useEffect(() => {
    if (!parentOrigin || typeof window === "undefined" || !window.opener) return;

    let initialized = false;
    const onMessage = (ev: MessageEvent) => {
      if (initialized || ev.source !== window.opener) return;
      if (ev.origin !== parentOrigin) return;
      if (
        ev.data?.protocol !== FORTSCAN_BRIDGE_PROTOCOL ||
        ev.data?.type !== "bridge_init" ||
        !ev.ports?.[0]
      ) {
        return;
      }
      initialized = true;
      const port = ev.ports[0];
      portRef.current = port;
      setChannelReady(true);

      port.onmessage = (msgEv: MessageEvent<WalletBridgeRequest>) => {
        const req = msgEv.data;
        if (!req || req.protocol !== FORTSCAN_BRIDGE_PROTOCOL || typeof req.id !== "string") {
          return;
        }
        void dispatchBridgeRequest(req);
      };
      port.start?.();
    };

    window.addEventListener("message", onMessage);

    const announceReady = () => {
      if (initialized || !window.opener) return;
      try {
        window.opener.postMessage(
          { protocol: FORTSCAN_BRIDGE_PROTOCOL, type: "bridge_ready" },
          parentOrigin
        );
      } catch {
        // ignore
      }
    };

    announceReady();
    const retry = window.setInterval(() => {
      if (initialized) {
        clearInterval(retry);
      } else {
        announceReady();
      }
    }, 400);

    return () => {
      clearInterval(retry);
      window.removeEventListener("message", onMessage);
      if (portRef.current) {
        portRef.current.close();
        portRef.current = null;
      }
    };
  }, [parentOrigin, dispatchBridgeRequest]);

  // Drain any requests that arrived while the user was completing Passkey/passphrase unlock
  useEffect(() => {
    if (!unlocked || !activeAccount) return;
    if (preUnlockQueueRef.current.length === 0) return;
    const queued = preUnlockQueueRef.current.splice(0);
    for (const req of queued) {
      void dispatchBridgeRequest(req);
    }
  }, [unlocked, activeAccount, dispatchBridgeRequest]);

  // Auto-expire view session locally
  useEffect(() => {
    if (!viewSession) return;
    const remaining = viewSession.grant.expiresAtMs - Date.now();
    if (remaining <= 0) {
      setViewSession(null);
      return;
    }
    const t = window.setTimeout(() => setViewSession(null), remaining);
    return () => clearTimeout(t);
  }, [viewSession]);

  const currentConsent = consentQueue[0] ?? null;

  const writeDisclosure =
    currentConsent?.kind === "write_call"
      ? currentConsent.assembled.decodedFrc20?.disclosure
      : undefined;
  const writeDisclosureKey = writeDisclosure
    ? `${currentConsent?.req.id ?? ""}|${writeDisclosure.rationaleUrl}|${writeDisclosure.rationaleHashHex}|${writeDisclosure.malformed ? "1" : "0"}`
    : "";
  const [rationaleLoading, setRationaleLoading] = useState(false);
  const [rationaleResult, setRationaleResult] = useState<RationaleVerificationResult | null>(null);
  const [rationaleRefreshTick, setRationaleRefreshTick] = useState(0);
  useEffect(() => {
    setRationaleResult(null);
    if (!writeDisclosure) {
      setRationaleLoading(false);
      return;
    }
    let cancelled = false;
    setRationaleLoading(true);
    void verifyGithubRationaleDisclosure(writeDisclosure)
      .then((res) => {
        if (!cancelled) setRationaleResult(res);
      })
      .finally(() => {
        if (!cancelled) setRationaleLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [writeDisclosureKey, rationaleRefreshTick]);
  const writeRationaleBlocked = Boolean(
    writeDisclosure && (rationaleLoading || !rationaleResult || !rationaleResult.ok)
  );

  const popConsent = () => setConsentQueue((q) => q.slice(1));

  const handleRejectConsent = () => {
    if (!currentConsent) return;
    replyErr(currentConsent.req.id, "USER_REJECTED", "User rejected request in Honeypot.");
    setStatusError(null);
    popConsent();
  };

  const handleApproveConsent = async () => {
    if (!currentConsent || !activeAccount?.fortitude) return;
    setBusy(true);
    setStatusError(null);

    try {
      if (currentConsent.kind === "view_session") {
        // Require Passkey/passphrase verification before granting viewing oracle (`WALLET-011`, `Grok WALLET-006`)
        await onAuthorizeAction(`Approve Fortscan read-only view session (Chain ${currentConsent.chainId})`);
        const grant: ViewSessionGrant = {
          sessionId: randomSessionId("view"),
          chainId: currentConsent.chainId,
          walletLabel: `Honeypot, ${activeAccount.label}`,
          expiresAtMs: Date.now() + currentConsent.ttlSeconds * 1000,
          maxNotesPerRequest: MAX_NOTES_PER_DECRYPT_REQUEST,
          capabilities: ["decrypt_notes", "decrypt_contract_activity", "export_audit_receipt"],
        };
        setViewSession({
          accountId: activeAccount.id,
          grant,
          scope: currentConsent.scope,
          decryptedCount: 0,
        });
        setLastLog(
          `Approved ${Math.round(currentConsent.ttlSeconds / 60)}m read-only view session (zero spend access).`
        );
        replyOk(currentConsent.req.id, grant);
        popConsent();
        return;
      }

      if (currentConsent.kind === "write_session") {
        await onAuthorizeAction(`Approve Fortscan contract write bridge (Chain ${currentConsent.chainId})`);
        // EXPLORER-006: Strictly omit `callerTagByContract` from cross-origin WriteSessionGrant
        // so explorer JS never learns wallet-derived contract tags (matches WriteSessionGrantSchema.strict()).
        const grant: WriteSessionGrant = {
          writeSessionId: randomSessionId("write"),
          chainId: currentConsent.chainId,
          walletLabel: `Honeypot, ${activeAccount.label}`,
        };
        setWriteSession({
          accountId: activeAccount.id,
          grant,
          contractAllowlist: currentConsent.contractAllowlist,
          submittedCount: 0,
        });
        setLastLog("Approved contract write bridge (per-tx signing required).");
        replyOk(currentConsent.req.id, grant);
        popConsent();
        return;
      }

      if (currentConsent.kind === "audit_receipt") {
        const boundAccount = derivedAccounts.find((a) => a.id === currentConsent.accountId);
        if (!boundAccount?.fortitude || boundAccount.id !== activeAccount.id) {
          throw new Error(
            "Security block: active Fortitude account changed since audit receipt request was queued."
          );
        }
        const leafIdx = currentConsent.merklePath?.leafIndex;
        if (typeof leafIdx !== "number" || !Number.isInteger(leafIdx) || leafIdx < 0) {
          throw new Error(
            "Security block: merklePath.leafIndex must be an explicit non-negative integer (outputIndex fallback disabled)."
          );
        }
        await onAuthorizeAction("Export shielded audit receipt");
        const net = findFortNetwork(viewSession?.grant.chainId ?? 4314);
        if (!net) {
          throw new Error("Active Fortitude network not configured for audit receipt verification.");
        }
        await ensureFortZkReady();
        const [{ commitments, commitmentsByEpoch, activeEpoch }, finality] = await Promise.all([
          getFortitudeUnspentNotes(net, boundAccount.fortitude),
          getFortitudeFinalityLatest(net),
        ]);
        const reqRootHex = (currentConsent.merklePath?.rootHex || "").replace(/^0x/i, "").toLowerCase();
        let targetCommitments = commitments;
        let verifiedNoteRoot =
          typeof finality.roots.note_root === "string"
            ? hexToBytes(finality.roots.note_root)
            : Uint8Array.from(finality.roots.note_root);
        // Check if requested historical epoch root matches a certified retained_epoch_note_roots entry
        if (reqRootHex && reqRootHex !== bytesToHex(verifiedNoteRoot)) {
          for (let ep = 0; ep < activeEpoch; ep++) {
            const epRootInfo = resolveCertifiedRootForEpoch(finality, ep);
            if (!epRootInfo) continue;
            const epRootBytes =
              typeof epRootInfo.root === "string"
                ? hexToBytes(epRootInfo.root)
                : Uint8Array.from(epRootInfo.root);
            if (bytesToHex(epRootBytes) === reqRootHex && commitmentsByEpoch[ep]?.length) {
              targetCommitments = commitmentsByEpoch[ep];
              verifiedNoteRoot = epRootBytes;
              break;
            }
          }
        }
        const spendPk = zkDeriveSpendPk(boundAccount.fortitude.spendKey);
        let bundle;
        try {
          bundle = await verifyAndBuildAuditReceipt({
            account: { viewingDk: boundAccount.fortitude.viewingDk },
            spendPk,
            chainId: net.chainId,
            txHash: currentConsent.txHash,
            blockHeight: currentConsent.blockHeight,
            leafIndex: leafIdx,
            note: currentConsent.note,
            commitments: targetCommitments,
            verifiedNoteRoot,
          });
        } finally {
          spendPk.fill(0);
        }
        // EXPLORER-006: Download the sensitive single-note audit receipt JSON strictly inside
        // Honeypot's wallet origin so `blindingHex`, `valueBaseUnits`, and `memoUtf8` never
        // cross MessageChannel into explorer JS!
        try {
          const blob = new Blob([JSON.stringify(bundle, null, 2)], {
            type: "application/json",
          });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `fortitude-audit-receipt-${currentConsent.txHash.slice(0, 10)}-out${currentConsent.outputIndex}.json`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 10_000);
        } catch {
          // non-DOM test environments
        }
        setLastLog(`Verified & downloaded single-note audit receipt for leaf #${leafIdx} in Honeypot.`);
        replyOk(currentConsent.req.id, {
          exportedInWalletOrigin: true as const,
          txHash: currentConsent.txHash,
          outputIndex: currentConsent.outputIndex,
          commitmentHex: bundle.commitmentHex,
        });
        popConsent();
        return;
      }

      if (currentConsent.kind === "write_call") {
        const boundAccount = derivedAccounts.find((a) => a.id === currentConsent.accountId);
        if (!boundAccount?.fortitude || boundAccount.id !== activeAccount.id) {
          throw new Error(
            "Security block: active Fortitude account changed since contract write request was queued."
          );
        }
        if (currentConsent.simResult && !currentConsent.simResult.ok && !simFailAck) {
          throw new Error("Check the acknowledgement box to proceed despite dry-run simulation failure.");
        }
        if (currentConsent.assembled.isHighRisk && !highRiskAck) {
          throw new Error(
            "Check the high-risk approval/selector acknowledgement box before signing this write call."
          );
        }
        if (writeDisclosure) {
          assertDisclosureVerifiedForSigning(writeDisclosure, rationaleResult);
        }
        await onAuthorizeAction("Sign Fortitude contract call");
        const net = findFortNetwork(currentConsent.chainId);
        if (!net || net.isComingSoon) {
          throw new Error(`Fortitude chain ${currentConsent.chainId} is not live in Honeypot.`);
        }
        await ensureFortZkReady();
        const [status, finality] = await Promise.all([
          getFortitudeStatus(net),
          getFortitudeFinalityLatest(net),
        ]);
        // INTERCHAIN-001: Verify non-empty genesisHash AND cross-check live RPC
        // status.chain_id === finality.chain_id === requestedChainId before signing!
        const chainCheck = verifyOracleBridgeChainIdentity({
          requestedChainId: currentConsent.chainId,
          pinnedGenesisHash: net.genesisHash,
          liveStatus: status,
          liveFinality: finality,
        });
        if (!chainCheck.ok) {
          throw new Error(chainCheck.error);
        }
        const effectiveGenesis = chainCheck.genesisHash;
        const { notes, commitments, commitmentsByEpoch } = await getFortitudeUnspentNotes(
          net,
          boundAccount.fortitude
        );
        const gasLimit = FORT_FRC20_GAS_LIMIT;
        const totalNeeded = currentConsent.feeBaseUnits + currentConsent.attachedBaseUnits;
        const chosen = selectFortNotesForSpend(notes, totalNeeded);
        const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
          net,
          chosen,
          finality,
          commitments,
          commitmentsByEpoch
        );
        // Sign the COMPLETE verified selector + args calldata (`WALLET-003`)!
        const env = buildFortShieldedContractCall({
          account: boundAccount.fortitude,
          spends,
          contractAddress: currentConsent.assembled.contractAddress,
          payload: currentConsent.assembled.fullCalldataBytes,
          attachedValue: currentConsent.attachedBaseUnits,
          disclosedValue:
            currentConsent.attachedBaseUnits > 0n ? currentConsent.attachedBaseUnits : null,
          gasLimit,
          scoped: true,
          anchorRoot,
          chainId: net.chainId,
          genesisHash: effectiveGenesis,
        });
        const submitted = await submitFortitudeTx(net, env);
        const txHashClean = String(submitted.tx_hash || "").replace(/^0x/i, "").toLowerCase();
        const receipt: WriteCallReceipt = {
          txHash: txHashClean,
          submittedHeight: Number(status.height ?? 0),
          status: "submitted",
        };
        setWriteSession((prev) =>
          prev ? { ...prev, submittedCount: prev.submittedCount + 1 } : null
        );
        onRecordActivity?.({
          chainKey: net.key,
          chainName: net.shortName,
          summary: `Fortscan Write: ${currentConsent.call.methodSignature}`,
          amount:
            currentConsent.attachedBaseUnits > 0n
              ? formatFortUnits(currentConsent.attachedBaseUnits, 4)
              : "",
          symbol: net.symbol,
          from: boundAccount.fortitude.address,
          txHash: txHashClean,
        });
        setLastLog(`Submitted shielded contract call (${txHashClean.slice(0, 12)}…).`);
        replyOk(currentConsent.req.id, receipt);
        popConsent();
      }
    } catch (err: any) {
      const msg = err?.message || "Failed to execute bridge action.";
      setStatusError(msg);
      if (currentConsent.kind === "write_call" || currentConsent.kind === "audit_receipt") {
        // Keep modal open so user sees the error and can either retry or reject
      } else {
        replyErr(currentConsent.req.id, "BRIDGE_ERROR", msg);
        popConsent();
      }
    } finally {
      setBusy(false);
    }
  };

  // Unauthorized origin or direct navigation without opener -> fail closed
  if (!parentOrigin || !hasOpener) {
    return (
      <div className="hp-shell">
        <main className="hp-main" style={{ justifyContent: "center" }}>
          <div className="hp-wallet-card" style={{ maxWidth: 420, padding: 24, textAlign: "center" }}>
            <AlertTriangle size={32} color="var(--danger)" style={{ margin: "0 auto 12px" }} />
            <h2 style={{ margin: "0 0 8px", fontSize: "1.05rem", color: "var(--text)" }}>
              {!parentOrigin ? "Origin Not Allowlisted" : "Opener Window Missing"}
            </h2>
            <p style={{ margin: 0, fontSize: "0.84rem", color: "var(--text-muted)", lineHeight: 1.55 }}>
              {!parentOrigin ? (
                <>
                  Honeypot&apos;s isolated oracle bridge only accepts connections from{" "}
                  <strong>https://fortscan.grexie.com</strong>.
                </>
              ) : (
                <>
                  Close this tab and click <strong>Connect</strong> inside{" "}
                  <strong>https://fortscan.grexie.com</strong> so the origin-isolated MessageChannel
                  can attach cleanly.
                </>
              )}
            </p>
          </div>
        </main>
      </div>
    );
  }

  // While locked, show a clear bridge banner above Honeypot's normal Passkey/Passphrase unlock UI
  if (!unlocked || !activeAccount) {
    return (
      <div style={{ width: "100%" }}>
        <div
          style={{
            background: "var(--bg-elevated)",
            borderBottom: "1px solid var(--border)",
            padding: "10px 16px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: 8,
            fontSize: "0.82rem",
            color: "var(--text)",
          }}
        >
          <ShieldCheck size={15} color="var(--fortitude)" />
          <span>
            <strong>{new URL(parentOrigin).host}</strong> is connecting to Honeypot — unlock to
            review permissions
          </span>
        </div>
        {children}
      </div>
    );
  }

  const fortAccounts = derivedAccounts.filter((a) => Boolean(a.fortitude));
  const parentHost = (() => {
    try {
      return new URL(parentOrigin).host;
    } catch {
      return parentOrigin;
    }
  })();

  return (
    <div className="hp-shell">
      {/* Unified Honeypot Bridge Header */}
      <header className="hp-site-header">
        <div className="hp-site-header-inner" style={{ maxWidth: 520, padding: "0 16px" }}>
          <div className="hp-brand">
            <img src="/logo.png" alt="Honeypot logo" />
            <div>
              <div className="hp-brand-name" style={{ fontSize: "15.5px" }}>
                Honeypot Bridge
              </div>
              <div className="hp-brand-tag" style={{ fontSize: "11.5px" }}>
                Origin-Isolated Enclave
              </div>
            </div>
          </div>
          <div className="hp-header-actions">
            <span className={`hp-badge ${channelReady ? "green" : ""}`} style={{ padding: "5px 9px", fontSize: "11.5px" }}>
              <span
                className="hp-dot"
                style={{ background: channelReady ? "var(--success)" : "var(--text-subtle)" }}
              />
              {channelReady ? "Connected" : "Handshaking…"}
            </span>
            {onLock && (
              <button
                type="button"
                className="hp-icon-btn"
                title="Lock Honeypot & Revoke Sessions"
                onClick={() => {
                  setViewSession(null);
                  setWriteSession(null);
                  setLocalNotesView(null);
                  setLocalActivityView(null);
                  onLock();
                }}
              >
                <Lock size={15} />
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="hp-main ph-no-capture" data-pii="true" style={{ padding: "18px 16px 28px" }}>
        <div style={{ width: "100%", maxWidth: 460, display: "flex", flexDirection: "column", gap: 12 }}>
          {/* Persistent Active Session Revoke Banner */}
          {(viewSession || writeSession) && (
            <div
              className="hp-wallet-card"
              style={{
                padding: "12px 14px",
                borderColor: "rgba(21, 115, 71, 0.35)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <div style={{ fontSize: "12.5px", lineHeight: 1.4, minWidth: 0 }}>
                <div style={{ fontWeight: 700, color: "var(--success)" }}>
                  Active Bridge · {parentHost}
                </div>
                <div style={{ color: "var(--text-muted)", fontSize: "12px", marginTop: 2 }}>
                  {viewSession &&
                    `View Oracle (${Math.max(1, Math.ceil((viewSession.grant.expiresAtMs - Date.now()) / 60_000))}m left, ${viewSession.decryptedCount} notes)`}
                  {viewSession && writeSession ? " · " : ""}
                  {writeSession && `Write Bridge (${writeSession.submittedCount} sent)`}
                </div>
              </div>
              <button
                type="button"
                className="hp-btn-danger"
                style={{ padding: "6px 11px", fontSize: "12px", flexShrink: 0 }}
                onClick={() => {
                  setViewSession(null);
                  setWriteSession(null);
                  setLocalNotesView(null);
                  setLocalActivityView(null);
                  setLastLog("All Fortscan sessions revoked locally.");
                }}
              >
                Revoke All
              </button>
            </div>
          )}

          {/* Account Selector Card */}
          {fortAccounts.length > 1 && onSelectAccount && (
            <div
              className="hp-wallet-card"
              style={{
                padding: "12px 14px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
              }}
            >
              <label
                htmlFor="hp-bridge-acct-select"
                style={{ fontSize: "12.5px", fontWeight: 600, color: "var(--text-muted)", whiteSpace: "nowrap" }}
              >
                Active Account
              </label>
              <select
                id="hp-bridge-acct-select"
                className="hp-select"
                value={activeAccount.id}
                onChange={(e) => {
                  const nextAccountId = e.target.value;
                  if (nextAccountId !== activeAccount.id) {
                    setViewSession(null);
                    setWriteSession(null);
                    viewSessionRef.current = null;
                    writeSessionRef.current = null;
                    setLocalNotesView(null);
                    setLocalActivityView(null);
                    setLastLog("Active bridge sessions revoked on account switch.");
                  }
                  onSelectAccount(nextAccountId);
                }}
                style={{ width: "auto", maxWidth: 260, padding: "7px 32px 7px 11px", fontSize: "13px" }}
              >
                {fortAccounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.label} ({a.fortitude!.address.slice(0, 10)}…{a.fortitude!.address.slice(-4)})
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* Active Consent / Per-Tx Confirmation Card */}
          {currentConsent ? (
            <div className="hp-wallet-card" style={{ padding: 20 }}>
              <div style={{ display: "flex", alignItems: "flex-start", gap: 12, marginBottom: 14 }}>
                <div
                  style={{
                    width: 38,
                    height: 38,
                    borderRadius: 10,
                    background: "var(--bg-surface-soft)",
                    border: "1px solid var(--border)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    flexShrink: 0,
                    color: "var(--fortitude)",
                  }}
                >
                  {currentConsent.kind === "view_session" && <Eye size={19} />}
                  {currentConsent.kind === "write_session" && <KeyRound size={19} />}
                  {currentConsent.kind === "write_call" && <Shield size={19} />}
                  {currentConsent.kind === "audit_receipt" && <ShieldCheck size={19} />}
                </div>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 700, fontSize: "15.5px", lineHeight: 1.25, color: "var(--text)" }}>
                    {currentConsent.kind === "view_session" && "Approve Read-Only View Session"}
                    {currentConsent.kind === "write_session" && "Approve Contract Write Bridge"}
                    {currentConsent.kind === "write_call" && "Confirm Shielded Contract Write"}
                    {currentConsent.kind === "audit_receipt" && "Export Single-Note Audit Receipt"}
                  </div>
                  <div style={{ fontSize: "12.5px", color: "var(--text-muted)", marginTop: 3 }}>
                    Requested by <strong style={{ color: "var(--text)" }}>{parentOrigin}</strong>
                  </div>
                </div>
              </div>

              {currentConsent.kind === "view_session" && (
                <div className="hp-card-box" style={{ marginBottom: 16 }}>
                  <p style={{ margin: "0 0 12px", fontSize: "13px", lineHeight: 1.5, color: "var(--text)" }}>
                    Allows <strong>{parentHost}</strong> to request local trial-decryption of shielded
                    notes using your <strong>ML-KEM-1024 viewing key only</strong> inside Honeypot.
                  </p>
                  <ul className="hp-bridge-list">
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>
                        Zero spend access — <code>spend_sk</code> is never touched
                      </span>
                    </li>
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>
                        Auto-expires in{" "}
                        <strong style={{ color: "var(--text)" }}>
                          {Math.round(currentConsent.ttlSeconds / 60)} minutes
                        </strong>
                      </span>
                    </li>
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>Hard cap of 64 notes per request; blinding factors are stripped</span>
                    </li>
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>Revoke anytime with one click</span>
                    </li>
                  </ul>
                </div>
              )}

              {currentConsent.kind === "write_session" && (
                <div className="hp-card-box" style={{ marginBottom: 16 }}>
                  <p style={{ margin: "0 0 12px", fontSize: "13px", lineHeight: 1.5, color: "var(--text)" }}>
                    Allows <strong>{parentHost}</strong> to propose smart-contract write calls on
                    Fortitude Chain <strong>{currentConsent.chainId}</strong>.
                  </p>
                  <ul className="hp-bridge-list">
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>Every transaction requires your explicit review &amp; approval here</span>
                    </li>
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>
                        Your <code>spend_sk</code> never leaves Honeypot
                      </span>
                    </li>
                    <li>
                      <ShieldCheck size={15} color="var(--success)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>Dry-run simulation &amp; exact fees shown before proving</span>
                    </li>
                  </ul>
                </div>
              )}

              {currentConsent.kind === "audit_receipt" && (
                <div className="hp-card-box" style={{ marginBottom: 16 }}>
                  <p style={{ margin: 0, fontSize: "13px", lineHeight: 1.55, color: "var(--text-muted)" }}>
                    Export a cryptographic opening for{" "}
                    <strong style={{ color: "var(--text)" }}>
                      output #{currentConsent.outputIndex} in block #
                      {currentConsent.blockHeight.toLocaleString()}
                    </strong>
                    ? Only this single note&apos;s blinding factor is exported; your viewing key
                    remains private inside Honeypot.
                  </p>
                </div>
              )}

              {currentConsent.kind === "write_call" && (
                <div className="hp-card-box" style={{ marginBottom: 16, display: "grid", gap: 8, fontSize: "13px" }}>
                  <div>
                    <span style={{ color: "var(--text-muted)", fontSize: "12px" }}>Contract (Full)</span>
                    <code style={{ display: "block", fontFamily: "var(--font-mono)", fontSize: "11.5px", color: "var(--text)", wordBreak: "break-all", marginTop: 2 }}>
                      {currentConsent.assembled.contractAddress}
                    </code>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ color: "var(--text-muted)" }}>Verified Method</span>
                    <strong style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--text)" }}>
                      {currentConsent.assembled.methodSignature} (0x{currentConsent.assembled.selectorHex})
                    </strong>
                  </div>
                  {currentConsent.assembled.decodedFrc20 && (() => {
                    const dec = currentConsent.assembled.decodedFrc20;
                    const highRiskVisual = Boolean(dec.isHighRisk || dec.isUnlimited);
                    return (
                      <div
                        style={{
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: highRiskVisual
                            ? "rgba(248, 113, 113, 0.12)"
                            : "rgba(147, 64, 255, 0.08)",
                          border: highRiskVisual
                            ? "1px solid rgba(248, 113, 113, 0.45)"
                            : "1px solid rgba(147, 64, 255, 0.25)",
                          fontSize: "12px",
                          display: "grid",
                          gap: 4,
                        }}
                      >
                        {dec.criticalBanner && (
                          <div
                            style={{
                              padding: "7px 9px",
                              borderRadius: 6,
                              border: "2px solid #ef4444",
                              background: "rgba(239, 68, 68, 0.2)",
                              color: "#fca5a5",
                              fontWeight: 700,
                              fontSize: "12px",
                            }}
                          >
                            <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                            {dec.criticalBanner}
                          </div>
                        )}
                        <div style={{ fontWeight: 700, color: highRiskVisual ? "#f87171" : "var(--text)" }}>
                          Clear-Signed Call: {dec.action}
                        </div>
                        {dec.summary && (
                          <div style={{ fontSize: "11.5px", color: "var(--text)" }}>
                            {dec.summary}
                          </div>
                        )}
                        {dec.fromTag40 ? (
                          <div className="hp-mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                            From Tag40: {dec.fromTag40}
                          </div>
                        ) : dec.fromTagHex ? (
                          <div className="hp-mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                            From Tag: 0x{dec.fromTagHex}
                          </div>
                        ) : null}
                        {dec.tag40 ? (
                          <div className="hp-mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                            Target/Spender Tag40: {dec.tag40}
                          </div>
                        ) : dec.tagHex ? (
                          <div className="hp-mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                            Target/Spender Tag: 0x{dec.tagHex}
                          </div>
                        ) : null}
                        {dec.targetAddress && (
                          <div className="hp-mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                            Target Address: {dec.targetAddress}
                          </div>
                        )}
                        {dec.rawAmount !== undefined && (
                          <div className="hp-mono" style={{ fontSize: "11px" }}>
                            Amount:{" "}
                            {dec.isUnlimited
                              ? "UNLIMITED (MAX_UINT256 / >= 2^255)"
                              : `${dec.rawAmount.toString()} raw`}
                          </div>
                        )}
                        {dec.disclosure && (
                          <RationaleVerificationCard
                            disclosure={dec.disclosure}
                            loading={rationaleLoading}
                            result={rationaleResult}
                            onRetry={() => setRationaleRefreshTick((n) => n + 1)}
                            compact
                          />
                        )}
                      </div>
                    );
                  })()}
                  {currentConsent.assembled.riskWarnings.length > 0 && (
                    <div className="hp-alert error" style={{ marginBottom: 0, fontSize: "12px" }}>
                      {currentConsent.assembled.riskWarnings.map((warn, idx) => (
                        <div key={idx} style={{ display: "flex", alignItems: "flex-start", gap: 6, marginTop: idx > 0 ? 6 : 0 }}>
                          <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
                          <span>{warn}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  {currentConsent.assembled.isHighRisk && (
                    <label
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: "12px",
                        color: "var(--danger)",
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={highRiskAck}
                        onChange={(e) => setHighRiskAck(e.target.checked)}
                      />
                      I have verified this high-risk approval/selector and want to sign it
                    </label>
                  )}
                  <div>
                    <span style={{ color: "var(--text-muted)", fontSize: "12px" }}>
                      Full Calldata ({currentConsent.assembled.fullCalldataBytes.length} bytes)
                    </span>
                    <code
                      style={{
                        display: "block",
                        fontFamily: "var(--font-mono)",
                        fontSize: "11px",
                        color: "var(--text)",
                        wordBreak: "break-all",
                        maxHeight: 90,
                        overflowY: "auto",
                        padding: "5px 7px",
                        borderRadius: 6,
                        background: "rgba(0,0,0,0.16)",
                        marginTop: 2,
                      }}
                    >
                      0x{currentConsent.assembled.fullCalldataHex}
                    </code>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ color: "var(--text-muted)" }}>Attached FORT</span>
                    <span style={{ fontFamily: "var(--font-mono)", fontSize: "12.5px" }}>
                      {formatFortUnits(currentConsent.attachedBaseUnits, 6)} FORT
                    </span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ color: "var(--text-muted)" }}>Protocol Fee</span>
                    <span style={{ fontFamily: "var(--font-mono)", fontSize: "12.5px" }}>
                      {formatFortUnits(currentConsent.feeBaseUnits, 6)} FORT
                    </span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ color: "var(--text-muted)" }}>Dry-Run Simulation</span>
                    <span
                      style={{
                        fontWeight: 600,
                        fontSize: "12.5px",
                        color: currentConsent.simLoading
                          ? "var(--text-muted)"
                          : currentConsent.simResult?.ok
                            ? "var(--success)"
                            : "var(--danger)",
                      }}
                    >
                      {currentConsent.simLoading
                        ? "Simulating…"
                        : currentConsent.simResult?.ok
                          ? "✓ Passed"
                          : `⚠ ${currentConsent.simResult?.error || "Simulation warning"}`}
                    </span>
                  </div>
                  {currentConsent.simResult && !currentConsent.simResult.ok && (
                    <label
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: "12px",
                        color: "var(--danger)",
                        cursor: "pointer",
                        marginTop: 4,
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={simFailAck}
                        onChange={(e) => setSimFailAck(e.target.checked)}
                      />
                      Dry-run simulation failed — I understand the risks and want to proceed anyway
                    </label>
                  )}
                </div>
              )}

              {statusError && (
                <div className="hp-alert error" style={{ fontSize: "12.5px" }}>
                  {statusError}
                </div>
              )}

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <button
                  type="button"
                  className="hp-btn-secondary"
                  disabled={busy}
                  onClick={handleRejectConsent}
                >
                  <X size={15} /> Reject
                </button>
                <button
                  type="button"
                  className="hp-btn-primary"
                  disabled={
                    busy || (currentConsent.kind === "write_call" && writeRationaleBlocked)
                  }
                  onClick={() => void handleApproveConsent()}
                >
                  <Check size={15} />
                  {busy
                    ? currentConsent.kind === "write_call"
                      ? "Proving STARK…"
                      : "Approving…"
                    : currentConsent.kind === "write_call"
                      ? "Prove & Submit"
                      : "Approve"}
                </button>
              </div>
            </div>
          ) : (
            <div className="hp-wallet-card" style={{ padding: 24, textAlign: "center" }}>
              <div
                style={{
                  width: 48,
                  height: 48,
                  borderRadius: 12,
                  background: "var(--bg-surface-soft)",
                  border: "1px solid var(--border)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  margin: "0 auto 12px",
                  color: "var(--success)",
                }}
              >
                <ShieldCheck size={24} />
              </div>
              <div style={{ fontWeight: 700, fontSize: "15.5px", marginBottom: 6, color: "var(--text)" }}>
                {viewSession || writeSession
                  ? "Honeypot Bridge Active"
                  : `Connected to ${parentHost}`}
              </div>
              <p style={{ margin: "0 0 14px", fontSize: "13px", color: "var(--text-muted)", lineHeight: 1.55 }}>
                Keep this window open in the background while using{" "}
                <strong style={{ color: "var(--text)" }}>{parentHost}</strong>. Your viewing key and
                spend key stay exclusively inside Honeypot.
              </p>
              {lastLog && (
                <div
                  className="hp-card-box"
                  style={{
                    marginBottom: 0,
                    fontSize: "12px",
                    padding: "9px 11px",
                    color: "var(--text-muted)",
                    fontFamily: "var(--font-mono)",
                    wordBreak: "break-word",
                  }}
                >
                  {lastLog}
                </div>
              )}
            </div>
          )}

          {/* EXPLORER-006: Wallet-Origin-Only Decrypted Shielded Note View */}
          {localNotesView && (
            <div className="hp-wallet-card" style={{ padding: 16 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  marginBottom: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: "13.5px", color: "var(--text)" }}>
                  <Eye size={15} color="var(--success)" />
                  Decrypted Notes (Wallet-Origin Only)
                </div>
                <button
                  type="button"
                  className="hp-btn-secondary"
                  style={{ padding: "3px 8px", fontSize: "11px" }}
                  onClick={() => setLocalNotesView(null)}
                >
                  Clear
                </button>
              </div>
              <div style={{ fontSize: "11.5px", color: "var(--text-muted)", marginBottom: 8, fontFamily: "var(--font-mono)" }}>
                Block #{localNotesView.blockHeight.toLocaleString()}
                {localNotesView.txHash ? ` · Tx ${localNotesView.txHash.slice(0, 14)}…` : ""}
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {localNotesView.notes.map((n) => (
                  <div
                    key={n.outputIndex}
                    className="hp-card-box"
                    style={{ marginBottom: 0, padding: "8px 10px", fontSize: "12px" }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong>
                        Output #{n.outputIndex}
                        {typeof n.leafIndex === "number" ? ` (Leaf #${n.leafIndex})` : ""}
                      </strong>
                      <span style={{ color: n.matched ? "var(--success)" : "var(--text-subtle)", fontWeight: 600 }}>
                        {n.matched ? (n.direction ?? "in").toUpperCase() : "Unmatched"}
                      </span>
                    </div>
                    {n.matched && (
                      <div style={{ marginTop: 4, fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--text)" }}>
                        {n.valueBaseUnits && /^\d+$/.test(n.valueBaseUnits)
                          ? `${formatFortUnits(BigInt(n.valueBaseUnits))} FORT`
                          : "0 FORT"}
                        {n.memoUtf8 ? ` · "${n.memoUtf8}"` : ""}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* EXPLORER-006: Wallet-Origin-Only Shielded Contract Holdings & Activity View */}
          {localActivityView && (
            <div className="hp-wallet-card" style={{ padding: 16 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  marginBottom: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: "13.5px", color: "var(--text)" }}>
                  <ShieldCheck size={15} color="var(--success)" />
                  {localActivityView.standard} Activity (Wallet-Origin Only)
                </div>
                <button
                  type="button"
                  className="hp-btn-secondary"
                  style={{ padding: "3px 8px", fontSize: "11px" }}
                  onClick={() => setLocalActivityView(null)}
                >
                  Clear
                </button>
              </div>
              <div style={{ fontSize: "11.5px", color: "var(--text-muted)", marginBottom: 8, fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>
                {localActivityView.contractAddress}
              </div>
              <div className="hp-card-box" style={{ marginBottom: 8, padding: "8px 10px", fontSize: "12px" }}>
                {localActivityView.totalBalanceBaseUnits && (
                  <div>
                    <strong>Owned Balance:</strong>{" "}
                    <code>{localActivityView.totalBalanceBaseUnits}</code> base units
                  </div>
                )}
                {localActivityView.tokenIdsHex && localActivityView.tokenIdsHex.length > 0 && (
                  <div>
                    <strong>Owned Token IDs:</strong> {localActivityView.tokenIdsHex.length}
                  </div>
                )}
                <div>
                  <strong>Matched Notes:</strong> {localActivityView.matchedNotesCount} ({localActivityView.items.length} event(s))
                </div>
              </div>
              {localActivityView.items.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 5, maxHeight: 180, overflowY: "auto" }}>
                  {localActivityView.items.map((it, idx) => (
                    <div
                      key={`${it.txHash}-${it.logIndex}-${idx}`}
                      className="hp-card-box"
                      style={{ marginBottom: 0, padding: "6px 9px", fontSize: "11.5px", fontFamily: "var(--font-mono)" }}
                    >
                      <span>#{it.blockHeight}</span> · <strong>{it.direction.toUpperCase()}</strong>
                      {it.valueBaseUnits ? ` · ${it.valueBaseUnits}` : ""}
                      {it.tokenIdHex ? ` · token ${it.tokenIdHex.slice(0, 12)}…` : ""}
                      {it.spent ? " (spent)" : ""}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
