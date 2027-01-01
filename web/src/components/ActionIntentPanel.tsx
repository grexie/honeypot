import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  Globe,
  Send,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { SubRouteHeader } from "./SubRouteHeader";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import {
  encodeErc20Transfer,
  formatTokenBalance,
  isValidEvmAddress,
  parseTokenAmount,
  signEvmTransaction,
} from "../crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedFrc20Transfer,
  buildFortShieldedTransfer,
  ensureFortZkReady,
  fortShieldedCallFee,
  FORT_SHIELDED_CALL_FEE,
  FORT_SHIELDED_TRANSFER_FEE,
  getFortShieldedAddressString,
  getFortShieldedContractTag,
  getFortShieldedContractTag40,
  isValidFortAddress,
  isValidFortShieldedAddress,
  parseFortTag40,
  type DerivedContractTag40,
} from "../crypto/fortitude";
import {
  buildFrc34ClaimFromEscrowEnvelope,
  buildFrc34DepositToEscrowEnvelope,
  buildFrc34MintEnvelope,
  buildFrc34ShieldedTransferEnvelope,
} from "../services/frc34";
import {
  buildVaultClaimToNoteEnvelope,
  buildVaultSettleFrc34Envelope,
  buildVaultWithdrawEnvelope,
  VAULT_KIND_FRC34_ESCROW,
} from "../services/fortswapVault";
import {
  buildFrc2634ScopedPermit,
  buildVerifiedGenericL2CallEnvelope,
  computeWalletClaimCommitment,
  decodePermitCallbackPreview,
  type SignedFrc2634ScopedPermit,
} from "../services/l2Prover";
import {
  tryParseScopedPermitRequest,
  tryParseShieldedL2ActionRequest,
} from "../services/actionIntentParser";
import {
  evaluateShieldedBalances,
  executeResumableVaultRedeemClaim,
  normalizeShieldedBalanceRequests,
  patchCalldataWithSlots,
  shieldedBalanceConsentKey,
  type PendingVaultExitEntry,
  type SavedClaimEntry,
  type ShieldedBalanceResponseItem,
} from "../services/shieldedActions";
import { decodeEvmCalldata, decodeFrc20Calldata } from "../services/calldataDecoders";
import {
  assertDisclosureVerifiedForSigning,
  verifyGithubRationaleDisclosure,
  type RationaleVerificationResult,
} from "../services/githubRationale";
import { RationaleVerificationCard } from "./RationaleVerificationCard";
import {
  formatGwei,
  formatNativeWei,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";
import { simulateFortitudeWriteCall } from "../services/oracleBridge";
import {
  deliverTag40ViaServer,
  validateTag40WebhookUrlClient,
} from "../services/tag40Request";
import { getKnownFortitudeContract } from "../services/tokens";
import { fetchVerifiedContractCircuits } from "../services/verifiedCircuits";
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  ensureFortNotesForSpend,
  fetchFortConsistentMerklePaths,
  fetchSpotUsdPrices,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  submitFortitudeTx,
  verifyMcpTokenSendMetadata,
  waitForFortitudeTxReceipt,
  type EvmTxParamsResult,
  type VerifiedMcpTokenMetadata,
} from "../services/rpc";
import {
  formatAccountOptionLabel,
  resolveRequestedAccount,
} from "../services/accountSelection";
import {
  normalizeGenesisHash,
  resolveLiveFortitudeIdentity,
  validateSlotSpecsForBytes,
  type FortDerivedSlotSpec,
  type FortPayoutSlotSpec,
} from "../services/wcGuard";

interface StagedActionIntent {
  action_id: string;
  client_id?: string;
  kind:
    | "send"
    | "contract_call"
    | "scoped_permit"
    | "shielded_action"
    | "scoped_tags"
    | "request_tag40"
    | "claim_commitment"
    | "shielded_balance";
  chain_id: number;
  label: string;
  target: string;
  amount?: string;
  symbol?: string;
  calldata_hex?: string;
  gas_limit?: number;
  sponsored?: boolean;
  description?: string;
  requested_account?: string;
  payload?: Record<string, any>;
  status: string;
  tx_hash?: string;
  tx_url?: string;
  permit_artifact?: Record<string, any>;
  contract_tags?: Record<string, string>;
  tag40_result?: Record<string, any>;
  claim_result?: Record<string, any>;
  shielded_balances?: ShieldedBalanceResponseItem[];
  public_inputs?: Record<string, string>;
  tx_hashes?: string[];
  claims?: Array<Record<string, any>>;
}

export interface ActionIntentPanelProps {
  unlocked: boolean;
  vaultId?: string;
  authToken?: string;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  allNetworks: NetworkConfig[];
  onSelectAccount?: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  onSaveClaims?: (claims: SavedClaimEntry[]) => Promise<void>;
  onPersistPendingExit?: (entry: PendingVaultExitEntry) => Promise<void>;
  onMarkClaimRedeemed?: (
    claimCommitmentHex: string,
    txHash: string,
    binding?: {
      contractAddress: string;
      chainId: number;
      genesisHash?: string | null;
      sessionTopic?: string | null;
      claimCommitmentHex: string;
    }
  ) => Promise<void>;
  onAutoAddToken?: (network: NetworkConfig, tokenAddress: string) => Promise<void>;
  onRecordActivity?: (entry: {
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    from: string;
    txHash?: string;
  }) => void;
  children?: React.ReactNode;
}

export const ActionIntentPanel: React.FC<ActionIntentPanelProps> = ({
  unlocked,
  vaultId,
  authToken,
  activeAccount: globalActiveAccount,
  derivedAccounts,
  allNetworks,
  onAuthorizeAction,
  onLock,
  onSaveClaims,
  onPersistPendingExit,
  onMarkClaimRedeemed,
  onAutoAddToken,
  onRecordActivity,
  children,
}) => {
  const actionId = useMemo(
    () => (new URLSearchParams(window.location.search).get("id") || "").trim(),
    []
  );
  const urlRequestedAccount = useMemo(
    () => (new URLSearchParams(window.location.search).get("account") || "").trim(),
    []
  );
  const [action, setAction] = useState<StagedActionIntent | null>(null);
  // Local account choice when MCP did NOT explicitly pin an account — NEVER mutates Honeypot's globally selected account!
  const [selectedAccountId, setSelectedAccountId] = useState<string>(
    () => globalActiveAccount?.id || derivedAccounts[0]?.id || ""
  );
  useEffect(() => {
    if (
      !selectedAccountId ||
      !derivedAccounts.some((a) => a.id === selectedAccountId)
    ) {
      const next = globalActiveAccount?.id || derivedAccounts[0]?.id || "";
      if (next) setSelectedAccountId(next);
    }
  }, [globalActiveAccount?.id, derivedAccounts, selectedAccountId]);

  const mcpRequestedAccountRef = useMemo(() => {
    const raw =
      (typeof action?.requested_account === "string" && action.requested_account.trim()) ||
      (typeof action?.payload?.requested_account === "string" && action.payload.requested_account.trim()) ||
      (typeof action?.payload?.account === "string" && action.payload.account.trim()) ||
      (typeof action?.payload?.account_id === "string" && action.payload.account_id.trim()) ||
      (typeof action?.payload?.from_account === "string" && action.payload.from_account.trim()) ||
      urlRequestedAccount;
    return raw || "";
  }, [action, urlRequestedAccount]);

  const mcpAccountResolution = useMemo(
    () =>
      mcpRequestedAccountRef
        ? resolveRequestedAccount(derivedAccounts, mcpRequestedAccountRef)
        : null,
    [derivedAccounts, mcpRequestedAccountRef]
  );

  // If MCP explicitly chose an account, lock to that account (fail closed if not in vault).
  // Otherwise, use the user's local picker choice (defaulting to globalActiveAccount without mutating it).
  const activeAccount = useMemo(() => {
    if (mcpAccountResolution) {
      return mcpAccountResolution.ok ? mcpAccountResolution.account : null;
    }
    return (
      derivedAccounts.find((a) => a.id === selectedAccountId) ??
      globalActiveAccount ??
      derivedAccounts[0] ??
      null
    );
  }, [mcpAccountResolution, derivedAccounts, selectedAccountId, globalActiveAccount]);

  const mcpAccountMismatchErr =
    mcpAccountResolution && !mcpAccountResolution.ok ? mcpAccountResolution.error : null;
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState("Signing & Broadcasting...");
  const [error, setError] = useState<string | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);
  const [signedPermit, setSignedPermit] = useState<SignedFrc2634ScopedPermit | null>(null);
  const [derivedTags, setDerivedTags] = useState<Record<string, string> | null>(null);
  const [tag40Result, setTag40Result] = useState<Record<string, any> | null>(null);
  const [tag40Preview, setTag40Preview] = useState<DerivedContractTag40 | null>(null);
  const [tag40PreviewErr, setTag40PreviewErr] = useState<string | null>(null);
  const [copiedTag40Backup, setCopiedTag40Backup] = useState(false);
  const [claimResult, setClaimResult] = useState<Record<string, any> | null>(null);
  const [balanceResult, setBalanceResult] = useState<ShieldedBalanceResponseItem[] | null>(null);
  const [txHashesResult, setTxHashesResult] = useState<string[] | null>(null);
  const [consentedTagContracts, setConsentedTagContracts] = useState<Record<string, boolean>>({});
  const [consentedBalanceKeys, setConsentedBalanceKeys] = useState<Record<string, boolean>>({});
  const [copiedPermit, setCopiedPermit] = useState(false);
  const [verifiedPermitSpenderName, setVerifiedPermitSpenderName] = useState<string | null>(null);
  const [callSimResult, setCallSimResult] = useState<{
    status: "idle" | "running" | "ok" | "error";
    message?: string;
  }>({ status: "idle" });
  const [simFailAck, setSimFailAck] = useState(false);

  // Re-audit HIGH fix: live on-chain `decimals()` & `symbol()` verification for MCP token sends
  const [liveSendTokenMeta, setLiveSendTokenMeta] = useState<VerifiedMcpTokenMetadata | null>(null);
  const [liveSendTokenMetaLoading, setLiveSendTokenMetaLoading] = useState(false);
  const [liveSendTokenMetaErr, setLiveSendTokenMetaErr] = useState<string | null>(null);

  // H2 / P1-5: pre-sign EVM fee preview & confirmation state
  const [evmFeePreview, setEvmFeePreview] = useState<EvmTxParamsResult | null>(null);
  const [evmFeeLoading, setEvmFeeLoading] = useState(false);
  const [evmFeeErr, setEvmFeeErr] = useState<string | null>(null);
  const [evmNativeUsdPrice, setEvmNativeUsdPrice] = useState<number | undefined>(undefined);
  const [evmRevertAck, setEvmRevertAck] = useState(false);
  const [evmFeeRefreshTick, setEvmFeeRefreshTick] = useState(0);

  const targetNetwork = useMemo(() => {
    if (!action) return null;
    return (
      allNetworks.find((n) => n.chainId === action.chain_id && !n.isComingSoon) ??
      allNetworks.find((n) => n.chainId === action.chain_id) ??
      null
    );
  }, [allNetworks, action]);

  useEffect(() => {
    setCallSimResult({ status: "idle" });
    setSimFailAck(false);
    setVerifiedPermitSpenderName(null);
    if (!unlocked || !action || !targetNetwork || targetNetwork.kind !== "fortitude") return;
    if (action.kind === "scoped_permit" && action.payload?.spender_address) {
      let cancelled = false;
      void fetchVerifiedContractCircuits(
        targetNetwork,
        String(action.payload.spender_address)
      )
        .then((v) => {
          if (!cancelled && v?.contractName) {
            setVerifiedPermitSpenderName(v.contractName);
          }
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
    if (action.kind !== "contract_call" || !action.target || !action.calldata_hex || !activeAccount?.fortitude) {
      return;
    }
    let cancelled = false;
    setCallSimResult({ status: "running" });
    void (async () => {
      try {
        await ensureFortZkReady();
        const tagBytes = await getFortShieldedContractTag(activeAccount.fortitude!, action.target);
        const rawBytes = hexToBytes(action.calldata_hex!);
        const hasPlaceholders =
          (Array.isArray(action.payload?.scoped_tag_slots) && action.payload.scoped_tag_slots.length > 0) ||
          (Array.isArray(action.payload?.derived_slots) && action.payload.derived_slots.length > 0) ||
          (Array.isArray(action.payload?.payout_slots) && action.payload.payout_slots.length > 0);
        if (hasPlaceholders) {
          if (!cancelled) {
            setCallSimResult({
              status: "ok",
              message: "Dry-run simulation deferred until Passkey unlocks wallet-derived slot patching.",
            });
          }
          return;
        }
        const res = await simulateFortitudeWriteCall({
          network: targetNetwork,
          contractAddress: action.target,
          calldataHex: bytesToHex(rawBytes),
          callerTagHex: bytesToHex(tagBytes),
        });
        if (cancelled) return;
        if (res.ok) {
          setCallSimResult({
            status: "ok",
            message: res.outputHex
              ? `Dry-run succeeded (output 0x${res.outputHex.slice(0, 24)}${res.outputHex.length > 24 ? "…" : ""})`
              : "Dry-run simulation succeeded.",
          });
        } else {
          setCallSimResult({ status: "error", message: res.error || "Dry-run reverted." });
        }
      } catch (simErr: any) {
        if (!cancelled) {
          setCallSimResult({ status: "error", message: simErr?.message || "Simulation failed." });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [unlocked, action, targetNetwork, activeAccount?.fortitude]);

  useEffect(() => {
    setTag40Preview(null);
    setTag40PreviewErr(null);
    if (!unlocked || !action || action.kind !== "request_tag40") return;
    if (!activeAccount?.fortitude) {
      setTag40PreviewErr("Selected account does not have a Fortitude key.");
      return;
    }
    let cancelled = false;
    void getFortShieldedContractTag40(
      activeAccount.fortitude,
      action.target,
      action.chain_id
    )
      .then((res) => {
        if (!cancelled) setTag40Preview(res);
      })
      .catch((err: any) => {
        if (!cancelled) {
          setTag40PreviewErr(err instanceof Error ? err.message : "Failed to derive contract tag40.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [unlocked, action, activeAccount?.fortitude]);

  const authHeaders = useMemo((): Record<string, string> => {
    const h: Record<string, string> = {};
    if (vaultId) h["X-Honeypot-Vault-Id"] = vaultId;
    if (authToken) h["X-Honeypot-Auth-Token"] = authToken;
    return h;
  }, [vaultId, authToken]);

  useEffect(() => {
    let active = true;
    if (!actionId || !/^act_[0-9a-fA-F]{16,48}$/.test(actionId)) {
      setError("Invalid or missing Honeypot action ID (?id=act_...).");
      setLoading(false);
      return;
    }
    if (!unlocked || !vaultId || !authToken) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const res = await fetch(`/api/mcp/action/${encodeURIComponent(actionId)}`, {
          headers: { accept: "application/json", ...authHeaders },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `Failed to load action (HTTP ${res.status})`);
        if (!active) return;
        setAction(data);
        if (data.kind === "scoped_tags" && Array.isArray(data.payload?.contract_addresses)) {
          const init: Record<string, boolean> = {};
          for (const addr of data.payload.contract_addresses) {
            if (typeof addr === "string") init[addr] = true;
          }
          setConsentedTagContracts(init);
        }
        if (data.kind === "shielded_balance") {
          // B5: per-contract consent MUST default to OFF (unchecked)
          const init: Record<string, boolean> = {};
          try {
            const norm = normalizeShieldedBalanceRequests(data.payload);
            for (const reqItem of norm.requests) {
              init[shieldedBalanceConsentKey(reqItem)] = false;
            }
          } catch {}
          setConsentedBalanceKeys(init);
        }
        if (data.status === "completed" && data.tx_hash) setTxHash(data.tx_hash);
        if (data.status === "completed" && Array.isArray(data.tx_hashes)) {
          setTxHashesResult(data.tx_hashes);
        }
        if (data.status === "completed" && data.permit_artifact) {
          setSignedPermit(data.permit_artifact as SignedFrc2634ScopedPermit);
        }
        if (data.status === "completed" && data.contract_tags) {
          setDerivedTags(data.contract_tags as Record<string, string>);
        }
        if (data.status === "completed" && data.tag40_result) {
          setTag40Result(data.tag40_result as Record<string, any>);
        }
        if (data.status === "completed" && data.claim_result) {
          setClaimResult(data.claim_result as Record<string, any>);
        }
        if (data.status === "completed" && Array.isArray(data.shielded_balances)) {
          setBalanceResult(data.shielded_balances as ShieldedBalanceResponseItem[]);
        }
      } catch (err: any) {
        if (active) setError(err?.message || "Failed to load action link.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [actionId, unlocked, vaultId, authToken, authHeaders]);

  const parsedScopedPermit = useMemo(() => {
    if (!action || action.kind !== "scoped_permit") return null;
    return tryParseScopedPermitRequest(action.payload, {
      fallbackTokenAddress: action.target,
      fallbackGasLimit: action.gas_limit,
      defaultSubmit: true,
    });
  }, [action]);

  const parsedShieldedAction = useMemo(() => {
    if (!action || action.kind !== "shielded_action") return null;
    return tryParseShieldedL2ActionRequest(action.payload, {
      fallbackContractAddress: action.target,
      fallbackGasLimit: action.gas_limit,
    });
  }, [action]);

  const handleExecute = async () => {
    if (!action || !activeAccount || !targetNetwork) return;
    if (action.kind === "send" && sendTokenAddress) {
      if (liveSendTokenMetaErr || !liveSendTokenMeta) {
        setError(
          liveSendTokenMetaErr ||
            "Waiting for live on-chain token decimals() and symbol() verification before signing."
        );
        return;
      }
    }
    if (targetNetwork.kind === "evm") {
      if (action.kind !== "send") {
        setError(`Unsupported EVM MCP action kind "${action.kind}". Only "send" is supported on EVM networks.`);
        return;
      }
      if (!evmFeePreview) {
        setError("Waiting for EVM network fee preview before signing.");
        return;
      }
      if (!evmFeePreview.feeCheck.ok) {
        setError(`Blocked by EVM fee policy: ${evmFeePreview.feeCheck.violations.join(" ")}`);
        return;
      }
      if (evmFeePreview.simulationReverted && !evmRevertAck) {
        setError("EVM dry-run simulation reverted. Check the acknowledgement box if you still want to send.");
        return;
      }
    }
    const confirmedAtMs = Date.now();
    const confirmedEvmMaxFeeWei = evmFeePreview?.maxFeeWei ?? 0n;
    const confirmedEvmOverrideAllowed = evmFeePreview?.feeCheck.overrideUsed ?? false;

    setBusy(true);
    setBusyLabel("Authorizing with Passkey...");
    setError(null);
    try {
      await onAuthorizeAction(`${action.label} on ${targetNetwork.name}`);
      // Isolate ALL MCP claim derivations under `mcp:<client_id>` so MCP clients can never collide
      // with internal `vault-exit:` labels or other MCP clients (`WALLET-005` B2).
      const mcpOrigin = `mcp:${(action.client_id || "default").trim()}`;
      let hash = "";
      let permitResult: SignedFrc2634ScopedPermit | null = null;
      let verifierIdHex: string | undefined;
      let extraCompleteFields: Record<string, any> = {};

      if (action.kind === "claim_commitment") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        const p = action.payload || {};
        const contractAddress = String(p.contract_address || action.target).trim();
        const claimLabel = String(p.claim_label || "").trim();
        const rawFromContract = String(p.from_contract || p.fromContract || "").trim();
        const fromContract = /^fort1[a-z0-9]{58}$/.test(rawFromContract) ? rawFromContract : undefined;
        setBusyLabel("Deriving Wallet Claim Commitment in RAM...");
        const computed = await computeWalletClaimCommitment({
          network: targetNetwork,
          account: activeAccount.fortitude,
          contractAddress,
          claimLabel,
          origin: mcpOrigin,
          claimNonceHex: p.claim_nonce_hex ? String(p.claim_nonce_hex) : undefined,
        });
        const resolvedClaimGenesis = targetNetwork.genesisHash
          ? targetNetwork.genesisHash.trim().replace(/^0x/i, "").toLowerCase()
          : undefined;
        await onSaveClaims?.([
          {
            id: `claim_${targetNetwork.chainId}_${computed.claimCommitmentHex.slice(0, 16)}`,
            chainId: targetNetwork.chainId,
            ...(resolvedClaimGenesis ? { genesisHash: resolvedClaimGenesis } : {}),
            accountId: activeAccount.id,
            contractAddress,
            ...(fromContract ? { fromContract } : {}),
            kind: "vault",
            origin: mcpOrigin,
            claimLabel: computed.claimLabel,
            scopedLabel: computed.scopedLabel,
            domainSepHex: computed.domainSepHex,
            claimNonceHex: computed.claimNonceHex,
            claimCommitmentHex: computed.claimCommitmentHex,
            createdAt: Date.now(),
          },
        ]);
        const resultObj = {
          claim_commitment_hex: computed.claimCommitmentHex,
          claim_nonce_hex: computed.claimNonceHex,
          claim_label: computed.claimLabel,
          domain_sep_hex: computed.domainSepHex,
        };
        const compRes = await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders },
          body: JSON.stringify({ vaultId, authToken, claim_result: resultObj }),
        });
        if (!compRes.ok) {
          const errBody = await compRes.json().catch(() => ({}));
          throw new Error(errBody.error || `Failed to report claim commitment (HTTP ${compRes.status})`);
        }
        setClaimResult(resultObj);
        setBusy(false);
        return;
      }

      if (action.kind === "shielded_balance") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        const norm = normalizeShieldedBalanceRequests(action.payload);
        const consentedSet = new Set(
          Object.entries(consentedBalanceKeys)
            .filter(([, checked]) => checked)
            .map(([k]) => k)
        );
        setBusyLabel("Scanning Consented Shielded Balances Locally...");
        const balances = await evaluateShieldedBalances({
          network: targetNetwork,
          account: activeAccount.fortitude,
          requests: norm.requests,
          mode: norm.mode,
          consentedKeys: consentedSet,
        });
        const compRes = await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders },
          body: JSON.stringify({ vaultId, authToken, shielded_balances: balances }),
        });
        if (!compRes.ok) {
          const errBody = await compRes.json().catch(() => ({}));
          throw new Error(errBody.error || `Failed to report balances (HTTP ${compRes.status})`);
        }
        setBalanceResult(balances);
        setBusy(false);
        return;
      }

      if (action.kind === "request_tag40") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        setBusyLabel("Deriving Contract-Scoped Tag40 in RAM...");
        const derived = await getFortShieldedContractTag40(
          activeAccount.fortitude,
          action.target,
          action.chain_id
        );
        const webhookUrl =
          typeof action.payload?.webhook_url === "string"
            ? action.payload.webhook_url.trim()
            : "";
        const userData =
          typeof action.payload?.user_data === "string"
            ? action.payload.user_data
            : undefined;
        let webhookStatus: number | undefined;
        if (webhookUrl) {
          setBusyLabel("Relaying Tag40 via Honeypot Server Webhook...");
          const delivered = await deliverTag40ViaServer({
            webhookUrl,
            chainId: action.chain_id,
            contract: action.target,
            tag40: derived.tag40,
            tag40Hex: derived.tag40Hex,
            userData,
          });
          if (!delivered.ok) {
            throw new Error(
              delivered.error ||
                "Server-side webhook delivery failed. You can retry or copy your ft1… tag40 below."
            );
          }
          webhookStatus = delivered.status ?? 200;
        }
        const t40Res: Record<string, any> = {
          tag40: derived.tag40,
          tag40_hex: derived.tag40Hex,
          raw_tag_hex: derived.rawTagHex,
          contract: derived.contract,
          chain_id: derived.chainId,
          ...(webhookUrl ? { webhook_delivered: true, webhook_status: webhookStatus } : {}),
        };
        const compRes = await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders },
          body: JSON.stringify({ vaultId, authToken, tag40_result: t40Res }),
        });
        if (!compRes.ok) {
          const errBody = await compRes.json().catch(() => ({}));
          throw new Error(errBody.error || `Failed to complete tag40 request (HTTP ${compRes.status})`);
        }
        setTag40Result(t40Res);
        setBusy(false);
        return;
      }

      if (action.kind === "scoped_tags") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        const requestedList: string[] = Array.isArray(action.payload?.contract_addresses)
          ? action.payload.contract_addresses
          : [];
        const consented = requestedList.filter((addr) => consentedTagContracts[addr] !== false);
        if (consented.length === 0) {
          throw new Error("Select at least one contract address to derive and share.");
        }
        setBusyLabel("Deriving Scoped Contract Tag40s in RAM...");
        await ensureFortZkReady();
        const tagsOut: Record<string, string> = {};
        for (const addr of consented) {
          const derived = await getFortShieldedContractTag40(
            activeAccount.fortitude,
            addr,
            action.chain_id
          );
          tagsOut[addr] = derived.tag40;
        }
        const compRes = await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders },
          body: JSON.stringify({ vaultId, authToken, contract_tags: tagsOut }),
        });
        if (!compRes.ok) {
          const errBody = await compRes.json().catch(() => ({}));
          throw new Error(errBody.error || `Failed to report derived tags (HTTP ${compRes.status})`);
        }
        setDerivedTags(tagsOut);
        setBusy(false);
        return;
      }

      const isTokenSend =
        action.kind === "send" &&
        typeof action.payload?.token_address === "string" &&
        action.payload.token_address.trim().length > 0;
      if (
        action.kind === "send" &&
        !isTokenSend &&
        action.symbol &&
        action.symbol.toUpperCase() !== targetNetwork.symbol.toUpperCase()
      ) {
        throw new Error(
          `Security block: native send symbol "${action.symbol}" does not match ${targetNetwork.name} native currency (${targetNetwork.symbol}).`
        );
      }
      if (targetNetwork.kind === "fortitude") {
        if (!activeAccount.fortitude) {
          throw new Error("Selected account does not have a Fortitude key.");
        }
        await ensureFortZkReady();
        const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
          getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
          getFortitudeStatus(targetNetwork),
          getFortitudeFinalityLatest(targetNetwork),
        ]);
        const identity = resolveLiveFortitudeIdentity(status, finality);
        if (!identity.ok) throw new Error(identity.error);
        if (identity.chainId !== action.chain_id) {
          throw new Error(`RPC chain_id ${identity.chainId} != requested ${action.chain_id}`);
        }
        if (targetNetwork.genesisHash) {
          const pinned = normalizeGenesisHash(targetNetwork.genesisHash);
          if (!pinned || pinned !== identity.genesisHash) {
            throw new Error("RPC genesis_hash mismatch.");
          }
        }

        if (action.kind === "send") {
          const sendTokenAddr =
            typeof action.payload?.token_address === "string"
              ? action.payload.token_address.trim()
              : "";
          let sendDecimals = 18;
          if (sendTokenAddr) {
            if (!isValidFortAddress(sendTokenAddr)) {
              throw new Error(`Invalid Fortitude FRC-20 token contract address: ${sendTokenAddr}`);
            }
            // Re-audit HIGH fix: verify live on-chain FRC-20 decimals() & symbol() before signing
            const verifiedMeta = await verifyMcpTokenSendMetadata({
              network: targetNetwork,
              tokenAddress: sendTokenAddr.toLowerCase(),
              claimedDecimals: action.payload?.decimals,
              claimedSymbol: action.symbol,
            });
            sendDecimals = verifiedMeta.decimals;
          }
          const amountWei = parseTokenAmount(action.amount || "0", sendDecimals);
          if (amountWei <= 0n) throw new Error("Transfer amount must be > 0.");

          if (sendTokenAddr) {
            // Fortitude FRC-20 token transfer: resolves own-account references (fort1..., 0x..., id, label)
            // directly into that account's contract-and-chain-bound `ft1...` tag40!
            if (!isValidFortAddress(sendTokenAddr)) {
              throw new Error(`Invalid Fortitude FRC-20 token contract address: ${sendTokenAddr}`);
            }
            const cleanContract = sendTokenAddr.toLowerCase();
            let recipientTag = (action.target || "").trim();
            let isValidDirectTag = false;
            try {
              parseFortTag40(recipientTag, identity.chainId, cleanContract);
              isValidDirectTag = true;
            } catch {
              isValidDirectTag = false;
            }
            if (!isValidDirectTag) {
              const ownRes = resolveRequestedAccount(derivedAccounts, recipientTag);
              if (ownRes.ok && ownRes.account.fortitude) {
                const derived = await getFortShieldedContractTag40(
                  ownRes.account.fortitude,
                  cleanContract,
                  identity.chainId
                );
                recipientTag = derived.tag40;
              } else {
                throw new Error(
                  `FRC-20 token transfers require a contract-bound ft1… tag40 for ${cleanContract} (Chain ${identity.chainId}), or one of your own Honeypot accounts.`
                );
              }
            }
            setBusyLabel(`Preparing ${action.symbol || "FRC-20"} Transfer...`);
            const prep = await ensureFortNotesForSpend({
              network: targetNetwork,
              account: activeAccount.fortitude,
              needed: FORT_SHIELDED_CALL_FEE,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              initialNotes: notes,
              initialFinality: finality,
              initialCommitments: commitments,
              initialCommitmentsByEpoch: commitmentsByEpoch,
              onStatus: (m) => setBusyLabel(m),
            });
            setBusyLabel(`Proving Shielded ${action.symbol || "FRC-20"} Transfer...`);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              prep.selected,
              prep.finality,
              prep.commitments,
              prep.commitmentsByEpoch
            );
            const tx = buildFortShieldedFrc20Transfer({
              account: activeAccount.fortitude,
              spends,
              contractAddress: cleanContract,
              recipientTag,
              amount: amountWei,
              anchorRoot,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
            });
            const res = await submitFortitudeTx(targetNetwork, tx);
            hash = res.tx_hash;
          } else {
            setBusyLabel("Preparing Shielded Transfer...");
            // Native FORT transfers require a shielded `forts3:...` address. If an MCP link passed one
            // of this vault's own accounts (fort1..., 0x..., id, or label), resolve it locally!
            let recipientStr = (action.target || "").trim();
            if (!isValidFortShieldedAddress(recipientStr)) {
              const ownRes = resolveRequestedAccount(derivedAccounts, recipientStr);
              if (ownRes.ok && ownRes.account.fortitude) {
                recipientStr = await getFortShieldedAddressString(ownRes.account.fortitude);
              } else {
                throw new Error(
                  "Native FORT transfers require a shielded forts3:... recipient address (not an external public fort1... address). Ask the recipient for their forts3: address or choose one of your own accounts."
                );
              }
            }
            const totalNeeded = amountWei + FORT_SHIELDED_TRANSFER_FEE;
            const prep = await ensureFortNotesForSpend({
              network: targetNetwork,
              account: activeAccount.fortitude,
              needed: totalNeeded,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              initialNotes: notes,
              initialFinality: finality,
              initialCommitments: commitments,
              initialCommitmentsByEpoch: commitmentsByEpoch,
              onStatus: (m) => setBusyLabel(m),
            });
            setBusyLabel("Proving Shielded Transfer...");
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              prep.selected,
              prep.finality,
              prep.commitments,
              prep.commitmentsByEpoch
            );
            const tx = buildFortShieldedTransfer({
              account: activeAccount.fortitude,
              spends,
              recipientStr,
              amount: amountWei,
              anchorRoot,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
            });
            const res = await submitFortitudeTx(targetNetwork, tx);
            hash = res.tx_hash;
          }
        } else if (action.kind === "scoped_permit") {
          if (!parsedScopedPermit || !parsedScopedPermit.ok) {
            throw new Error(
              parsedScopedPermit && !parsedScopedPermit.ok
                ? parsedScopedPermit.error
                : "Invalid scoped permit request."
            );
          }
          const p = parsedScopedPermit.value;
          const tokenAddress = p.tokenAddress;
          const spenderAddress = p.spenderAddress;
          const maxAmount = p.maxAmount;
          const exactAmount = p.amount;
          const expiryMs = p.expiryMs ?? Date.now() + 1_800_000;
          const autoSubmit = p.submit;

          // R4-6: Patch derived_slots / payout_slots / scoped_tag_slots into callback_data_hex BEFORE proving!
          let effectiveCallbackHex = p.callbackDataHex ?? undefined;
          const hasPermitSlots = Boolean(
            p.derivedSlots?.length || p.payoutSlots?.length || p.scopedTagSlots?.length
          );
          if (hasPermitSlots) {
            if (!effectiveCallbackHex) {
              throw new Error("Permit slots require callback_data_hex.");
            }
            const rawCbBytes = hexToBytes(effectiveCallbackHex);
            const checkedSlots = validateSlotSpecsForBytes(
              rawCbBytes,
              p.derivedSlots,
              p.payoutSlots,
              p.scopedTagSlots,
              0
            );
            if (!checkedSlots.ok) throw new Error(checkedSlots.error);
            setBusyLabel("Deriving Wallet Claim / Payout Slots for Permit...");
            const patchedCb = await patchCalldataWithSlots({
              network: targetNetwork,
              account: activeAccount.fortitude,
              accountId: activeAccount.id,
              rawPayload: rawCbBytes,
              origin: mcpOrigin,
              genesisHash: identity.genesisHash,
              defaultFromContract: spenderAddress,
              scopedTagSlots: checkedSlots.scopedTagSlots,
              derivedSlots: checkedSlots.derivedSlots,
              payoutSlots: checkedSlots.payoutSlots,
              minOffset: 0,
            });
            effectiveCallbackHex = bytesToHex(patchedCb.payload);
            if (patchedCb.savedClaimsToPersist.length > 0) {
              await onSaveClaims?.(patchedCb.savedClaimsToPersist);
              extraCompleteFields.claims = patchedCb.claims;
            }
          }

          setBusyLabel("Proving FRC-2634 Scoped Permit STARK...");
          const permit = await buildFrc2634ScopedPermit({
            network: targetNetwork,
            account: activeAccount.fortitude,
            chainId: identity.chainId,
            genesisHashHex: identity.genesisHash,
            tokenAddress,
            spenderAddress,
            maxAmount,
            amount: exactAmount,
            expiryMs,
            callbackDataHex: effectiveCallbackHex,
            operationHashHex: hasPermitSlots ? undefined : p.operationHashHex ?? undefined,
          });
          permitResult = permit;
          verifierIdHex = permit.verifier_id_hex;

          if (autoSubmit) {
            setBusyLabel("Submitting Atomic Scoped Permit On-Chain...");
            const gasLimit = p.gasLimit;
            const fee = fortShieldedCallFee(gasLimit);
            const prep = await ensureFortNotesForSpend({
              network: targetNetwork,
              account: activeAccount.fortitude,
              needed: fee,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              initialNotes: notes,
              initialFinality: finality,
              initialCommitments: commitments,
              initialCommitmentsByEpoch: commitmentsByEpoch,
              onStatus: (m) => setBusyLabel(m),
            });
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              prep.selected,
              prep.finality,
              prep.commitments,
              prep.commitmentsByEpoch
            );
            const tx = buildFortShieldedContractCall({
              account: activeAccount.fortitude,
              spends,
              contractAddress: tokenAddress,
              payload: hexToBytes(permit.calldata_hex),
              attachedValue: 0n,
              fee,
              gasLimit,
              scoped: false, // Permit proof proves token ownership; outer L1 caller stays ephemeral/unlinkable
              anchorRoot,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
            });
            const res = await submitFortitudeTx(targetNetwork, tx);
            hash = res.tx_hash;
          }
        } else if (action.kind === "shielded_action") {
          if (!parsedShieldedAction || !parsedShieldedAction.ok) {
            throw new Error(
              parsedShieldedAction && !parsedShieldedAction.ok
                ? parsedShieldedAction.error
                : "Invalid shielded L2 action request."
            );
          }
          const act = parsedShieldedAction.value;
          const gasLimit = act.gasLimit;
          const attached = act.attachedValue;

          if (act.actionType === "fortswap_redeem_claim") {
            const res = await executeResumableVaultRedeemClaim({
              network: targetNetwork,
              account: activeAccount.fortitude,
              accountId: activeAccount.id,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              vaultAddress: act.contractAddress,
              fromPool: act.fromPool,
              claimLabel: act.claimLabel ?? "",
              origin: mcpOrigin,
              claimNonceHex: act.claimNonceHex ?? undefined,
              claimSecretHex: act.claimSecretHex ?? undefined,
              gasLimit,
              onStatus: (m) => setBusyLabel(m),
              onPersistExit: async (entry) => {
                await onPersistPendingExit?.(entry);
              },
              onMarkClaimRedeemed: async (cc, txh, binding) => {
                await onMarkClaimRedeemed?.(cc, txh, binding);
              },
            });
            hash = res.tx_hashes[res.tx_hashes.length - 1] || "";
            setTxHashesResult(res.tx_hashes);
            extraCompleteFields = {
              tx_hashes: res.tx_hashes,
              asset: res.asset,
              amount_base_units: res.amount_base_units,
            };
          } else {
            const fee = fortShieldedCallFee(gasLimit);
            const prep = await ensureFortNotesForSpend({
              network: targetNetwork,
              account: activeAccount.fortitude,
              needed: attached + fee,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              initialNotes: notes,
              initialFinality: finality,
              initialCommitments: commitments,
              initialCommitmentsByEpoch: commitmentsByEpoch,
              onStatus: (m) => setBusyLabel(m),
            });
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              prep.selected,
              prep.finality,
              prep.commitments,
              prep.commitmentsByEpoch
            );

            setBusyLabel("Verifying Circuit & Proving Shielded L2 STARK...");
            let env;
            if (act.actionType === "frc34_transfer") {
              env = await buildFrc34ShieldedTransferEnvelope({
                network: targetNetwork,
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
                network: targetNetwork,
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
              extraCompleteFields = { amount_base_units: built.amount.toString() };
              void onAutoAddToken?.(targetNetwork, act.contractAddress);
            } else if (act.actionType === "frc34_deposit_to_escrow") {
              const built = await buildFrc34DepositToEscrowEnvelope({
                network: targetNetwork,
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
            } else if (act.actionType === "frc34_claim_from_escrow") {
              const built = await buildFrc34ClaimFromEscrowEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                tokenAddress: act.contractAddress,
                fromContract: act.fromContract,
                claimLabel: act.claimLabel ?? undefined,
                origin: mcpOrigin,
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
              extraCompleteFields = { amount_base_units: built.amount.toString() };
              void onAutoAddToken?.(targetNetwork, act.contractAddress);
            } else if (act.actionType === "fortswap_claim_to_vault_note") {
              const built = await buildVaultClaimToNoteEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                vaultAddress: act.contractAddress,
                fromPool: act.fromPool,
                claimLabel: act.claimLabel ?? undefined,
                origin: mcpOrigin,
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
              extraCompleteFields = {
                asset: built.assetAddress,
                amount_base_units: built.amount.toString(),
              };
            } else if (act.actionType === "fortswap_vault_withdraw") {
              const built = await buildVaultWithdrawEnvelope({
                network: targetNetwork,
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
              // Persist deterministic FRC-34 exit claim BEFORE broadcasting so browser crash/timeout can never strand funds (`WALLET-001`)!
              if (built.tokenClaim) {
                await onSaveClaims?.([
                  {
                    id: `claim_${targetNetwork.chainId}_${built.tokenClaim.claimCommitmentHex.slice(0, 16)}`,
                    chainId: targetNetwork.chainId,
                    accountId: activeAccount.id,
                    contractAddress: act.asset,
                    fromContract: act.contractAddress,
                    kind: "frc34",
                    claimLabel: built.tokenClaim.claimLabel,
                    scopedLabel: built.tokenClaim.claimLabel,
                    domainSepHex: built.tokenClaim.domainSepHex,
                    claimNonceHex: built.tokenClaim.claimNonceHex,
                    claimCommitmentHex: built.tokenClaim.claimCommitmentHex,
                    createdAt: Date.now(),
                  },
                ]);
              }
              setBusyLabel("Broadcasting Vault Withdraw...");
              const sub1 = await submitFortitudeTx(targetNetwork, built.envelope);
              hash = sub1.tx_hash;
              verifierIdHex = built.verifierIdHex;
              extraCompleteFields = {
                amount_base_units: built.amount.toString(),
                asset: act.asset,
              };
              if (
                act.settleToWallet &&
                built.assetKind === VAULT_KIND_FRC34_ESCROW &&
                built.tokenClaim
              ) {
                setBusyLabel("Waiting for Withdraw Finality before FRC-34 Settle...");
                await waitForFortitudeTxReceipt(targetNetwork, sub1.tx_hash, 60_000, 2_000);
                setBusyLabel("Step 2/2: Proving FRC-34 shieldedClaimFromEscrow...");
                const prep2 = await ensureFortNotesForSpend({
                  network: targetNetwork,
                  account: activeAccount.fortitude,
                  needed: fortShieldedCallFee(gasLimit),
                  chainId: identity.chainId,
                  genesisHash: identity.genesisHash,
                  onStatus: (m) => setBusyLabel(m),
                });
                const { anchorRoot: ar2, spends: sp2 } = await fetchFortConsistentMerklePaths(
                  targetNetwork,
                  prep2.selected,
                  prep2.finality,
                  prep2.commitments,
                  prep2.commitmentsByEpoch
                );
                const settleBuilt = await buildVaultSettleFrc34Envelope({
                  network: targetNetwork,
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
                const sub2 = await submitFortitudeTx(targetNetwork, settleBuilt.envelope);
                extraCompleteFields.settle_tx_hash = sub2.tx_hash;
                void onAutoAddToken?.(targetNetwork, act.asset);
              }
              env = null;
            } else {
              const built = await buildVerifiedGenericL2CallEnvelope({
                network: targetNetwork,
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
                  origin: mcpOrigin,
                },
                l1Spends: spends,
                l1AnchorRoot: anchorRoot,
                chainId: identity.chainId,
                genesisHash: identity.genesisHash,
              });
              env = built.envelope;
              verifierIdHex = built.verifierIdHex;
              extraCompleteFields = {
                code_hash: built.codeHash,
                public_inputs: built.publicInputs,
              };
            }
            if (env) {
              setBusyLabel("Broadcasting Shielded L2 Transaction...");
              const res = await submitFortitudeTx(targetNetwork, env);
              hash = res.tx_hash;
              if (act.actionType === "frc34_claim_from_escrow" && act.claimLabel) {
                const c = await computeWalletClaimCommitment({
                  network: targetNetwork,
                  account: activeAccount.fortitude,
                  contractAddress: act.contractAddress,
                  claimLabel: act.claimLabel,
                  origin: mcpOrigin,
                  claimNonceHex: act.claimNonceHex ?? undefined,
                }).catch(() => null);
                if (c) {
                  await onMarkClaimRedeemed?.(c.claimCommitmentHex, hash, {
                    contractAddress: act.contractAddress,
                    chainId: identity.chainId,
                    genesisHash: identity.genesisHash,
                    claimCommitmentHex: c.claimCommitmentHex,
                  });
                }
              }
            }
          }
        } else {
          if (action.sponsored) {
            throw new Error(
              "Sponsored MCP contract calls are not supported without an allowlisted sponsor_url — re-issue with sponsored: false or submit via WalletConnect with an official Fortitude sponsor."
            );
          }
          if (contractDisclosure) {
            assertDisclosureVerifiedForSigning(contractDisclosure, rationaleResult);
          }
          setBusyLabel("Proving Scoped Contract Call...");
          const gasLimit = action.gas_limit || 5_000_000;
          const attached = action.amount ? BigInt(action.amount) : 0n;
          const fee = fortShieldedCallFee(gasLimit);
          const prep = await ensureFortNotesForSpend({
            network: targetNetwork,
            account: activeAccount.fortitude,
            needed: attached + fee,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
            initialNotes: notes,
            initialFinality: finality,
            initialCommitments: commitments,
            initialCommitmentsByEpoch: commitmentsByEpoch,
            onStatus: (m) => setBusyLabel(m),
          });
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            prep.selected,
            prep.finality,
            prep.commitments,
            prep.commitmentsByEpoch
          );
          const rawCallBytes = hexToBytes(action.calldata_hex || "");
          // Strictly validate slot bounds, non-overlap, and claim label namespacing BEFORE patching (`WALLET-008` M4)
          const checkedCallSlots = validateSlotSpecsForBytes(
            rawCallBytes,
            action.payload?.derived_slots,
            action.payload?.payout_slots,
            action.payload?.scoped_tag_slots,
            4
          );
          if (!checkedCallSlots.ok) {
            throw new Error(checkedCallSlots.error);
          }
          const patched = await patchCalldataWithSlots({
            network: targetNetwork,
            account: activeAccount.fortitude,
            accountId: activeAccount.id,
            rawPayload: rawCallBytes,
            origin: mcpOrigin,
            genesisHash: identity.genesisHash,
            defaultFromContract: action.target,
            scopedTagSlots: checkedCallSlots.scopedTagSlots,
            derivedSlots: checkedCallSlots.derivedSlots,
            payoutSlots: checkedCallSlots.payoutSlots,
            minOffset: 4,
          });
          if (patched.savedClaimsToPersist.length > 0) {
            await onSaveClaims?.(patched.savedClaimsToPersist);
            extraCompleteFields.claims = patched.claims;
          }
          const patchedDecoded = decodeFrc20Calldata(patched.payload, {
            chainId: identity.chainId,
            contractAddress: action.target,
          });
          if (patchedDecoded?.disclosure) {
            assertDisclosureVerifiedForSigning(patchedDecoded.disclosure, rationaleResult);
          }
          const tx = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: action.target,
            payload: patched.payload,
            attachedValue: attached,
            // B8 FIX: FIP-115 requires disclosedValue when attaching native FORT to payable custody calls (e.g. WFORT.deposit)!
            disclosedValue: attached > 0n ? attached : null,
            fee,
            gasLimit,
            scoped: true,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          // Dry-run simulate patched contract_call before broadcasting (`WALLET-006`)
          const callerTag = await getFortShieldedContractTag(activeAccount.fortitude, action.target);
          const sim = await simulateFortitudeWriteCall({
            network: targetNetwork,
            contractAddress: action.target,
            calldataHex: bytesToHex(patched.payload),
            callerTagHex: bytesToHex(callerTag),
          });
          if (!sim.ok && !simFailAck) {
            throw new Error(
              `Dry-run simulation failed (${sim.error || "contract reverted"}). Check the acknowledgement box to override.`
            );
          }
          const res = await submitFortitudeTx(targetNetwork, tx);
          hash = res.tx_hash;
        }
      } else {
        if (action.kind !== "send") {
          throw new Error(
            `Security block: unsupported EVM MCP action kind "${action.kind}" (only "send" is permitted on EVM networks).`
          );
        }
        if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
          throw new Error("Selected account does not have an EVM key.");
        }
        setBusyLabel("Verifying Token & EVM Fees...");
        const sendTokenAddr =
          typeof action.payload?.token_address === "string"
            ? action.payload.token_address.trim()
            : "";
        const isErc20 = Boolean(sendTokenAddr);
        let sendDecimals = 18;
        if (isErc20) {
          if (!isValidEvmAddress(sendTokenAddr)) {
            throw new Error(`Invalid ERC-20 token contract address: ${sendTokenAddr}`);
          }
          // Re-audit HIGH fix: live on-chain ERC-20 decimals() & symbol() verification (fail closed!)
          const verifiedMeta = await verifyMcpTokenSendMetadata({
            network: targetNetwork,
            tokenAddress: sendTokenAddr,
            claimedDecimals: action.payload?.decimals,
            claimedSymbol: action.symbol,
          });
          sendDecimals = verifiedMeta.decimals;
        }
        let evmRecipient = (action.target || "").trim();
        if (!isValidEvmAddress(evmRecipient)) {
          const ownRes = resolveRequestedAccount(derivedAccounts, evmRecipient);
          if (ownRes.ok && ownRes.account.evmAddress) {
            evmRecipient = ownRes.account.evmAddress;
          } else {
            throw new Error(
              "Invalid EVM recipient address: expected 0x... (or one of your own Honeypot accounts with an EVM key)."
            );
          }
        }
        const amountWei = parseTokenAmount(action.amount || "0", sendDecimals);
        if (amountWei <= 0n) {
          throw new Error("Transfer amount must be > 0.");
        }
        const txType = isErc20 ? "erc20_transfer" : "native_transfer";
        const txTo = (isErc20 ? sendTokenAddr : evmRecipient) as `0x${string}`;
        const txValue = isErc20 ? 0n : amountWei;
        const txData = isErc20
          ? encodeErc20Transfer(evmRecipient as `0x${string}`, amountWei)
          : undefined;
        setBusyLabel("Signing & Broadcasting EVM Transaction...");
        const params = await getEvmTxParams(
          targetNetwork,
          activeAccount.evmAddress,
          {
            to: txTo,
            value: txValue,
            ...(txData ? { data: txData } : {}),
          },
          {
            txType,
            transferValueWei: isErc20 ? undefined : amountWei,
            allowRevertFallback: evmRevertAck,
          }
        );
        if (params.maxFeeWei > confirmedEvmMaxFeeWei) {
          setEvmFeePreview(params);
          throw new Error(
            `Network fee increased from ${formatNativeWei(confirmedEvmMaxFeeWei, targetNetwork.symbol)} to ${formatNativeWei(params.maxFeeWei, targetNetwork.symbol)}. Review the updated fee and confirm again.`
          );
        }
        const feeConfirmation: EvmFeeConfirmation = {
          confirmedMaxFeeWei: confirmedEvmMaxFeeWei,
          chainId: targetNetwork.chainId,
          confirmedAtMs,
          txType,
          overrideAllowed: confirmedEvmOverrideAllowed || params.feeCheck.overrideUsed,
        };
        const signed = await signEvmTransaction(
          activeAccount.evmPrivateKeyHex,
          {
            chainId: targetNetwork.chainId,
            to: txTo,
            value: txValue,
            ...(txData ? { data: txData } : {}),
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
        hash = await broadcastEvmRawTx(targetNetwork, signed);
      }

      // Build compact permit artifact for DynamoDB (< 350 KiB item cap) when sign-only
      const completeBody: Record<string, any> = { ...extraCompleteFields };
      if (hash) completeBody.tx_hash = hash;
      if (action.kind === "contract_call" || action.kind === "scoped_permit" || action.kind === "shielded_action") {
        completeBody.contract_address = action.target;
      }
      if (verifierIdHex) completeBody.verifier_id_hex = verifierIdHex;
      if (permitResult) {
        const { zk_proof_hex: _omitDupProof, ...withoutDupProof } = permitResult;
        const candidateJson = JSON.stringify(withoutDupProof);
        if (!hash && candidateJson.length <= 340 * 1024) {
          completeBody.permit_artifact = withoutDupProof;
        } else {
          completeBody.permit_artifact = {
            standard: permitResult.standard,
            chain_id: permitResult.chain_id,
            token_address: permitResult.token_address,
            spender_address: permitResult.spender_address,
            token_owner_tag_hex: permitResult.token_owner_tag_hex,
            operation_hash_hex: permitResult.operation_hash_hex,
            permit_digest_hex: permitResult.permit_digest_hex,
            permit_nf_hex: permitResult.permit_nf_hex,
            max_amount: permitResult.max_amount,
            amount: permitResult.amount,
            expiry_ms: permitResult.expiry_ms,
            verifier_id_hex: permitResult.verifier_id_hex,
            circuit_source: permitResult.circuit_source,
            ...(hash ? {} : { calldata_too_large_for_relay: true }),
          };
        }
      }

      await fetch(`/api/mcp/action/${encodeURIComponent(action.action_id)}/complete`, {
        method: "POST",
        headers: { "content-type": "application/json", ...authHeaders },
        body: JSON.stringify({ vaultId, authToken, ...completeBody }),
      }).catch(() => {});

      if (hash) setTxHash(hash);
      if (permitResult) setSignedPermit(permitResult);

      onRecordActivity?.({
        chainKey: targetNetwork.key,
        chainName: targetNetwork.shortName,
        summary: action.label,
        amount: action.amount || "0",
        symbol: action.symbol || targetNetwork.symbol,
        from:
          targetNetwork.kind === "fortitude"
            ? activeAccount.fortitude?.address || ""
            : activeAccount.evmAddress || "",
        txHash: hash || undefined,
      });
    } catch (err: any) {
      setError(err?.message || "Failed to execute authorized transaction.");
    } finally {
      setBusy(false);
    }
  };

  const parsedBalanceAction = useMemo(() => {
    if (action?.kind !== "shielded_balance") return null;
    try {
      return normalizeShieldedBalanceRequests(action.payload);
    } catch {
      return null;
    }
  }, [action]);
  const decodedContractCall = useMemo(() => {
    if (action?.kind !== "contract_call" || !action.calldata_hex) return null;
    if (targetNetwork?.kind === "evm") {
      return { kind: "evm" as const, decoded: decodeEvmCalldata(action.calldata_hex) };
    }
    return {
      kind: "frc20" as const,
      decoded: decodeFrc20Calldata(action.calldata_hex, {
        chainId: action.chain_id,
        contractAddress: action.target,
      }),
    };
  }, [action, targetNetwork?.kind]);
  const contractDisclosure =
    decodedContractCall?.kind === "frc20" ? decodedContractCall.decoded?.disclosure : undefined;
  const contractDisclosureKey = contractDisclosure
    ? `${contractDisclosure.rationaleUrl}|${contractDisclosure.rationaleHashHex}|${contractDisclosure.malformed ? "1" : "0"}`
    : "";
  const [rationaleLoading, setRationaleLoading] = useState(false);
  const [rationaleResult, setRationaleResult] = useState<RationaleVerificationResult | null>(null);
  const [rationaleRefreshTick, setRationaleRefreshTick] = useState(0);
  useEffect(() => {
    setRationaleResult(null);
    if (!contractDisclosure) {
      setRationaleLoading(false);
      return;
    }
    let cancelled = false;
    setRationaleLoading(true);
    void verifyGithubRationaleDisclosure(contractDisclosure)
      .then((res) => {
        if (!cancelled) setRationaleResult(res);
      })
      .finally(() => {
        if (!cancelled) setRationaleLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [contractDisclosureKey, rationaleRefreshTick]);
  const rationaleBlocked = Boolean(
    contractDisclosure && (rationaleLoading || !rationaleResult || !rationaleResult.ok)
  );
  const tag40WebhookCheck = useMemo(() => {
    if (action?.kind !== "request_tag40") return null;
    const raw =
      typeof action.payload?.webhook_url === "string"
        ? action.payload.webhook_url.trim()
        : "";
    if (!raw) return null;
    return validateTag40WebhookUrlClient(raw);
  }, [action]);
  const knownActionTarget = useMemo(() => {
    if (!action?.target) return null;
    return getKnownFortitudeContract(action.target, action.chain_id);
  }, [action?.target, action?.chain_id]);
  const sendTokenAddress = useMemo(() => {
    if (action?.kind !== "send") return "";
    return typeof action.payload?.token_address === "string"
      ? action.payload.token_address.trim()
      : "";
  }, [action]);
  const resolvedOwnSendAccount = useMemo(() => {
    if (action?.kind !== "send" || !action.target) return null;
    const res = resolveRequestedAccount(derivedAccounts, action.target);
    return res.ok ? res.account : null;
  }, [action?.kind, action?.target, derivedAccounts]);
  const [resolvedOwnSendDest, setResolvedOwnSendDest] = useState<string | null>(null);
  useEffect(() => {
    setResolvedOwnSendDest(null);
    if (!unlocked || action?.kind !== "send" || !resolvedOwnSendAccount || !targetNetwork) return;
    let cancelled = false;
    if (targetNetwork.kind === "evm") {
      if (resolvedOwnSendAccount.evmAddress) {
        setResolvedOwnSendDest(resolvedOwnSendAccount.evmAddress);
      }
      return;
    }
    if (!resolvedOwnSendAccount.fortitude) return;
    if (sendTokenAddress && isValidFortAddress(sendTokenAddress)) {
      void getFortShieldedContractTag40(
        resolvedOwnSendAccount.fortitude,
        sendTokenAddress.toLowerCase(),
        action.chain_id
      )
        .then((d) => {
          if (!cancelled) setResolvedOwnSendDest(d.tag40);
        })
        .catch(() => {});
    } else {
      void getFortShieldedAddressString(resolvedOwnSendAccount.fortitude)
        .then((s3) => {
          if (!cancelled) setResolvedOwnSendDest(s3);
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [unlocked, action?.kind, action?.chain_id, resolvedOwnSendAccount, targetNetwork, sendTokenAddress]);

  // Re-audit HIGH fix: live on-chain `decimals()` & `symbol()` verification for MCP ERC-20/FRC-20 sends
  useEffect(() => {
    setLiveSendTokenMeta(null);
    setLiveSendTokenMetaErr(null);
    setLiveSendTokenMetaLoading(false);
    if (!unlocked || action?.kind !== "send" || !sendTokenAddress || !targetNetwork) return;
    let cancelled = false;
    setLiveSendTokenMetaLoading(true);
    void (async () => {
      try {
        if (targetNetwork.kind === "evm" && !isValidEvmAddress(sendTokenAddress)) {
          throw new Error(`Invalid ERC-20 token contract address: ${sendTokenAddress}`);
        }
        if (targetNetwork.kind === "fortitude" && !isValidFortAddress(sendTokenAddress)) {
          throw new Error(`Invalid FRC-20 token contract address: ${sendTokenAddress}`);
        }
        const meta = await verifyMcpTokenSendMetadata({
          network: targetNetwork,
          tokenAddress: targetNetwork.kind === "fortitude" ? sendTokenAddress.toLowerCase() : sendTokenAddress,
          claimedDecimals: action.payload?.decimals,
          claimedSymbol: action.symbol,
        });
        if (!cancelled) setLiveSendTokenMeta(meta);
      } catch (e: any) {
        if (!cancelled) {
          setLiveSendTokenMetaErr(
            e?.message || "Failed to verify live on-chain token decimals() and symbol()."
          );
        }
      } finally {
        if (!cancelled) setLiveSendTokenMetaLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [unlocked, action?.kind, action?.symbol, action?.payload?.decimals, sendTokenAddress, targetNetwork]);

  // H2 / P1-5: pre-sign EVM fee preview for MCP `send` before Passkey confirmation
  useEffect(() => {
    setEvmFeePreview(null);
    setEvmFeeErr(null);
    setEvmRevertAck(false);
    if (
      !unlocked ||
      !action ||
      action.kind !== "send" ||
      !targetNetwork ||
      targetNetwork.kind !== "evm" ||
      !activeAccount?.evmAddress
    ) {
      return;
    }
    if (sendTokenAddress && (!liveSendTokenMeta || liveSendTokenMetaErr)) {
      return;
    }
    let resolvedRecip = resolvedOwnSendDest || (action.target || "").trim();
    if (!isValidEvmAddress(resolvedRecip)) {
      const ownRes = resolveRequestedAccount(derivedAccounts, resolvedRecip);
      if (ownRes.ok && ownRes.account.evmAddress) {
        resolvedRecip = ownRes.account.evmAddress;
      } else {
        return;
      }
    }
    const decimals = sendTokenAddress ? liveSendTokenMeta!.decimals : 18;
    let amountWei: bigint;
    try {
      amountWei = parseTokenAmount(action.amount || "0", decimals);
      if (amountWei <= 0n) return;
    } catch {
      return;
    }
    let cancelled = false;
    setEvmFeeLoading(true);
    void (async () => {
      try {
        const isErc20 = Boolean(sendTokenAddress);
        const txTo = (isErc20 ? sendTokenAddress : resolvedRecip) as `0x${string}`;
        const txValue = isErc20 ? 0n : amountWei;
        const txData = isErc20
          ? encodeErc20Transfer(resolvedRecip as `0x${string}`, amountWei)
          : undefined;
        const [params, prices] = await Promise.all([
          getEvmTxParams(
            targetNetwork,
            activeAccount.evmAddress!,
            { to: txTo, value: txValue, ...(txData ? { data: txData } : {}) },
            {
              txType: isErc20 ? "erc20_transfer" : "native_transfer",
              transferValueWei: isErc20 ? undefined : amountWei,
              throwOnCapExceeded: false,
              allowRevertFallback: true,
            }
          ),
          targetNetwork.llamaPriceKey
            ? fetchSpotUsdPrices([targetNetwork.llamaPriceKey]).catch(() => ({} as Record<string, number>))
            : Promise.resolve({} as Record<string, number>),
        ]);
        if (!cancelled) {
          setEvmFeePreview(params);
          setEvmNativeUsdPrice(
            targetNetwork.llamaPriceKey ? prices[targetNetwork.llamaPriceKey] : undefined
          );
        }
      } catch (e: any) {
        if (!cancelled) setEvmFeeErr(e?.message || "Failed to estimate EVM network fee.");
      } finally {
        if (!cancelled) setEvmFeeLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [
    unlocked,
    action,
    targetNetwork,
    activeAccount?.evmAddress,
    sendTokenAddress,
    liveSendTokenMeta,
    liveSendTokenMetaErr,
    resolvedOwnSendDest,
    derivedAccounts,
    evmFeeRefreshTick,
  ]);

  if (!unlocked) {
    return <>{children}</>;
  }

  const explorerTxUrl =
    txHash && targetNetwork
      ? targetNetwork.kind === "fortitude"
        ? `${targetNetwork.explorerUrl}/tx/${txHash.replace(/^0x/i, "")}`
        : `${targetNetwork.explorerUrl}/tx/${txHash}`
      : null;

  const isCompleted = Boolean(
    txHash ||
      (action?.kind === "scoped_permit" && signedPermit) ||
      derivedTags ||
      tag40Result ||
      claimResult ||
      balanceResult ||
      (txHashesResult && txHashesResult.length > 0)
  );
  const permitNormalized =
    action?.kind === "scoped_permit" && parsedScopedPermit?.ok ? parsedScopedPermit.value : null;
  const shieldedNormalized =
    action?.kind === "shielded_action" && parsedShieldedAction?.ok
      ? parsedShieldedAction.value
      : null;
  const invalidCanonicalIntent = Boolean(
    (action?.kind === "scoped_permit" && parsedScopedPermit && !parsedScopedPermit.ok) ||
      (action?.kind === "shielded_action" && parsedShieldedAction && !parsedShieldedAction.ok)
  );
  const scopedTagsList: string[] =
    action?.kind === "scoped_tags" && Array.isArray(action.payload?.contract_addresses)
      ? action.payload.contract_addresses
      : [];
  const callTagSlots: Array<{ byte_offset: number; contract_address: string }> =
    action?.kind === "contract_call" && Array.isArray(action.payload?.scoped_tag_slots)
      ? action.payload.scoped_tag_slots
      : [];
  const callDerivedSlots: Array<any> =
    action?.kind === "contract_call" && Array.isArray(action.payload?.derived_slots)
      ? action.payload.derived_slots
      : [];
  const callPayoutSlots: Array<any> =
    action?.kind === "contract_call" && Array.isArray(action.payload?.payout_slots)
      ? action.payload.payout_slots
      : [];
  const permitCbPreview = permitNormalized?.callbackDataHex
    ? decodePermitCallbackPreview(permitNormalized.callbackDataHex, verifiedPermitSpenderName)
    : null;

  const formatDisplayValue = (v: unknown): string => {
    if (typeof v === "object" && v !== null) {
      try {
        return JSON.stringify(v);
      } catch {
        return String(v);
      }
    }
    return String(v);
  };

  const formatBaseUnitsPreview = (raw?: string, sym?: string): string => {
    if (!raw) return "0";
    try {
      const bi = BigInt(raw);
      return `${formatTokenBalance(bi, 18, 6)} ${sym || ""} (${raw} raw)`.trim();
    } catch {
      return `${raw} ${sym || ""}`.trim();
    }
  };

  return (
    <div className="hp-shell">
      <SubRouteHeader onLock={onLock} showOpenWallet />

      <main className="hp-main">
        <div className="hp-wallet-card ph-no-capture" data-pii="true" style={{ padding: 22 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.05rem" }}>
              {action?.kind === "shielded_action" || action?.kind === "scoped_permit" ? (
                <Shield size={18} color="#9340ff" />
              ) : (
                <Send size={18} color="#9340ff" />
              )}
              {action?.kind === "scoped_permit"
                ? "Authorize Scoped Permit"
                : action?.kind === "shielded_action"
                  ? "Authorize Shielded Action"
                  : action?.kind === "request_tag40"
                    ? "Approve Contract Tag40 Request"
                    : action?.kind === "scoped_tags"
                      ? "Share Scoped Contract Tags"
                      : action?.kind === "claim_commitment"
                        ? "Derive Claim Commitment"
                        : action?.kind === "shielded_balance"
                          ? "Share Shielded Balances"
                          : "Authorize Transaction"}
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
            <div className="hp-muted" style={{ padding: "28px 0", textAlign: "center" }}>
              Loading staged transaction...
            </div>
          ) : !action ? (
            <div className="hp-muted" style={{ padding: "20px 0", textAlign: "center" }}>
              Action not found or expired.
            </div>
          ) : isCompleted ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert success">
                <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                <strong>
                  {txHash
                    ? "Transaction Confirmed & Broadcast!"
                    : tag40Result
                      ? tag40Result.webhook_delivered
                        ? "Contract Tag40 Approved & Relayed to Webhook!"
                        : "Contract Tag40 Approved & Shared!"
                      : claimResult
                        ? "Wallet Claim Commitment Derived!"
                        : balanceResult
                          ? "Consented Shielded Balances Shared!"
                          : derivedTags
                            ? "Scoped Contract Tags Shared!"
                            : "FRC-2634 Scoped Permit Signed Locally!"}
                </strong>
                {tag40Result && (
                  <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 4 }}>
                    <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all" }}>
                      Tag40: {String(tag40Result.tag40 || "")}
                    </div>
                    {tag40Result.webhook_delivered && (
                      <div style={{ fontSize: "0.73rem" }}>
                        Webhook delivered via Honeypot relay (HTTP {String(tag40Result.webhook_status ?? 200)}).
                      </div>
                    )}
                  </div>
                )}
                {claimResult && (
                  <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 4 }}>
                    <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                      Commitment: 0x{String(claimResult.claim_commitment_hex)}
                    </div>
                    <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                      Nonce: 0x{String(claimResult.claim_nonce_hex)}
                    </div>
                  </div>
                )}
                {balanceResult && (
                  <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 4 }}>
                    {balanceResult.length === 0 ? (
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                        No balances consented (empty list returned).
                      </div>
                    ) : (
                      balanceResult.map((b, i) => (
                        <div key={i} className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                          {b.kind}
                          {b.contract_address ? ` (${b.contract_address.slice(0, 12)}…)` : ""}:{" "}
                          {b.sufficient !== undefined
                            ? `sufficient=${String(b.sufficient)}`
                            : `bal=${b.balance_base_units}, maxSpendable=${b.max_spendable_base_units}`}
                        </div>
                      ))
                    )}
                  </div>
                )}
                {txHashesResult && txHashesResult.length > 1 && (
                  <div style={{ marginTop: 6, display: "flex", flexDirection: "column", gap: 3 }}>
                    {txHashesResult.map((h, i) => (
                      <div key={i} className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                        Step {i + 1} Tx: {h}
                      </div>
                    ))}
                  </div>
                )}
                {derivedTags && (
                  <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 4 }}>
                    {Object.entries(derivedTags).map(([addr, tag]) => (
                      <div key={addr} className="hp-mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                        {addr} → {tag}
                      </div>
                    ))}
                  </div>
                )}
                {txHash && (
                  <div className="hp-mono" style={{ marginTop: 6, fontSize: "0.75rem", wordBreak: "break-all" }}>
                    Tx: {txHash}
                  </div>
                )}
                {signedPermit && (
                  <div className="hp-mono" style={{ marginTop: 6, fontSize: "0.73rem", wordBreak: "break-all" }}>
                    Nullifier: 0x{signedPermit.permit_nf_hex?.slice(0, 24)}…
                  </div>
                )}
              </div>
              {tag40Result?.tag40 && (
                <button
                  type="button"
                  className="hp-btn-secondary"
                  onClick={() => {
                    void navigator.clipboard.writeText(String(tag40Result.tag40));
                    setCopiedTag40Backup(true);
                    setTimeout(() => setCopiedTag40Backup(false), 1800);
                  }}
                >
                  {copiedTag40Backup ? <Check size={14} /> : <Copy size={14} />}
                  {copiedTag40Backup ? "Copied ft1… Tag40!" : "Copy ft1… Tag40 (Backup)"}
                </button>
              )}
              {signedPermit && !txHash && (
                <button
                  type="button"
                  className="hp-btn-secondary"
                  onClick={() => {
                    void navigator.clipboard.writeText(JSON.stringify(signedPermit, null, 2));
                    setCopiedPermit(true);
                    setTimeout(() => setCopiedPermit(false), 2000);
                  }}
                >
                  <Copy size={14} />
                  {copiedPermit ? "Copied Signed Permit JSON" : "Copy Signed Permit JSON"}
                </button>
              )}
              {explorerTxUrl && (
                <a
                  className="hp-btn-primary"
                  href={explorerTxUrl}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Transaction on Explorer <ExternalLink size={14} />
                </a>
              )}
              {(action.kind === "contract_call" ||
                action.kind === "scoped_permit" ||
                action.kind === "shielded_action") &&
                targetNetwork?.kind === "fortitude" && (
                  <a
                    className="hp-btn-secondary"
                    href={`${targetNetwork.explorerUrl}/contract/${action.target}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "none" }}
                  >
                    View Contract on Fortscan <ExternalLink size={14} />
                  </a>
                )}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ fontWeight: 700, fontSize: "0.95rem" }}>{action.label}</div>
                {action.description && (
                  <div className="hp-muted" style={{ fontSize: "0.81rem" }}>{action.description}</div>
                )}
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Network</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {targetNetwork ? `${targetNetwork.name} (${action.chain_id})` : `Chain ${action.chain_id}`}
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Action</span>
                  <span className="hp-badge purple">
                    {action.kind === "send"
                      ? sendTokenAddress
                        ? targetNetwork?.kind === "fortitude"
                          ? "FRC-20 Transfer"
                          : "ERC-20 Transfer"
                        : "Transfer"
                      : action.kind === "scoped_permit"
                        ? "FRC-2634 Scoped Permit"
                        : action.kind === "shielded_action"
                          ? `Shielded L2 · ${shieldedNormalized?.actionType ?? "invalid"}`
                          : action.kind === "request_tag40"
                            ? "Contract Tag40 (ft1…)"
                            : action.kind === "scoped_tags"
                              ? `Scoped Tag40s (${scopedTagsList.length})`
                              : action.kind === "claim_commitment"
                                ? "Wallet Claim Commitment"
                                : action.kind === "shielded_balance"
                                  ? "Shielded Balance Read"
                                  : "Contract Call"}
                  </span>
                </div>

                {action.kind === "scoped_permit" && parsedScopedPermit && !parsedScopedPermit.ok && (
                  <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.75rem" }}>
                    <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                    <strong>Rejected Scoped Permit:</strong> {parsedScopedPermit.error}
                  </div>
                )}

                {action.kind === "scoped_permit" && permitNormalized && (
                  <>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Max Authorized</span>
                      <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                        {formatBaseUnitsPreview(permitNormalized.maxAmount.toString(), action.symbol)}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Transfer Amount</span>
                      <span className="hp-mono" style={{ fontSize: "0.78rem" }}>
                        {formatBaseUnitsPreview(permitNormalized.amount.toString(), action.symbol)}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Expires</span>
                      <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                        {permitNormalized.expiryMs
                          ? new Date(permitNormalized.expiryMs).toLocaleString()
                          : "default (+30 min)"}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Execution Mode</span>
                      <span className="hp-badge green">
                        {permitNormalized.submit ? "Prove & Submit On-Chain" : "Sign Permit Only"}
                      </span>
                    </div>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Token Contract</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {permitNormalized.tokenAddress}
                      </div>
                    </div>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Bound Spender Contract</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {permitNormalized.spenderAddress}
                      </div>
                    </div>
                    {permitCbPreview && (
                      <div
                        style={{
                          padding: "7px 9px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.08)",
                          border: "1px solid rgba(147, 64, 255, 0.25)",
                          fontSize: "0.73rem",
                        }}
                      >
                        <div style={{ fontWeight: 700, marginBottom: 3 }}>
                          Decoded Bound Callback ({permitCbPreview.byteLength}B)
                        </div>
                        <div>{permitCbPreview.summary}</div>
                        {permitCbPreview.heuristicWarning && (
                          <div style={{ color: "#f59e0b", marginTop: 4, fontSize: "0.7rem" }}>
                            <AlertTriangle size={11} style={{ display: "inline", marginRight: 4 }} />
                            {permitCbPreview.heuristicWarning}
                          </div>
                        )}
                        {permitCbPreview.beneficiaryTagHex && (
                          <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                            Beneficiary: 0x{permitCbPreview.beneficiaryTagHex}
                          </div>
                        )}
                        {permitCbPreview.tokenOutTagHex && (
                          <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                            Token Out: 0x{permitCbPreview.tokenOutTagHex}
                          </div>
                        )}
                        {permitCbPreview.recipientTagHex && (
                          <div className="hp-mono" style={{ marginTop: 2, wordBreak: "break-all" }}>
                            Recipient: 0x{permitCbPreview.recipientTagHex}
                          </div>
                        )}
                        {permitCbPreview.amountOutMin !== undefined && (
                          <div className="hp-mono" style={{ marginTop: 2 }}>
                            Min Output: {permitCbPreview.amountOutMin}
                            {permitCbPreview.deadlineMs
                              ? ` · Deadline: ${new Date(permitCbPreview.deadlineMs).toLocaleString()}`
                              : ""}
                          </div>
                        )}
                        <div
                          className="hp-mono"
                          style={{
                            marginTop: 5,
                            fontSize: "0.66rem",
                            maxHeight: 72,
                            overflowY: "auto",
                            wordBreak: "break-all",
                            opacity: 0.8,
                          }}
                        >
                          Raw Callback: {permitCbPreview.rawHexPreview}
                        </div>
                      </div>
                    )}
                    {permitNormalized.derivedSlots && permitNormalized.derivedSlots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.07)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Permit Callback Claim / Derived Slots ({permitNormalized.derivedSlots.length})
                        </div>
                        {(permitNormalized.derivedSlots as any[]).map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}:{" "}
                            {s.claim
                              ? `claim("${s.claim.claim_label}") @ ${s.claim.contract_address}`
                              : `scopedTag(${s.scoped_tag_contract})`}
                          </div>
                        ))}
                      </div>
                    )}
                    {permitNormalized.payoutSlots && permitNormalized.payoutSlots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(16, 185, 129, 0.1)",
                          border: "1px solid rgba(16, 185, 129, 0.3)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Permit Callback Sealed FORT Payout Slots ({permitNormalized.payoutSlots.length})
                        </div>
                        {(permitNormalized.payoutSlots as any[]).map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}: {formatBaseUnitsPreview(String(s.amount_base_units), "FORT")} → sealed to your wallet
                          </div>
                        ))}
                      </div>
                    )}
                    {permitNormalized.operationHashHex && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Bound Operation Hash</div>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                          0x{permitNormalized.operationHashHex}
                        </div>
                      </div>
                    )}
                    <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.75rem" }}>
                      <strong>Public FRC-20 Notice:</strong> FRC-20 balances and swap amounts are
                      public on-chain. Your wallet&apos;s per-contract scoped identity remains
                      unlinkable across contracts, and this single-use STARK permit expires
                      automatically.
                    </div>
                  </>
                )}

                {action.kind === "shielded_action" && parsedShieldedAction && !parsedShieldedAction.ok && (
                  <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.75rem" }}>
                    <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                    <strong>Rejected Shielded Action:</strong> {parsedShieldedAction.error}
                  </div>
                )}

                {action.kind === "shielded_action" && shieldedNormalized && (() => {
                  const act = shieldedNormalized;
                  const fullEntries: Array<[string, string]> =
                    act.actionType === "verified_l2_call"
                      ? [
                          ...Object.entries(act.args ?? {}).map(([k, v]): [string, string] => [
                            `arg.${k}`,
                            formatDisplayValue(v),
                          ]),
                          ...Object.entries(act.publicU128s ?? {}).map(([k, v]): [string, string] => [
                            k,
                            formatDisplayValue(v),
                          ]),
                          ...Object.entries(act.publicU64s ?? {}).map(([k, v]): [string, string] => [
                            k,
                            formatDisplayValue(v),
                          ]),
                          ...Object.entries(act.publicBytes32 ?? {}).map(([k, v]): [string, string] => [
                            k,
                            formatDisplayValue(v),
                          ]),
                        ]
                      : [];
                  return (
                    <>
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Target Verified Contract</div>
                        <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                          {act.contractAddress}
                        </div>
                      </div>
                      {act.amount !== null && (
                        <div className="hp-row">
                          <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Amount</span>
                          <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                            {formatBaseUnitsPreview(act.amount.toString(), action.symbol)}
                          </span>
                        </div>
                      )}
                      {(act.actionType === "frc34_transfer" ||
                        (act.actionType === "frc34_mint" && act.recipient)) && (
                        <div>
                          <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Shielded Recipient</div>
                          <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                            {act.recipient}
                          </div>
                        </div>
                      )}
                      {act.actionType === "fortswap_vault_withdraw" && (
                        <div>
                          <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Asset Contract</div>
                          <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                            {act.asset}
                          </div>
                        </div>
                      )}
                      {act.actionType === "frc34_deposit_to_escrow" && (
                        <>
                          <div>
                            <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Escrow Target Contract</div>
                            <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                              {act.targetContract}
                            </div>
                          </div>
                          <div>
                            <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Deposit Commitment</div>
                            <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                              0x{act.depositCommitmentHex}
                            </div>
                          </div>
                        </>
                      )}
                      {(act.actionType === "frc34_claim_from_escrow" ||
                        act.actionType === "fortswap_claim_to_vault_note" ||
                        act.actionType === "fortswap_redeem_claim") &&
                        act.claimLabel && (
                          <div className="hp-row">
                            <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Claim Label</span>
                            <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                              {act.claimLabel}
                            </span>
                          </div>
                        )}
                      {act.attachedValue > 0n && (
                        <div className="hp-row">
                          <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Attached FORT Value</span>
                          <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                            {formatBaseUnitsPreview(act.attachedValue.toString(), "FORT")}
                          </span>
                        </div>
                      )}
                      {act.actionType === "fortswap_vault_withdraw" && act.recipientOrClaimHex && (
                        <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                          <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                          <strong>External Recipient Override (`recipient_or_claim_hex`):</strong>{" "}
                          Withdrawn funds will NOT go to your default wallet tag/claim! They will be
                          sent to:
                          <div className="hp-mono" style={{ marginTop: 4, fontSize: "0.7rem", wordBreak: "break-all" }}>
                            0x{act.recipientOrClaimHex}
                          </div>
                        </div>
                      )}
                      {act.calldata && (
                        <div>
                          <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Calldata Prefix (Full)</div>
                          <div
                            className="hp-mono"
                            style={{
                              fontSize: "0.68rem",
                              wordBreak: "break-all",
                              maxHeight: 96,
                              overflowY: "auto",
                              padding: "4px 6px",
                              borderRadius: 5,
                              background: "rgba(0,0,0,0.18)",
                              marginTop: 2,
                            }}
                          >
                            {act.calldata}
                          </div>
                        </div>
                      )}
                      {act.actionType === "verified_l2_call" && (
                        <>
                          <div className="hp-row">
                            <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Circuit Function</span>
                            <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                              {act.functionName}
                            </span>
                          </div>
                          <div className="hp-row">
                            <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Caller Identity</span>
                            <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                              {act.scoped ? "Scoped contract tag" : "Ephemeral (unscoped)"}
                            </span>
                          </div>
                          {fullEntries.length > 0 && (
                            <div
                              style={{
                                padding: "6px 8px",
                                borderRadius: 6,
                                background: "rgba(147, 64, 255, 0.06)",
                                fontSize: "0.71rem",
                                maxHeight: 170,
                                overflowY: "auto",
                                display: "flex",
                                flexDirection: "column",
                                gap: 4,
                              }}
                            >
                              <div style={{ fontWeight: 700 }}>
                                Full Call &amp; Public Circuit Inputs ({fullEntries.length})
                              </div>
                              {fullEntries.map(([k, v]) => (
                                <div key={k} className="hp-mono" style={{ wordBreak: "break-all" }}>
                                  <strong>{k}</strong>: {v}
                                </div>
                              ))}
                            </div>
                          )}
                          {act.spendAuthorityReasons.length > 0 && (
                            <div className="hp-alert warn" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                              <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                              <strong>Contract-Scoped Secret Derivation Notice:</strong> This circuit
                              uses isolated per-contract derivations ({act.spendAuthorityReasons.join("; ")}).
                              Your global shielded spend key is NEVER exposed to generic L2 circuits.
                            </div>
                          )}
                        </>
                      )}
                      <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.75rem" }}>
                        <ShieldCheck size={13} style={{ display: "inline", marginRight: 5 }} />
                        Honeypot fetches the verified L2 circuit from Fortscan, independently checks
                        the live on-chain <code>code_hash</code> &amp; contract-bound <code>FTL2ST02</code>,
                        and proves locally in WASM RAM. Your <code>spend_sk</code> and note secrets never leave Honeypot.
                      </div>
                    </>
                  );
                })()}

                {action.kind === "claim_commitment" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Target Contract (Vault / FRC-34)</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {String(action.payload?.contract_address || action.target)}
                      </div>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Claim Label</span>
                      <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                        {String(action.payload?.claim_label || "")}
                      </span>
                    </div>
                    <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                      Only the public commitment &amp; nonce are returned. Your claim secret stays
                      inside Honeypot RAM and the claim is saved in your encrypted vault.
                    </div>
                  </div>
                )}

                {action.kind === "shielded_balance" && parsedBalanceAction && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      Select ONLY the shielded balances to disclose (mode:{" "}
                      <code>{parsedBalanceAction.mode}</code>). All items default to{" "}
                      <strong>off</strong>. Zero note IDs are returned.
                    </div>
                    {parsedBalanceAction.requests.map((item, idx) => {
                      const k = shieldedBalanceConsentKey(item);
                      return (
                        <label
                          key={`${k}-${idx}`}
                          style={{
                            display: "flex",
                            alignItems: "flex-start",
                            gap: 8,
                            cursor: "pointer",
                            padding: "6px 8px",
                            borderRadius: 6,
                            background: "rgba(147, 64, 255, 0.06)",
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={Boolean(consentedBalanceKeys[k])}
                            onChange={(e) =>
                              setConsentedBalanceKeys((prev) => ({
                                ...prev,
                                [k]: e.target.checked,
                              }))
                            }
                            style={{ accentColor: "#9340ff", marginTop: 2 }}
                          />
                          <div style={{ flex: 1 }}>
                            <div style={{ fontWeight: 700, fontSize: "0.75rem" }}>
                              {item.kind === "native_fort"
                                ? "Native Shielded FORT"
                                : item.kind === "fortswap_vault"
                                  ? "FortSwap Vault Notes"
                                  : "Private FRC-34 Token"}
                            </div>
                            {item.contract_address && (
                              <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                                Contract: {item.contract_address}
                              </div>
                            )}
                            {item.asset && (
                              <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                                Asset: {item.asset}
                              </div>
                            )}
                          </div>
                        </label>
                      );
                    })}
                  </div>
                )}

                {action.kind === "request_tag40" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    <div>
                      <div className="hp-row" style={{ marginBottom: 3 }}>
                        <span className="hp-muted" style={{ fontSize: "0.74rem" }}>Target Contract</span>
                        {knownActionTarget ? (
                          <span className="hp-badge green">
                            <ShieldCheck size={11} /> {knownActionTarget.badge}
                          </span>
                        ) : (
                          <span className="hp-badge">Custom Contract</span>
                        )}
                      </div>
                      {knownActionTarget && (
                        <div style={{ fontWeight: 600, fontSize: "0.8rem", marginBottom: 2 }}>
                          {knownActionTarget.name}
                        </div>
                      )}
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all" }}>
                        {action.target}
                      </div>
                    </div>

                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem", marginBottom: 3 }}>
                        Derived <code>ft1…</code> Tag40 Preview ({activeAccount?.label || "active account"})
                      </div>
                      <div
                        className="hp-mono"
                        style={{
                          fontSize: "0.74rem",
                          wordBreak: "break-all",
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.06)",
                          color: tag40PreviewErr ? "#f87171" : "var(--addr-text)",
                        }}
                      >
                        {tag40Preview?.tag40 || tag40PreviewErr || "Deriving ft1… tag40 in local WASM…"}
                      </div>
                      {tag40Preview && (
                        <button
                          type="button"
                          className="hp-btn-secondary"
                          style={{ marginTop: 6, padding: "5px 10px", fontSize: "0.74rem" }}
                          onClick={() => {
                            void navigator.clipboard.writeText(tag40Preview.tag40);
                            setCopiedTag40Backup(true);
                            setTimeout(() => setCopiedTag40Backup(false), 1800);
                          }}
                        >
                          {copiedTag40Backup ? <Check size={13} /> : <Copy size={13} />}
                          {copiedTag40Backup ? "Copied ft1… Tag40!" : "Copy ft1… Tag40 Preview"}
                        </button>
                      )}
                    </div>

                    {tag40WebhookCheck && !tag40WebhookCheck.ok && (
                      <div className="hp-alert error" style={{ marginBottom: 0, fontSize: "0.74rem" }}>
                        <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                        <strong>Invalid Webhook Destination:</strong> {tag40WebhookCheck.error}
                      </div>
                    )}

                    {tag40WebhookCheck && tag40WebhookCheck.ok && (
                      <div
                        style={{
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: "rgba(147, 64, 255, 0.06)",
                          border: "1px solid rgba(147, 64, 255, 0.25)",
                          fontSize: "0.74rem",
                          display: "flex",
                          flexDirection: "column",
                          gap: 5,
                        }}
                      >
                        <div className="hp-row">
                          <span style={{ fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 5 }}>
                            <Globe size={13} /> Server-Side Webhook Destination
                          </span>
                          <span className="hp-mono" style={{ fontWeight: 700 }}>
                            {tag40WebhookCheck.host}
                          </span>
                        </div>
                        <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                          {tag40WebhookCheck.url}
                        </div>
                        <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                          Delivered server-side via Honeypot (<code>POST /api/tag40/deliver</code>) —
                          never directly from your browser.
                        </div>
                        {tag40WebhookCheck.isThirdParty && (
                          <div className="hp-alert warn" style={{ margin: 0, fontSize: "0.72rem" }}>
                            <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                            <strong>Third-Party Webhook Host:</strong>{" "}
                            <code>{tag40WebhookCheck.host}</code> is outside <code>grexie.com</code>.
                          </div>
                        )}
                        {typeof action.payload?.user_data === "string" && (
                          <div>
                            <div className="hp-muted" style={{ fontSize: "0.71rem", marginBottom: 2 }}>
                              Supplied <code>user_data</code> (echoed to webhook):
                            </div>
                            <pre
                              className="hp-mono"
                              style={{
                                margin: 0,
                                padding: "5px 7px",
                                borderRadius: 5,
                                background: "rgba(0,0,0,0.16)",
                                fontSize: "0.69rem",
                                whiteSpace: "pre-wrap",
                                wordBreak: "break-all",
                                maxHeight: 96,
                                overflowY: "auto",
                              }}
                            >
                              {action.payload.user_data}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}

                    <div className="hp-alert" style={{ marginTop: 2, marginBottom: 0, fontSize: "0.74rem" }}>
                      <ShieldCheck size={13} style={{ display: "inline", marginRight: 5 }} />
                      This <code>tag40</code> is scoped exclusively to this contract and Chain{" "}
                      {action.chain_id}. It cannot spend funds or link your identity across other contracts.
                    </div>
                  </div>
                )}

                {action.kind === "scoped_tags" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      Select which contracts may have your per-contract scoped <code>ft1…</code>{" "}
                      <code>tag40</code> derived and shared back to the requesting agent:
                    </div>
                    {scopedTagsList.map((addr) => {
                      const known = getKnownFortitudeContract(addr, action.chain_id);
                      return (
                        <label
                          key={addr}
                          style={{
                            display: "flex",
                            alignItems: "flex-start",
                            gap: 8,
                            cursor: "pointer",
                            padding: "5px 7px",
                            borderRadius: 6,
                            background: "rgba(147, 64, 255, 0.06)",
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={consentedTagContracts[addr] !== false}
                            onChange={(e) =>
                              setConsentedTagContracts((prev) => ({
                                ...prev,
                                [addr]: e.target.checked,
                              }))
                            }
                            style={{ accentColor: "#9340ff", marginTop: 2 }}
                          />
                          <div style={{ flex: 1 }}>
                            {known && (
                              <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 2 }}>
                                <strong style={{ fontSize: "0.73rem" }}>{known.name}</strong>
                                <span className="hp-badge green" style={{ fontSize: "0.66rem", padding: "1px 6px" }}>
                                  {known.badge}
                                </span>
                              </div>
                            )}
                            <span className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                              {addr}
                            </span>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                )}

                {(action.kind === "send" || action.kind === "contract_call") && (
                  <>
                    {callTagSlots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.07)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Wallet-Substituted Scoped Tag Slots ({callTagSlots.length})
                        </div>
                        {callTagSlots.map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}: $wallet.scopedTag({s.contract_address})
                          </div>
                        ))}
                      </div>
                    )}
                    {callDerivedSlots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.07)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Wallet-Derived Claim Slots ({callDerivedSlots.length})
                        </div>
                        {callDerivedSlots.map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}:{" "}
                            {s.claim
                              ? `claim("${s.claim.claim_label}") @ ${s.claim.contract_address}`
                              : `scopedTag(${s.scoped_tag_contract})`}
                          </div>
                        ))}
                      </div>
                    )}
                    {callPayoutSlots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(16, 185, 129, 0.1)",
                          border: "1px solid rgba(16, 185, 129, 0.3)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Wallet-Sealed Native FORT Payout Slots ({callPayoutSlots.length})
                        </div>
                        {callPayoutSlots.map((s, idx) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}: {formatBaseUnitsPreview(String(s.amount_base_units), "FORT")} &rarr; sealed to your wallet
                          </div>
                        ))}
                      </div>
                    )}
                    {action.amount && (
                      <div className="hp-row">
                        <span className="hp-muted" style={{ fontSize: "0.78rem" }}>
                          {action.kind === "contract_call" ? "Attached FORT Value (Disclosed)" : "Amount"}
                        </span>
                        <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                          {action.kind === "contract_call"
                            ? formatBaseUnitsPreview(action.amount, "FORT")
                            : sendTokenAddress
                              ? `${action.amount} ${liveSendTokenMeta?.symbol || action.symbol || (targetNetwork?.kind === "fortitude" ? "FRC-20" : "ERC-20")} (${targetNetwork?.kind === "fortitude" ? "FRC-20" : "ERC-20"})`.trim()
                              : `${action.amount} ${targetNetwork?.symbol || action.symbol || ""} (Native)`.trim()}
                        </span>
                      </div>
                    )}
                    {action.kind === "send" && sendTokenAddress && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div>
                          <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                            Token Contract ({targetNetwork?.kind === "fortitude" ? "FRC-20" : "ERC-20"})
                          </div>
                          <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                            {sendTokenAddress}
                          </div>
                        </div>
                        {liveSendTokenMetaLoading && (
                          <div className="hp-muted" style={{ fontSize: "0.72rem" }}>
                            Verifying live on-chain decimals() &amp; symbol()...
                          </div>
                        )}
                        {liveSendTokenMetaErr && (
                          <div className="hp-alert error" style={{ margin: 0, fontSize: "0.73rem" }}>
                            <strong>Token Verification Blocked:</strong> {liveSendTokenMetaErr}
                          </div>
                        )}
                        {liveSendTokenMeta && (() => {
                          let rawUnits = "";
                          try {
                            rawUnits = parseTokenAmount(
                              action.amount || "0",
                              liveSendTokenMeta.decimals
                            ).toString();
                          } catch {}
                          return (
                            <div
                              style={{
                                padding: "6px 8px",
                                borderRadius: 6,
                                background: "rgba(16, 185, 129, 0.08)",
                                border: "1px solid rgba(16, 185, 129, 0.3)",
                                fontSize: "0.72rem",
                                display: "flex",
                                flexDirection: "column",
                                gap: 2,
                              }}
                            >
                              <div>
                                <strong>Verified On-Chain Token:</strong>{" "}
                                <span className="hp-mono">
                                  {liveSendTokenMeta.symbol} ({liveSendTokenMeta.decimals} decimals)
                                </span>
                              </div>
                              {rawUnits && (
                                <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                                  Exact Base Units: {rawUnits} raw
                                </div>
                              )}
                              {liveSendTokenMeta.symbolMismatchWarning && (
                                <div style={{ color: "#f59e0b", marginTop: 2 }}>
                                  <strong>Warning:</strong> {liveSendTokenMeta.symbolMismatchWarning}
                                </div>
                              )}
                            </div>
                          );
                        })()}
                      </div>
                    )}
                    {action.kind === "send" && targetNetwork?.kind === "evm" && (
                      <div
                        style={{
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: "var(--bg-surface-soft)",
                          border: "1px solid var(--border)",
                          fontSize: "0.74rem",
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                        }}
                      >
                        <div className="hp-row">
                          <strong>Pre-Sign Network Fee ({targetNetwork.shortName})</strong>
                          <button
                            type="button"
                            style={{
                              background: "none",
                              border: "none",
                              color: "var(--honey-bright)",
                              fontSize: "0.71rem",
                              cursor: "pointer",
                              fontWeight: 600,
                            }}
                            onClick={() => setEvmFeeRefreshTick((n) => n + 1)}
                            disabled={evmFeeLoading}
                          >
                            {evmFeeLoading ? "Estimating…" : "Refresh"}
                          </button>
                        </div>
                        {evmFeeErr && <div style={{ color: "#f87171" }}>{evmFeeErr}</div>}
                        {evmFeePreview && (() => {
                          const fmtUsd = (wei: bigint) => {
                            if (!evmNativeUsdPrice || evmNativeUsdPrice <= 0) return "";
                            const usd = (Number(wei) / 1e18) * evmNativeUsdPrice;
                            return usd < 0.01 && wei > 0n ? " (<$0.01)" : ` (~$${usd.toFixed(2)})`;
                          };
                          return (
                            <>
                              <div className="hp-row hp-muted">
                                <span>Estimated Fee</span>
                                <span className="hp-mono">
                                  {formatNativeWei(evmFeePreview.estimatedFeeWei, targetNetwork.symbol)}
                                  {fmtUsd(evmFeePreview.estimatedFeeWei)}
                                </span>
                              </div>
                              <div className="hp-row">
                                <span className="hp-muted">Max Fee</span>
                                <span className="hp-mono" style={{ fontWeight: 700 }}>
                                  {formatNativeWei(evmFeePreview.maxFeeWei, targetNetwork.symbol)}
                                  {fmtUsd(evmFeePreview.maxFeeWei)}
                                </span>
                              </div>
                              <div className="hp-row hp-muted">
                                <span>Gas Limit / Max Fee Rate</span>
                                <span className="hp-mono">
                                  {evmFeePreview.gas.toLocaleString()} · {formatGwei(evmFeePreview.maxFeePerGas)}
                                </span>
                              </div>
                              {evmFeePreview.l1DataFeeNote && (
                                <div className="hp-muted" style={{ fontSize: "0.69rem" }}>
                                  {evmFeePreview.l1DataFeeNote}
                                </div>
                              )}
                              {evmFeePreview.feeCheck.warnings.map((w, idx) => (
                                <div key={idx} className="hp-alert" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                                  {w}
                                </div>
                              ))}
                              {evmFeePreview.simulationReverted && (
                                <div className="hp-alert error" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                                  <div>
                                    <strong>Simulation Reverted:</strong>{" "}
                                    {evmFeePreview.revertReason || "eth_estimateGas reverted."}
                                  </div>
                                  <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 4, cursor: "pointer" }}>
                                    <input
                                      type="checkbox"
                                      checked={evmRevertAck}
                                      onChange={(e) => setEvmRevertAck(e.target.checked)}
                                    />
                                    I understand the dry-run reverted and want to send anyway
                                  </label>
                                </div>
                              )}
                              {!evmFeePreview.feeCheck.ok && (
                                <div className="hp-alert error" style={{ margin: "3px 0 0", fontSize: "0.71rem" }}>
                                  <strong>Blocked by EVM Fee Policy:</strong>{" "}
                                  {evmFeePreview.feeCheck.violations.join(" ")}
                                </div>
                              )}
                            </>
                          );
                        })()}
                      </div>
                    )}
                    {action.kind === "contract_call" && decodedContractCall?.decoded && (
                      <div
                        className={`hp-alert ${
                          (decodedContractCall.kind === "frc20" &&
                            (decodedContractCall.decoded.isHighRisk ||
                              decodedContractCall.decoded.isUnlimited)) ||
                          (decodedContractCall.kind === "evm" && decodedContractCall.decoded.isHighRisk)
                            ? "error"
                            : ""
                        }`}
                        style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}
                      >
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.criticalBanner && (
                            <div
                              style={{
                                marginBottom: 6,
                                padding: "7px 9px",
                                borderRadius: 6,
                                border: "2px solid #ef4444",
                                background: "rgba(239, 68, 68, 0.18)",
                                color: "#fca5a5",
                                fontWeight: 700,
                                fontSize: "0.74rem",
                              }}
                            >
                              <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                              {decodedContractCall.decoded.criticalBanner}
                            </div>
                          )}
                        <div>
                          <strong>Decoded Call:</strong> {decodedContractCall.decoded.action}
                        </div>
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.summary && (
                            <div style={{ marginTop: 2 }}>{decodedContractCall.decoded.summary}</div>
                          )}
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.fromTag40 && (
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              From Tag40: {decodedContractCall.decoded.fromTag40}
                            </div>
                          )}
                        {decodedContractCall.kind === "frc20" &&
                          (decodedContractCall.decoded.tag40 ? (
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              Tag40: {decodedContractCall.decoded.tag40}
                            </div>
                          ) : decodedContractCall.decoded.tagHex ? (
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              Tag: 0x{decodedContractCall.decoded.tagHex}
                            </div>
                          ) : null)}
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.targetAddress && (
                            <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                              Target Address: {decodedContractCall.decoded.targetAddress}
                            </div>
                          )}
                        {decodedContractCall.kind === "evm" && decodedContractCall.decoded.target && (
                          <div className="hp-mono" style={{ wordBreak: "break-all" }}>
                            Target: {decodedContractCall.decoded.target}
                          </div>
                        )}
                        {decodedContractCall.decoded.rawAmount !== undefined && (
                          <div className="hp-mono">
                            Raw Amount:{" "}
                            {decodedContractCall.kind === "frc20" && decodedContractCall.decoded.isUnlimited
                              ? "UNLIMITED (MAX_UINT)"
                              : decodedContractCall.decoded.rawAmount.toString()}
                          </div>
                        )}
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.disclosure && (
                            <RationaleVerificationCard
                              disclosure={decodedContractCall.decoded.disclosure}
                              loading={rationaleLoading}
                              result={rationaleResult}
                              onRetry={() => setRationaleRefreshTick((n) => n + 1)}
                            />
                          )}
                        {decodedContractCall.kind === "frc20" &&
                          decodedContractCall.decoded.riskMessage && (
                            <div style={{ marginTop: 3 }}>
                              {decodedContractCall.decoded.riskMessage}
                            </div>
                          )}
                        {decodedContractCall.kind === "frc20" &&
                          !decodedContractCall.decoded.riskMessage &&
                          decodedContractCall.decoded.isUnlimited && (
                            <div style={{ marginTop: 3 }}>
                              <strong>HIGH RISK:</strong> Grants unlimited token spending allowance!
                            </div>
                          )}
                        {decodedContractCall.kind === "evm" && decodedContractCall.decoded.riskMessage && (
                          <div style={{ marginTop: 3 }}>{decodedContractCall.decoded.riskMessage}</div>
                        )}
                      </div>
                    )}
                    {action.kind === "contract_call" && callSimResult.status !== "idle" && (
                      <div
                        className={`hp-alert ${callSimResult.status === "error" ? "error" : ""}`}
                        style={{ marginTop: 4, marginBottom: 0, fontSize: "0.73rem" }}
                      >
                        {callSimResult.status === "running"
                          ? "Running dry-run contract simulation..."
                          : callSimResult.message}
                        {callSimResult.status === "error" && (
                          <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={simFailAck}
                              onChange={(e) => setSimFailAck(e.target.checked)}
                            />
                            <span>I understand the dry-run failed and want to force execution anyway</span>
                          </label>
                        )}
                      </div>
                    )}
                    <div>
                      <div className="hp-row" style={{ marginBottom: 2 }}>
                        <span className="hp-muted" style={{ fontSize: "0.74rem" }}>
                          {action.kind === "send" ? "Recipient" : "Target Contract"}
                        </span>
                        {action.kind === "contract_call" && knownActionTarget && (
                          <span className="hp-badge green" style={{ fontSize: "0.66rem", padding: "1px 6px" }}>
                            {knownActionTarget.name}
                          </span>
                        )}
                        {action.kind === "send" && resolvedOwnSendAccount && (
                          <span className="hp-badge green" style={{ fontSize: "0.66rem", padding: "1px 6px" }}>
                            Own Account: {resolvedOwnSendAccount.label}
                          </span>
                        )}
                      </div>
                      <div className="hp-mono" style={{ fontSize: "0.74rem", wordBreak: "break-all", marginTop: 2 }}>
                        {resolvedOwnSendDest || action.target}
                      </div>
                      {action.kind === "send" &&
                        resolvedOwnSendDest &&
                        resolvedOwnSendDest.toLowerCase() !== (action.target || "").trim().toLowerCase() && (
                          <div className="hp-muted" style={{ fontSize: "0.69rem", marginTop: 3 }}>
                            Auto-resolved from {action.target} ({sendTokenAddress ? "contract-bound ft1… tag40" : targetNetwork?.kind === "fortitude" ? "shielded forts3:… address" : "EVM 0x… address"})
                          </div>
                        )}
                    </div>
                    {action.sponsored && (
                      <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                        <strong>Unsupported Sponsored MCP Call:</strong> Gas sponsorship requires a
                        verified Fortitude sponsor URL via WalletConnect; MCP action links cannot
                        execute sponsored calls.
                      </div>
                    )}
                    {action.calldata_hex && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                          FIP-4 Calldata ({Math.floor(action.calldata_hex.replace(/^0x/i, "").length / 2)} bytes — Full)
                        </div>
                        <div
                          className="hp-mono"
                          style={{
                            fontSize: "0.69rem",
                            wordBreak: "break-all",
                            marginTop: 2,
                            maxHeight: 120,
                            overflowY: "auto",
                            padding: "5px 7px",
                            borderRadius: 5,
                            background: "rgba(0,0,0,0.18)",
                          }}
                        >
                          0x{action.calldata_hex.replace(/^0x/i, "")}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>

              <details className="hp-card-box">
                <summary className="hp-label" style={{ cursor: "pointer", marginBottom: 6 }}>
                  Raw JSON Action Payload ({action.kind})
                </summary>
                <pre
                  className="hp-mono"
                  style={{
                    margin: 0,
                    fontSize: "0.71rem",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-all",
                    maxHeight: 200,
                    overflowY: "auto",
                  }}
                >
                  {JSON.stringify(action, null, 2)}
                </pre>
              </details>

              <div>
                <label className="hp-label">
                  {mcpRequestedAccountRef
                    ? "Signing Honeypot Account (Selected by MCP)"
                    : "Signing Honeypot Account"}
                </label>
                {mcpRequestedAccountRef ? (
                  mcpAccountMismatchErr ? (
                    <div className="hp-alert error" style={{ marginBottom: 0 }}>
                      <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                      {mcpAccountMismatchErr}
                    </div>
                  ) : activeAccount ? (
                    <div
                      className="hp-card-box"
                      style={{
                        marginBottom: 0,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        fontSize: "0.8rem",
                      }}
                    >
                      <span className="hp-mono" style={{ fontWeight: 600 }}>
                        {formatAccountOptionLabel(
                          activeAccount,
                          globalActiveAccount?.id,
                          targetNetwork?.kind === "fortitude" ? "fortitude" : "evm"
                        )}
                      </span>
                      <span className="hp-badge" style={{ flexShrink: 0 }}>
                        Pinned by MCP
                      </span>
                    </div>
                  ) : null
                ) : (
                  <>
                    <select
                      className="hp-select"
                      aria-label="Select signing Honeypot account"
                      value={activeAccount?.id || ""}
                      onChange={(e) => setSelectedAccountId(e.target.value)}
                      disabled={busy}
                    >
                      {derivedAccounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {formatAccountOptionLabel(
                            a,
                            globalActiveAccount?.id,
                            targetNetwork?.kind === "fortitude" ? "fortitude" : "evm"
                          )}
                        </option>
                      ))}
                    </select>
                    {activeAccount && globalActiveAccount && activeAccount.id !== globalActiveAccount.id && (
                      <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 4 }}>
                        Signing with <strong>{activeAccount.label}</strong> for this action only — your active Honeypot account ({globalActiveAccount.label}) stays unchanged.
                      </div>
                    )}
                  </>
                )}
              </div>

              <button
                className="hp-btn-primary"
                disabled={
                  busy ||
                  !targetNetwork ||
                  !activeAccount ||
                  Boolean(mcpAccountMismatchErr) ||
                  invalidCanonicalIntent ||
                  Boolean(
                    action.kind === "request_tag40" &&
                      (!tag40Preview ||
                        Boolean(tag40PreviewErr) ||
                        Boolean(tag40WebhookCheck && !tag40WebhookCheck.ok))
                  ) ||
                  Boolean(action.kind === "contract_call" && action.sponsored) ||
                  Boolean(action.kind === "contract_call" && rationaleBlocked) ||
                  Boolean(action.kind === "contract_call" && callSimResult.status === "error" && !simFailAck) ||
                  Boolean(
                    action.kind === "send" &&
                      sendTokenAddress &&
                      (liveSendTokenMetaLoading || !liveSendTokenMeta || Boolean(liveSendTokenMetaErr))
                  ) ||
                  Boolean(
                    targetNetwork?.kind === "evm" &&
                      (action.kind !== "send" ||
                        evmFeeLoading ||
                        !evmFeePreview ||
                        !evmFeePreview.feeCheck.ok ||
                        (evmFeePreview.simulationReverted && !evmRevertAck))
                  )
                }
                onClick={() => void handleExecute()}
              >
                <Fingerprint size={16} />
                {busy
                  ? busyLabel
                  : action.kind === "request_tag40"
                    ? tag40WebhookCheck?.ok
                      ? "Confirm with Passkey & Send to Webhook"
                      : "Confirm with Passkey & Share Tag40"
                    : action.kind === "scoped_tags"
                      ? "Confirm with Passkey & Share Consented Tag40s"
                      : action.kind === "claim_commitment"
                        ? "Confirm with Passkey & Derive Claim Commitment"
                        : action.kind === "shielded_balance"
                          ? "Confirm with Passkey & Share Selected Balances"
                          : action.kind === "scoped_permit"
                      ? permitNormalized?.submit !== false
                        ? "Confirm with Passkey, Prove & Submit"
                        : "Confirm with Passkey & Sign Permit"
                      : action.kind === "shielded_action"
                        ? "Confirm with Passkey, Prove & Submit"
                        : "Confirm with Passkey & Execute"}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
