import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Copy,
  ExternalLink,
  Fingerprint,
  Lock,
  Send,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { formatTokenBalance, parseTokenAmount, signEvmTransaction } from "../crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedTransfer,
  ensureFortZkReady,
  fortShieldedCallFee,
  FORT_SHIELDED_TRANSFER_FEE,
  getFortShieldedContractTag,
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
  extractCrossContractTagTargets,
  inspectL2RequestForSpendAuthority,
  type SignedFrc2634ScopedPermit,
} from "../services/l2Prover";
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
import type { NetworkConfig } from "../services/networks";
import {
  broadcastEvmRawTx,
  fetchFortConsistentMerklePaths,
  getEvmTxParams,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  selectFortNotesForSpend,
  submitFortitudeTx,
  waitForFortitudeTxReceipt,
} from "../services/rpc";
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
  payload?: Record<string, any>;
  status: string;
  tx_hash?: string;
  tx_url?: string;
  permit_artifact?: Record<string, any>;
  contract_tags?: Record<string, string>;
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
  onSelectAccount: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  onSaveClaims?: (claims: SavedClaimEntry[]) => Promise<void>;
  onPersistPendingExit?: (entry: PendingVaultExitEntry) => Promise<void>;
  onMarkClaimRedeemed?: (claimCommitmentHex: string, txHash: string) => Promise<void>;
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
  activeAccount,
  derivedAccounts,
  allNetworks,
  onSelectAccount,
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
  const [action, setAction] = useState<StagedActionIntent | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState("Signing & Broadcasting...");
  const [error, setError] = useState<string | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);
  const [signedPermit, setSignedPermit] = useState<SignedFrc2634ScopedPermit | null>(null);
  const [derivedTags, setDerivedTags] = useState<Record<string, string> | null>(null);
  const [claimResult, setClaimResult] = useState<Record<string, any> | null>(null);
  const [balanceResult, setBalanceResult] = useState<ShieldedBalanceResponseItem[] | null>(null);
  const [txHashesResult, setTxHashesResult] = useState<string[] | null>(null);
  const [consentedTagContracts, setConsentedTagContracts] = useState<Record<string, boolean>>({});
  const [consentedBalanceKeys, setConsentedBalanceKeys] = useState<Record<string, boolean>>({});
  const [globalSpendSkConfirmed, setGlobalSpendSkConfirmed] = useState(false);
  const [consentedCrossTags, setConsentedCrossTags] = useState<Record<string, boolean>>({});
  const [copiedPermit, setCopiedPermit] = useState(false);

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
        setGlobalSpendSkConfirmed(false);
        if (data.kind === "shielded_action" && data.payload?.action_type === "verified_l2_call") {
          const cross = extractCrossContractTagTargets(
            data.payload?.params || {},
            String(data.payload?.contract_address || data.target || "")
          );
          const initCross: Record<string, boolean> = {};
          for (const c of cross) initCross[c] = false;
          setConsentedCrossTags(initCross);
        }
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

  const targetNetwork = useMemo(() => {
    if (!action) return null;
    return (
      allNetworks.find((n) => n.chainId === action.chain_id && !n.isComingSoon) ??
      allNetworks.find((n) => n.chainId === action.chain_id) ??
      null
    );
  }, [allNetworks, action]);

  const handleExecute = async () => {
    if (!action || !activeAccount || !targetNetwork) return;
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
        setBusyLabel("Deriving Wallet Claim Commitment in RAM...");
        const computed = await computeWalletClaimCommitment({
          network: targetNetwork,
          account: activeAccount.fortitude,
          contractAddress,
          claimLabel,
          origin: mcpOrigin,
          claimNonceHex: p.claim_nonce_hex ? String(p.claim_nonce_hex) : undefined,
        });
        await onSaveClaims?.([
          {
            id: `claim_${targetNetwork.chainId}_${computed.claimCommitmentHex.slice(0, 16)}`,
            chainId: targetNetwork.chainId,
            accountId: activeAccount.id,
            contractAddress,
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
        setBusyLabel("Deriving Scoped Contract Tags in RAM...");
        await ensureFortZkReady();
        const tagsOut: Record<string, string> = {};
        for (const addr of consented) {
          const tagBytes = await getFortShieldedContractTag(activeAccount.fortitude, addr);
          tagsOut[addr] = `0x${bytesToHex(tagBytes)}`;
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
          setBusyLabel("Proving Shielded Transfer...");
          const amountWei = parseTokenAmount(action.amount || "0", 18);
          if (amountWei <= 0n) throw new Error("Transfer amount must be > 0.");
          const totalNeeded = amountWei + FORT_SHIELDED_TRANSFER_FEE;
          const selected = selectFortNotesForSpend(notes, totalNeeded);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments,
            commitmentsByEpoch
          );
          const tx = buildFortShieldedTransfer({
            account: activeAccount.fortitude,
            spends,
            recipientStr: action.target,
            amount: amountWei,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          const res = await submitFortitudeTx(targetNetwork, tx);
          hash = res.tx_hash;
        } else if (action.kind === "scoped_permit") {
          const p = action.payload || {};
          const tokenAddress = String(p.token_address || action.target);
          const spenderAddress = String(p.spender_address || "");
          const maxAmount = BigInt(String(p.max_amount_base_units || "0"));
          const exactAmount = BigInt(String(p.amount_base_units || p.max_amount_base_units || "0"));
          const expiryMs = Number(p.expiry_ms || Date.now() + 1_800_000);
          const autoSubmit = p.auto_submit !== false;

          // R4-6: Patch derived_slots / payout_slots / scoped_tag_slots into callback_data_hex BEFORE proving!
          let effectiveCallbackHex = p.callback_data_hex ? String(p.callback_data_hex) : undefined;
          const hasPermitSlots =
            (Array.isArray(p.derived_slots) && p.derived_slots.length > 0) ||
            (Array.isArray(p.payout_slots) && p.payout_slots.length > 0) ||
            (Array.isArray(p.scoped_tag_slots) && p.scoped_tag_slots.length > 0);
          if (hasPermitSlots) {
            if (!effectiveCallbackHex) {
              throw new Error("Permit slots require callback_data_hex.");
            }
            const rawCbBytes = hexToBytes(effectiveCallbackHex);
            const checkedSlots = validateSlotSpecsForBytes(
              rawCbBytes,
              p.derived_slots,
              p.payout_slots,
              p.scoped_tag_slots,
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
            operationHashHex: hasPermitSlots
              ? undefined
              : p.operation_hash_hex
                ? String(p.operation_hash_hex)
                : undefined,
          });
          permitResult = permit;
          verifierIdHex = permit.verifier_id_hex;

          if (autoSubmit) {
            setBusyLabel("Submitting Atomic Scoped Permit On-Chain...");
            const gasLimit = action.gas_limit || 6_000_000;
            const fee = fortShieldedCallFee(gasLimit);
            const selected = selectFortNotesForSpend(notes, fee);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              selected,
              finality,
              commitments,
              commitmentsByEpoch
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
          const p = action.payload || {};
          const actionType = String(p.action_type || "");
          const contractAddress = String(p.contract_address || action.target);
          const sp = (p.params || {}) as Record<string, any>;
          const gasLimit = action.gas_limit || 6_000_000;
          const attached = sp.attached_value_base_units
            ? BigInt(String(sp.attached_value_base_units))
            : 0n;

          if (actionType === "fortswap_redeem_claim") {
            const res = await executeResumableVaultRedeemClaim({
              network: targetNetwork,
              account: activeAccount.fortitude,
              accountId: activeAccount.id,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              vaultAddress: contractAddress,
              fromPool: String(sp.from_pool ?? sp.fromPool ?? ""),
              claimLabel: String(sp.claim_label ?? sp.claimLabel ?? ""),
              origin: mcpOrigin,
              claimNonceHex: sp.claim_nonce_hex ?? sp.claimNonceHex,
              claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
              gasLimit,
              onStatus: (m) => setBusyLabel(m),
              onPersistExit: async (entry) => {
                await onPersistPendingExit?.(entry);
              },
              onMarkClaimRedeemed: async (cc, txh) => {
                await onMarkClaimRedeemed?.(cc, txh);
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
            const selected = selectFortNotesForSpend(notes, attached + fee);
            const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
              targetNetwork,
              selected,
              finality,
              commitments,
              commitmentsByEpoch
            );

            setBusyLabel("Verifying Circuit & Proving Shielded L2 STARK...");
            let env;
            if (actionType === "frc34_transfer") {
              env = await buildFrc34ShieldedTransferEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                contractAddress,
                recipientShieldedAddress: String(sp.recipient),
                amount: BigInt(String(sp.amount_base_units)),
                l1Spends: spends,
                l1AnchorRoot: anchorRoot,
                chainId: identity.chainId,
                genesisHash: identity.genesisHash,
              });
            } else if (actionType === "frc34_mint") {
              const built = await buildFrc34MintEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                contractAddress,
                amount: sp.amount_base_units ? BigInt(String(sp.amount_base_units)) : undefined,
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
              extraCompleteFields = { amount_base_units: built.amount.toString() };
              void onAutoAddToken?.(targetNetwork, contractAddress);
            } else if (actionType === "frc34_deposit_to_escrow") {
              const built = await buildFrc34DepositToEscrowEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                tokenAddress: contractAddress,
                targetContract: String(sp.target_contract),
                depositCommitmentHex: String(sp.deposit_commitment_hex),
                amount: BigInt(String(sp.amount_base_units)),
                l1Spends: spends,
                l1AnchorRoot: anchorRoot,
                chainId: identity.chainId,
                genesisHash: identity.genesisHash,
                gasLimit,
              });
              env = built.envelope;
              verifierIdHex = built.verifierIdHex;
            } else if (actionType === "frc34_claim_from_escrow") {
              const built = await buildFrc34ClaimFromEscrowEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                tokenAddress: contractAddress,
                fromContract: String(sp.from_contract ?? sp.fromContract ?? ""),
                claimLabel: sp.claim_label ?? sp.claimLabel,
                origin: mcpOrigin,
                claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
                claimNonceHex: sp.claim_nonce_hex ?? sp.claimNonceHex,
                amount: sp.amount_base_units ? BigInt(String(sp.amount_base_units)) : undefined,
                l1Spends: spends,
                l1AnchorRoot: anchorRoot,
                chainId: identity.chainId,
                genesisHash: identity.genesisHash,
                gasLimit,
              });
              env = built.envelope;
              verifierIdHex = built.verifierIdHex;
              extraCompleteFields = { amount_base_units: built.amount.toString() };
              void onAutoAddToken?.(targetNetwork, contractAddress);
            } else if (actionType === "fortswap_claim_to_vault_note") {
              const built = await buildVaultClaimToNoteEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                vaultAddress: contractAddress,
                fromPool: String(sp.from_pool ?? sp.fromPool ?? ""),
                claimLabel: sp.claim_label ?? sp.claimLabel,
                origin: mcpOrigin,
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
              extraCompleteFields = {
                asset: built.assetAddress,
                amount_base_units: built.amount.toString(),
              };
            } else if (actionType === "fortswap_vault_withdraw") {
              const built = await buildVaultWithdrawEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                vaultAddress: contractAddress,
                assetAddress: String(sp.asset),
                amount: BigInt(String(sp.amount_base_units)),
                recipientOrClaimHex: sp.recipient_or_claim_hex ?? sp.recipientOrClaimHex,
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
                    contractAddress: String(sp.asset),
                    fromContract: contractAddress,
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
                asset: String(sp.asset),
              };
              if (
                sp.settle_to_wallet === true &&
                built.assetKind === VAULT_KIND_FRC34_ESCROW &&
                built.tokenClaim
              ) {
                setBusyLabel("Waiting for Withdraw Finality before FRC-34 Settle...");
                await waitForFortitudeTxReceipt(targetNetwork, sub1.tx_hash, 60_000, 2_000);
                setBusyLabel("Step 2/2: Proving FRC-34 shieldedClaimFromEscrow...");
                const [{ notes: n2, commitments: c2, commitmentsByEpoch: cbe2 }, fin2] = await Promise.all([
                  getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
                  getFortitudeFinalityLatest(targetNetwork),
                ]);
                const sel2 = selectFortNotesForSpend(n2, fortShieldedCallFee(gasLimit));
                const { anchorRoot: ar2, spends: sp2 } = await fetchFortConsistentMerklePaths(
                  targetNetwork,
                  sel2,
                  fin2,
                  c2,
                  cbe2
                );
                const settleBuilt = await buildVaultSettleFrc34Envelope({
                  network: targetNetwork,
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
                const sub2 = await submitFortitudeTx(targetNetwork, settleBuilt.envelope);
                extraCompleteFields.settle_tx_hash = sub2.tx_hash;
                void onAutoAddToken?.(targetNetwork, String(sp.asset));
              }
              env = null;
            } else if (actionType === "verified_l2_call") {
              const authCheck = inspectL2RequestForSpendAuthority(sp);
              if (authCheck.usesGlobalSpendSk && !globalSpendSkConfirmed) {
                throw new Error(
                  "Check the explicit Spend-Key consent box before approving generic L2 proving with raw $wallet.spendSk."
                );
              }
              const crossTargets = extractCrossContractTagTargets(sp, contractAddress);
              const allowedCross = crossTargets.filter((addr) => Boolean(consentedCrossTags[addr]));
              if (crossTargets.length > 0 && allowedCross.length !== crossTargets.length) {
                throw new Error(
                  "Explicitly approve all cross-contract $wallet.scopedTag targets before proving."
                );
              }
              const built = await buildVerifiedGenericL2CallEnvelope({
                network: targetNetwork,
                account: activeAccount.fortitude,
                params: {
                  contractAddress,
                  functionName: String(sp.function_name),
                  args: sp.args,
                  calldataPrefixHex: sp.calldata_prefix_hex ? String(sp.calldata_prefix_hex) : undefined,
                  calldataSlots: sp.calldata_slots,
                  privateDigests: sp.private_digests,
                  privateU128s: sp.private_u128s,
                  privateBools: sp.private_bools,
                  privateMerklePaths: sp.private_merkle_paths,
                  publicBytes32: sp.public_bytes32,
                  publicU128s: sp.public_u128s,
                  publicU64s: sp.public_u64s,
                  gasLimit,
                  scoped: sp.scoped !== false,
                  attachedValue: attached,
                  origin: mcpOrigin,
                  allowGlobalSpendSk: globalSpendSkConfirmed,
                  allowedScopedTagContracts: allowedCross,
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
            } else {
              throw new Error(`Unsupported shielded action_type: ${actionType}`);
            }
            if (env) {
              setBusyLabel("Broadcasting Shielded L2 Transaction...");
              const res = await submitFortitudeTx(targetNetwork, env);
              hash = res.tx_hash;
              if (actionType === "frc34_claim_from_escrow" && sp.claim_label) {
                // Best-effort mark saved claim redeemed
                const c = await computeWalletClaimCommitment({
                  network: targetNetwork,
                  account: activeAccount.fortitude,
                  contractAddress,
                  claimLabel: String(sp.claim_label),
                  origin: mcpOrigin,
                  claimNonceHex: sp.claim_nonce_hex ? String(sp.claim_nonce_hex) : undefined,
                }).catch(() => null);
                if (c) await onMarkClaimRedeemed?.(c.claimCommitmentHex, hash);
              }
            }
          }
        } else {
          if (action.sponsored) {
            throw new Error(
              "Sponsored MCP contract calls are not supported without an allowlisted sponsor_url — re-issue with sponsored: false or submit via WalletConnect with an official Fortitude sponsor."
            );
          }
          setBusyLabel("Proving Scoped Contract Call...");
          const gasLimit = action.gas_limit || 5_000_000;
          const attached = action.amount ? BigInt(action.amount) : 0n;
          const fee = fortShieldedCallFee(gasLimit);
          const selected = selectFortNotesForSpend(notes, attached + fee);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments,
            commitmentsByEpoch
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
            scopedTagSlots: checkedCallSlots.scopedTagSlots,
            derivedSlots: checkedCallSlots.derivedSlots,
            payoutSlots: checkedCallSlots.payoutSlots,
            minOffset: 4,
          });
          if (patched.savedClaimsToPersist.length > 0) {
            await onSaveClaims?.(patched.savedClaimsToPersist);
            extraCompleteFields.claims = patched.claims;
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
          const res = await submitFortitudeTx(targetNetwork, tx);
          hash = res.tx_hash;
        }
      } else {
        if (!activeAccount.evmAddress || !activeAccount.evmPrivateKeyHex) {
          throw new Error("Selected account does not have an EVM key.");
        }
        setBusyLabel("Signing & Broadcasting EVM Transaction...");
        const value = parseTokenAmount(action.amount || "0", 18);
        const params = await getEvmTxParams(targetNetwork, activeAccount.evmAddress, {
          to: action.target as `0x${string}`,
          value,
        });
        const signed = await signEvmTransaction(activeAccount.evmPrivateKeyHex, {
          chainId: targetNetwork.chainId,
          to: action.target as `0x${string}`,
          value,
          nonce: params.nonce,
          gas: params.gas,
          maxFeePerGas: params.maxFeePerGas,
          maxPriorityFeePerGas: params.maxPriorityFeePerGas,
        });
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
      claimResult ||
      balanceResult ||
      (txHashesResult && txHashesResult.length > 0)
  );
  const permitPayload = action?.kind === "scoped_permit" ? action.payload || {} : null;
  const shieldedPayload = action?.kind === "shielded_action" ? action.payload || {} : null;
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
  const parsedBalanceAction = useMemo(() => {
    if (action?.kind !== "shielded_balance") return null;
    try {
      return normalizeShieldedBalanceRequests(action.payload);
    } catch {
      return null;
    }
  }, [action]);
  const permitCbPreview = permitPayload?.callback_data_hex
    ? decodePermitCallbackPreview(String(permitPayload.callback_data_hex))
    : null;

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
        <div className="hp-wallet-card" style={{ padding: 22 }}>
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
                    : claimResult
                      ? "Wallet Claim Commitment Derived!"
                      : balanceResult
                        ? "Consented Shielded Balances Shared!"
                        : derivedTags
                          ? "Scoped Contract Tags Shared!"
                          : "FRC-2634 Scoped Permit Signed Locally!"}
                </strong>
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
                      ? "Transfer"
                      : action.kind === "scoped_permit"
                        ? "FRC-2634 Scoped Permit"
                        : action.kind === "shielded_action"
                          ? `Shielded L2 · ${String(shieldedPayload?.action_type || "")}`
                          : action.kind === "scoped_tags"
                            ? `Scoped Tags (${scopedTagsList.length})`
                            : action.kind === "claim_commitment"
                              ? "Wallet Claim Commitment"
                              : action.kind === "shielded_balance"
                                ? "Shielded Balance Read"
                                : "Contract Call"}
                  </span>
                </div>

                {action.kind === "scoped_permit" && permitPayload && (
                  <>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Max Authorized</span>
                      <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                        {formatBaseUnitsPreview(permitPayload.max_amount_base_units, action.symbol)}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Transfer Amount</span>
                      <span className="hp-mono" style={{ fontSize: "0.78rem" }}>
                        {formatBaseUnitsPreview(
                          permitPayload.amount_base_units || permitPayload.max_amount_base_units,
                          action.symbol
                        )}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Expires</span>
                      <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                        {new Date(Number(permitPayload.expiry_ms || 0)).toLocaleString()}
                      </span>
                    </div>
                    <div className="hp-row">
                      <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Execution Mode</span>
                      <span className="hp-badge green">
                        {permitPayload.auto_submit !== false
                          ? "Prove & Submit On-Chain"
                          : "Sign Permit Only"}
                      </span>
                    </div>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Token Contract</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {permitPayload.token_address || action.target}
                      </div>
                    </div>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Bound Spender Contract</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {permitPayload.spender_address}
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
                    {Array.isArray(permitPayload.derived_slots) && permitPayload.derived_slots.length > 0 && (
                      <div
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          background: "rgba(147, 64, 255, 0.07)",
                          fontSize: "0.72rem",
                        }}
                      >
                        <div style={{ fontWeight: 600, marginBottom: 3 }}>
                          Permit Callback Claim / Derived Slots ({permitPayload.derived_slots.length})
                        </div>
                        {permitPayload.derived_slots.map((s: any, idx: number) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}:{" "}
                            {s.claim
                              ? `claim("${s.claim.claim_label}") @ ${s.claim.contract_address}`
                              : `scopedTag(${s.scoped_tag_contract})`}
                          </div>
                        ))}
                      </div>
                    )}
                    {Array.isArray(permitPayload.payout_slots) && permitPayload.payout_slots.length > 0 && (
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
                          Permit Callback Sealed FORT Payout Slots ({permitPayload.payout_slots.length})
                        </div>
                        {permitPayload.payout_slots.map((s: any, idx: number) => (
                          <div key={idx} className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                            offset {s.byte_offset}: {formatBaseUnitsPreview(String(s.amount_base_units), "FORT")} → sealed to your wallet
                          </div>
                        ))}
                      </div>
                    )}
                    {permitPayload.operation_hash_hex && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Bound Operation Hash</div>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                          0x{permitPayload.operation_hash_hex}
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

                {action.kind === "shielded_action" && shieldedPayload && (
                  <>
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Target Verified Contract</div>
                      <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                        {shieldedPayload.contract_address || action.target}
                      </div>
                    </div>
                    {shieldedPayload.params?.amount_base_units && (
                      <div className="hp-row">
                        <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Amount</span>
                        <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                          {formatBaseUnitsPreview(
                            String(shieldedPayload.params.amount_base_units),
                            action.symbol
                          )}
                        </span>
                      </div>
                    )}
                    {shieldedPayload.params?.recipient && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Shielded Recipient</div>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                          {String(shieldedPayload.params.recipient)}
                        </div>
                      </div>
                    )}
                    {shieldedPayload.params?.asset && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Asset Contract</div>
                        <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                          {String(shieldedPayload.params.asset)}
                        </div>
                      </div>
                    )}
                    {shieldedPayload.params?.deposit_commitment_hex && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Deposit Commitment</div>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                          0x{String(shieldedPayload.params.deposit_commitment_hex).replace(/^0x/i, "")}
                        </div>
                      </div>
                    )}
                    {(shieldedPayload.params?.claim_label || shieldedPayload.params?.claimLabel) && (
                      <div className="hp-row">
                        <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Claim Label</span>
                        <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                          {String(shieldedPayload.params.claim_label ?? shieldedPayload.params.claimLabel)}
                        </span>
                      </div>
                    )}
                    {shieldedPayload.params?.attached_value_base_units &&
                      BigInt(String(shieldedPayload.params.attached_value_base_units)) > 0n && (
                        <div className="hp-row">
                          <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Attached FORT Value</span>
                          <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                            {formatBaseUnitsPreview(
                              String(shieldedPayload.params.attached_value_base_units),
                              "FORT"
                            )}
                          </span>
                        </div>
                      )}
                    {(shieldedPayload.params?.recipient_or_claim_hex ||
                      shieldedPayload.params?.recipientOrClaimHex) && (
                      <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                        <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                        <strong>External Recipient Override (`recipient_or_claim_hex`):</strong>{" "}
                        Withdrawn funds will NOT go to your default wallet tag/claim! They will be
                        sent to:
                        <div className="hp-mono" style={{ marginTop: 4, fontSize: "0.7rem", wordBreak: "break-all" }}>
                          0x{String(
                            shieldedPayload.params.recipient_or_claim_hex ??
                              shieldedPayload.params.recipientOrClaimHex
                          ).replace(/^0x/i, "")}
                        </div>
                      </div>
                    )}
                    {shieldedPayload.params?.calldata_prefix_hex && (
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
                          0x{String(shieldedPayload.params.calldata_prefix_hex).replace(/^0x/i, "")}
                        </div>
                      </div>
                    )}
                    {shieldedPayload.params?.target_contract && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Escrow Target Contract</div>
                        <div className="hp-mono" style={{ fontSize: "0.73rem", wordBreak: "break-all", marginTop: 2 }}>
                          {String(shieldedPayload.params.target_contract)}
                        </div>
                      </div>
                    )}
                    {shieldedPayload.params?.function_name && (
                      <>
                        <div className="hp-row">
                          <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Circuit Function</span>
                          <span className="hp-mono" style={{ fontWeight: 700, fontSize: "0.78rem" }}>
                            {String(shieldedPayload.params.function_name)}
                          </span>
                        </div>
                        <div className="hp-row">
                          <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Caller Identity</span>
                          <span className="hp-mono" style={{ fontSize: "0.76rem" }}>
                            {shieldedPayload.params.scoped === false
                              ? "Ephemeral (unscoped)"
                              : "Scoped contract tag"}
                          </span>
                        </div>
                        {(() => {
                          const sp = (shieldedPayload.params || {}) as Record<string, any>;
                          const authCheck = inspectL2RequestForSpendAuthority(sp);
                          const crossTargets = extractCrossContractTagTargets(
                            sp,
                            String(shieldedPayload.contract_address || action.target || "")
                          );
                          const fullEntries: Array<[string, string]> = [
                            ...Object.entries((sp.args ?? {}) as Record<string, unknown>).map(
                              ([k, v]): [string, string] => [`arg.${k}`, String(v)]
                            ),
                            ...Object.entries((sp.public_u128s ?? {}) as Record<string, unknown>).map(
                              ([k, v]): [string, string] => [k, String(v)]
                            ),
                            ...Object.entries((sp.public_u64s ?? {}) as Record<string, unknown>).map(
                              ([k, v]): [string, string] => [k, String(v)]
                            ),
                            ...Object.entries((sp.public_bytes32 ?? {}) as Record<string, unknown>).map(
                              ([k, v]): [string, string] => [k, String(v)]
                            ),
                          ];
                          return (
                            <>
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
                              {crossTargets.length > 0 && (
                                <div className="hp-alert warn" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.73rem" }}>
                                  <div style={{ fontWeight: 700, marginBottom: 4 }}>
                                    Cross-Contract Scoped Tag Disclosure ({crossTargets.length})
                                  </div>
                                  {crossTargets.map((addr) => (
                                    <label
                                      key={addr}
                                      style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 4, cursor: "pointer" }}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={Boolean(consentedCrossTags[addr])}
                                        onChange={(e) =>
                                          setConsentedCrossTags((prev) => ({
                                            ...prev,
                                            [addr]: e.target.checked,
                                          }))
                                        }
                                      />
                                      <span className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>
                                        Allow disclosing $wallet.scopedTag for {addr}
                                      </span>
                                    </label>
                                  ))}
                                </div>
                              )}
                              {authCheck.touchesSpendAuthority && (
                                <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                                  <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                                  <strong>Spend-Key / Secret Authority Warning:</strong> This circuit
                                  derives values from wallet secrets ({authCheck.reasons.join("; ")}).
                                  Derived public values become visible on-chain. Only approve contracts you trust.
                                  {authCheck.usesGlobalSpendSk && (
                                    <label
                                      style={{
                                        display: "flex",
                                        alignItems: "center",
                                        gap: 6,
                                        marginTop: 6,
                                        cursor: "pointer",
                                        fontWeight: 700,
                                      }}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={globalSpendSkConfirmed}
                                        onChange={(e) => setGlobalSpendSkConfirmed(e.target.checked)}
                                      />
                                      I explicitly consent to using my global $wallet.spendSk in this verified L2 circuit
                                    </label>
                                  )}
                                </div>
                              )}
                            </>
                          );
                        })()}
                      </>
                    )}
                    <div className="hp-alert" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.75rem" }}>
                      <ShieldCheck size={13} style={{ display: "inline", marginRight: 5 }} />
                      Honeypot fetches the verified L2 circuit from Fortscan, independently checks
                      the live on-chain <code>code_hash</code>, and proves locally in WASM RAM. Your{" "}
                      <code>spend_sk</code> and note secrets never leave Honeypot.
                    </div>
                  </>
                )}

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

                {action.kind === "scoped_tags" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      Select which contracts may have your per-contract scoped <code>tag32</code>{" "}
                      derived and shared back to the requesting agent:
                    </div>
                    {scopedTagsList.map((addr) => (
                      <label
                        key={addr}
                        style={{
                          display: "flex",
                          alignItems: "center",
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
                          style={{ accentColor: "#9340ff" }}
                        />
                        <span className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                          {addr}
                        </span>
                      </label>
                    ))}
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
                            : `${action.amount} ${action.symbol || targetNetwork?.symbol || ""}`}
                        </span>
                      </div>
                    )}
                    <div>
                      <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                        {action.kind === "send" ? "Recipient" : "Target Contract"}
                      </div>
                      <div className="hp-mono" style={{ fontSize: "0.74rem", wordBreak: "break-all", marginTop: 2 }}>
                        {action.target}
                      </div>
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

              <div>
                <label className="hp-label">Signing Honeypot Account</label>
                <select
                  className="hp-select"
                  value={activeAccount?.id || ""}
                  onChange={(e) => onSelectAccount(e.target.value)}
                  disabled={busy}
                >
                  {derivedAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label} (
                      {targetNetwork?.kind === "fortitude"
                        ? a.fortitude?.address.slice(0, 14) ?? "EVM-only"
                        : a.evmAddress?.slice(0, 14) ?? "Fortitude-only"}
                      )
                    </option>
                  ))}
                </select>
              </div>

              <button
                className="hp-btn-primary"
                disabled={busy || !targetNetwork || Boolean(action.kind === "contract_call" && action.sponsored)}
                onClick={() => void handleExecute()}
              >
                <Fingerprint size={16} />
                {busy
                  ? busyLabel
                  : action.kind === "scoped_tags"
                    ? "Confirm with Passkey & Share Consented Tags"
                    : action.kind === "claim_commitment"
                      ? "Confirm with Passkey & Derive Claim Commitment"
                      : action.kind === "shielded_balance"
                        ? "Confirm with Passkey & Share Selected Balances"
                        : action.kind === "scoped_permit"
                      ? permitPayload?.auto_submit !== false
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
