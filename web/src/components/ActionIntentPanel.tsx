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
  buildFrc34ShieldedTransferEnvelope,
} from "../services/frc34";
import {
  buildFrc2634ScopedPermit,
  buildVerifiedGenericL2CallEnvelope,
  decodePermitCallbackPreview,
  type SignedFrc2634ScopedPermit,
} from "../services/l2Prover";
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
} from "../services/rpc";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface StagedActionIntent {
  action_id: string;
  kind: "send" | "contract_call" | "scoped_permit" | "shielded_action" | "scoped_tags";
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
}

export interface ActionIntentPanelProps {
  unlocked: boolean;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  allNetworks: NetworkConfig[];
  onSelectAccount: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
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
  activeAccount,
  derivedAccounts,
  allNetworks,
  onSelectAccount,
  onAuthorizeAction,
  onLock,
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
  const [consentedTagContracts, setConsentedTagContracts] = useState<Record<string, boolean>>({});
  const [copiedPermit, setCopiedPermit] = useState(false);

  useEffect(() => {
    let active = true;
    if (!actionId || !/^act_[0-9a-fA-F]{16,48}$/.test(actionId)) {
      setError("Invalid or missing Honeypot action ID (?id=act_...).");
      setLoading(false);
      return;
    }
    (async () => {
      try {
        const res = await fetch(`/api/mcp/action/${encodeURIComponent(actionId)}`, {
          headers: { accept: "application/json" },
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
        if (data.status === "completed" && data.tx_hash) setTxHash(data.tx_hash);
        if (data.status === "completed" && data.permit_artifact) {
          setSignedPermit(data.permit_artifact as SignedFrc2634ScopedPermit);
        }
        if (data.status === "completed" && data.contract_tags) {
          setDerivedTags(data.contract_tags as Record<string, string>);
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
  }, [actionId]);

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
      let hash = "";
      let permitResult: SignedFrc2634ScopedPermit | null = null;
      let verifierIdHex: string | undefined;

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
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ contract_tags: tagsOut }),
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
        const [{ notes, commitments }, status, finality] = await Promise.all([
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
            commitments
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
            callbackDataHex: p.callback_data_hex ? String(p.callback_data_hex) : undefined,
            operationHashHex: p.operation_hash_hex ? String(p.operation_hash_hex) : undefined,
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
              commitments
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
          const fee = fortShieldedCallFee(gasLimit);
          const selected = selectFortNotesForSpend(notes, attached + fee);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments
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
              claimLabel: sp.claim_label ?? sp.claimLabel,
              claimSecretHex: sp.claim_secret_hex ?? sp.claimSecretHex,
              claimNonceHex: String(sp.claim_nonce_hex ?? sp.claimNonceHex),
              amount: BigInt(String(sp.amount_base_units)),
              l1Spends: spends,
              l1AnchorRoot: anchorRoot,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
              gasLimit,
            });
            env = built.envelope;
            verifierIdHex = built.verifierIdHex;
          } else if (actionType === "verified_l2_call") {
            const built = await buildVerifiedGenericL2CallEnvelope({
              network: targetNetwork,
              account: activeAccount.fortitude,
              params: {
                contractAddress,
                functionName: String(sp.function_name),
                calldataPrefixHex: String(sp.calldata_prefix_hex),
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
              },
              l1Spends: spends,
              l1AnchorRoot: anchorRoot,
              chainId: identity.chainId,
              genesisHash: identity.genesisHash,
            });
            env = built.envelope;
            verifierIdHex = built.verifierIdHex;
          } else {
            throw new Error(`Unsupported shielded action_type: ${actionType}`);
          }
          setBusyLabel("Broadcasting Shielded L2 Transaction...");
          const res = await submitFortitudeTx(targetNetwork, env);
          hash = res.tx_hash;
        } else {
          setBusyLabel("Proving Scoped Contract Call...");
          const gasLimit = action.gas_limit || 5_000_000;
          const attached = action.amount ? BigInt(action.amount) : 0n;
          const fee = fortShieldedCallFee(gasLimit);
          const selected = selectFortNotesForSpend(notes, attached + fee);
          const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
            targetNetwork,
            selected,
            finality,
            commitments
          );
          const payload = new Uint8Array(hexToBytes(action.calldata_hex || ""));
          const tagSlots: Array<{ byte_offset: number; contract_address: string }> = Array.isArray(
            action.payload?.scoped_tag_slots
          )
            ? action.payload.scoped_tag_slots
            : [];
          for (const slot of tagSlots) {
            const off = Number(slot.byte_offset);
            if (!Number.isInteger(off) || off < 4 || off + 32 > payload.length) {
              throw new Error(`Invalid scoped_tag_slots byte_offset ${slot.byte_offset}`);
            }
            const derived = await getFortShieldedContractTag(
              activeAccount.fortitude,
              slot.contract_address
            );
            payload.set(derived, off);
          }
          const tx = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: action.target,
            payload,
            attachedValue: attached,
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
      const completeBody: Record<string, any> = {};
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
        headers: { "content-type": "application/json" },
        body: JSON.stringify(completeBody),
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
    txHash || (action?.kind === "scoped_permit" && signedPermit) || derivedTags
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
                    : derivedTags
                      ? "Scoped Contract Tags Shared!"
                      : "FRC-2634 Scoped Permit Signed Locally!"}
                </strong>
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
                        {Object.values(
                          (shieldedPayload.params.private_digests ?? {}) as Record<string, string>
                        ).some((v) => typeof v === "string" && v.includes("$wallet.spendSk")) && (
                          <div className="hp-alert error" style={{ marginTop: 4, marginBottom: 0, fontSize: "0.74rem" }}>
                            <AlertTriangle size={13} style={{ display: "inline", marginRight: 5 }} />
                            <strong>Spend-Key Authority Proof:</strong> This generic circuit uses your
                            wallet&apos;s <code>spendSk</code> privately. Raw <code>spendSk</code> is
                            strictly blocked from public inputs, but only approve contracts you trust.
                          </div>
                        )}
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
                    {action.amount && (
                      <div className="hp-row">
                        <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Amount</span>
                        <span className="hp-mono" style={{ fontWeight: 700 }}>
                          {action.amount} {action.symbol || targetNetwork?.symbol || ""}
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
                    {action.calldata_hex && (
                      <div>
                        <div className="hp-muted" style={{ fontSize: "0.74rem" }}>FIP-4 Calldata</div>
                        <div className="hp-mono" style={{ fontSize: "0.71rem", wordBreak: "break-all", marginTop: 2 }}>
                          0x{action.calldata_hex.slice(0, 128)}
                          {action.calldata_hex.length > 128 ? "…" : ""}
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
                disabled={busy || !targetNetwork}
                onClick={() => void handleExecute()}
              >
                <Fingerprint size={16} />
                {busy
                  ? busyLabel
                  : action.kind === "scoped_tags"
                    ? "Confirm with Passkey & Share Consented Tags"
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
