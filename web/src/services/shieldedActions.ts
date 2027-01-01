/**
 * Honeypot — Shared Shielded Action Execution Helpers (B2, B3, B5, B8)
 *
 * Centralizes:
 * - B2/B8 calldata slot patching (`scoped_tag_slots`, `derived_slots`, `payout_slots`)
 * - B5 consent-gated shielded balance evaluation (`frc34`, `fortswap_vault`, `native_fort`)
 * - B3 single-approval resumable `fortswap_redeem_claim` & `fortswap_vault_withdraw` orchestration
 */

import { CUSTODY_SEALED_ENVELOPE_BYTES, encodeCustodySealedEnvelope } from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  ensureFortZkReady,
  fortShieldedCallFee,
  getFortShieldedAddress,
  getFortShieldedContractTag,
  type FortitudeAccount,
} from "../crypto/fortitude";
import type { VaultPayload } from "../crypto/passkey";
import { syncFrc34AccountState } from "./frc34";
import {
  buildVaultClaimToNoteEnvelope,
  buildVaultSettleFrc34Envelope,
  buildVaultWithdrawEnvelope,
  syncVaultAccountState,
  VAULT_KIND_FRC34_ESCROW,
} from "./fortswapVault";
import { computeWalletClaimCommitment, namespaceClaimLabel } from "./l2Prover";
import type { NetworkConfig } from "./networks";
import {
  ensureFortNotesForSpend,
  fetchFortConsistentMerklePaths,
  getFortitudeFinalityLatest,
  getFortitudeUnspentNotes,
  submitFortitudeTx,
  waitForFortitudeTxReceipt,
} from "./rpc";
import type { FortDerivedSlotSpec, FortPayoutSlotSpec } from "./wcGuard";

export type SavedClaimEntry = NonNullable<VaultPayload["savedClaims"]>[number];
export type PendingVaultExitEntry = NonNullable<VaultPayload["pendingVaultExits"]>[number];

export interface SavedClaimBindingKey {
  contractAddress: string;
  chainId: number;
  genesisHash?: string | null;
  sessionTopic?: string | null;
  claimCommitmentHex: string;
}

/**
 * WALLET-002: Canonical 5-tuple claim binding key strictly scoping all saved-claim lookups
 * and updates to `(contract, chainId, genesisHash, sessionTopic, claimCommitment)`.
 */
export function savedClaimBindingKey(key: SavedClaimBindingKey): string {
  const contract = key.contractAddress.trim().toLowerCase();
  const chainId = Number(key.chainId) || 0;
  const genesis = (key.genesisHash ?? "").trim().replace(/^0x/i, "").toLowerCase();
  const topic = (key.sessionTopic ?? "").trim();
  const commitment = key.claimCommitmentHex.trim().replace(/^0x/i, "").toLowerCase();
  return `${contract}|${chainId}|${genesis}|${topic}|${commitment}`;
}

/**
 * WALLET-002: Strict lookup for persisted claims bound to
 * `(contract, chainId, genesisHash, sessionTopic, claimCommitment)`.
 */
export function findSavedClaimStrict(
  claims: readonly SavedClaimEntry[] | undefined,
  key: SavedClaimBindingKey
): SavedClaimEntry | undefined {
  if (!claims?.length) return undefined;
  const expected = savedClaimBindingKey(key);
  return claims.find(
    (c) =>
      savedClaimBindingKey({
        contractAddress: c.contractAddress,
        chainId: c.chainId,
        genesisHash: c.genesisHash,
        sessionTopic: c.sessionTopic,
        claimCommitmentHex: c.claimCommitmentHex,
      }) === expected
  );
}

export interface ScopedTagSlotSpec {
  byte_offset: number;
  contract_address: string;
}

export interface PatchedClaimSummary {
  contract_address: string;
  from_contract?: string;
  claim_label: string;
  claim_nonce_hex: string;
  claim_commitment_hex: string;
  domain_sep_hex: string;
}

export interface PatchedPayoutSummary {
  byte_offset: number;
  amount_base_units: string;
  note_commitment_hex: string;
}

export async function patchCalldataWithSlots(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  accountId: string;
  rawPayload: Uint8Array;
  origin?: string | null;
  /** Originating WalletConnect sessionTopic (`WALLET-002`) so two sessions spoofing `peer.url` never collide on claim slots. */
  sessionTopic?: string | null;
  /** Verified 32-byte genesisHash hex for strict claim persistence binding (`WALLET-002`). */
  genesisHash?: string | null;
  /** Default source contract/pool (`fromContract`) persisted on `derived_slots` claims when not supplied per-slot (`R5-7`: call target / permit spender). */
  defaultFromContract?: string | null;
  scopedTagSlots?: ScopedTagSlotSpec[];
  derivedSlots?: FortDerivedSlotSpec[];
  payoutSlots?: FortPayoutSlotSpec[];
  /** Minimum legal byte offset (`4` for contract calldata with 4B FIP-4 selector; `0` for permit callback_data_hex — `R4-6`). */
  minOffset?: number;
}): Promise<{
  payload: Uint8Array;
  claims: PatchedClaimSummary[];
  savedClaimsToPersist: SavedClaimEntry[];
  payouts: PatchedPayoutSummary[];
}> {
  const payload = new Uint8Array(args.rawPayload);
  const claims: PatchedClaimSummary[] = [];
  const savedClaimsToPersist: SavedClaimEntry[] = [];
  const payouts: PatchedPayoutSummary[] = [];
  const minOffset = args.minOffset ?? 4;
  const resolvedSessionTopic = args.sessionTopic?.trim() || undefined;
  const resolvedGenesisHash =
    (args.genesisHash || args.network.genesisHash || "").trim().replace(/^0x/i, "").toLowerCase() ||
    undefined;

  await ensureFortZkReady();

  if (args.scopedTagSlots?.length) {
    for (const slot of args.scopedTagSlots) {
      const off = Number(slot.byte_offset);
      if (!Number.isInteger(off) || off < minOffset || off + 32 > payload.length) {
        throw new Error(`Invalid scoped_tag_slots byte_offset ${slot.byte_offset}`);
      }
      const derived = await getFortShieldedContractTag(args.account, slot.contract_address);
      payload.set(derived, off);
    }
  }

  if (args.derivedSlots?.length) {
    for (const slot of args.derivedSlots) {
      const off = Number(slot.byte_offset);
      if (!Number.isInteger(off) || off < minOffset || off + 32 > payload.length) {
        throw new Error(`Invalid derived_slots byte_offset ${slot.byte_offset}`);
      }
      if (slot.claim) {
        const computed = await computeWalletClaimCommitment({
          network: args.network,
          account: args.account,
          contractAddress: slot.claim.contract_address,
          claimLabel: slot.claim.claim_label,
          origin: args.origin,
          sessionTopic: resolvedSessionTopic,
          claimNonceHex: slot.claim.claim_nonce_hex,
        });
        const slotFrom = slot.claim.from_contract?.trim() || "";
        const fallbackFrom = args.defaultFromContract?.trim() || "";
        const resolvedFromContract =
          (/^fort1[a-z0-9]{58}$/.test(slotFrom) ? slotFrom : "") ||
          (/^fort1[a-z0-9]{58}$/.test(fallbackFrom) ? fallbackFrom : "") ||
          undefined;
        payload.set(hexToBytes(computed.claimCommitmentHex), off);
        claims.push({
          contract_address: slot.claim.contract_address,
          ...(resolvedFromContract ? { from_contract: resolvedFromContract } : {}),
          claim_label: computed.claimLabel,
          claim_nonce_hex: computed.claimNonceHex,
          claim_commitment_hex: computed.claimCommitmentHex,
          domain_sep_hex: computed.domainSepHex,
        });
        savedClaimsToPersist.push({
          id: `claim_${args.network.chainId}_${computed.claimCommitmentHex.slice(0, 16)}`,
          chainId: args.network.chainId,
          ...(resolvedGenesisHash ? { genesisHash: resolvedGenesisHash } : {}),
          accountId: args.accountId,
          contractAddress: slot.claim.contract_address,
          ...(resolvedFromContract ? { fromContract: resolvedFromContract } : {}),
          kind: "vault",
          ...(args.origin ? { origin: args.origin } : {}),
          ...(resolvedSessionTopic ? { sessionTopic: resolvedSessionTopic } : {}),
          claimLabel: computed.claimLabel,
          scopedLabel: computed.scopedLabel,
          domainSepHex: computed.domainSepHex,
          claimNonceHex: computed.claimNonceHex,
          claimCommitmentHex: computed.claimCommitmentHex,
          createdAt: Date.now(),
        });
      } else if (slot.scoped_tag_contract) {
        const derived = await getFortShieldedContractTag(args.account, slot.scoped_tag_contract);
        payload.set(derived, off);
      }
    }
  }

  if (args.payoutSlots?.length) {
    const selfAddr = await getFortShieldedAddress(args.account);
    const te = new TextEncoder();
    for (const slot of args.payoutSlots) {
      if (slot.encoding !== "fip115_sealed") {
        throw new Error(`Unsupported payout_slots encoding: ${slot.encoding}`);
      }
      const off = Number(slot.byte_offset);
      if (
        !Number.isInteger(off) ||
        off < minOffset ||
        off + CUSTODY_SEALED_ENVELOPE_BYTES > payload.length
      ) {
        throw new Error(
          `payout_slots byte_offset ${slot.byte_offset} + ${CUSTODY_SEALED_ENVELOPE_BYTES} exceeds calldata length (${payload.length}).`
        );
      }
      const sealed = encodeCustodySealedEnvelope(
        selfAddr,
        slot.amount_base_units,
        slot.memo ? te.encode(slot.memo) : new Uint8Array()
      );
      payload.set(sealed.envelope, off);
      payouts.push({
        byte_offset: off,
        amount_base_units: slot.amount_base_units.toString(),
        note_commitment_hex: bytesToHex(sealed.noteCommitment),
      });
    }
  }

  return { payload, claims, savedClaimsToPersist, payouts };
}

export interface ShieldedBalanceRequestItem {
  kind: "frc34" | "fortswap_vault" | "native_fort";
  contract_address?: string;
  asset?: string;
  amount_base_units?: string;
}

export interface ShieldedBalanceResponseItem {
  kind: "frc34" | "fortswap_vault" | "native_fort";
  contract_address?: string;
  asset?: string;
  balance_base_units?: string;
  max_spendable_base_units?: string;
  sufficient?: boolean;
}

export function shieldedBalanceConsentKey(item: ShieldedBalanceRequestItem): string {
  if (item.kind === "native_fort") return "native_fort";
  if (item.kind === "fortswap_vault") {
    return `fortswap_vault:${(item.contract_address || "").toLowerCase()}:${(item.asset || "").toLowerCase()}`;
  }
  return `frc34:${(item.contract_address || "").toLowerCase()}`;
}

export function normalizeShieldedBalanceRequests(raw: unknown): {
  requests: ShieldedBalanceRequestItem[];
  mode: "balance" | "sufficient";
} {
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const mode = obj.mode === "sufficient" ? "sufficient" : "balance";
  const rawList = Array.isArray(obj.requests) ? obj.requests : [];
  if (rawList.length === 0 || rawList.length > 20) {
    throw new Error("fort_getShieldedBalance requires `requests` (1..=20 items).");
  }
  const requests: ShieldedBalanceRequestItem[] = [];
  for (let i = 0; i < rawList.length; i++) {
    const it = rawList[i] as Record<string, unknown>;
    if (!it || typeof it !== "object") {
      throw new Error(`requests[${i}] must be an object.`);
    }
    const kind = String(it.kind || "").trim();
    if (kind !== "frc34" && kind !== "fortswap_vault" && kind !== "native_fort") {
      throw new Error(`requests[${i}].kind must be "frc34", "fortswap_vault", or "native_fort".`);
    }
    const contractAddress =
      typeof it.contract_address === "string" ? it.contract_address.trim() : undefined;
    const asset = typeof it.asset === "string" ? it.asset.trim() : undefined;
    const amountRaw =
      it.amount_base_units !== undefined && it.amount_base_units !== null
        ? String(it.amount_base_units).trim()
        : undefined;
    if (kind === "frc34" && (!contractAddress || !/^fort1[a-z0-9]{58}$/.test(contractAddress))) {
      throw new Error(`requests[${i}] with kind="frc34" requires a valid fort1... contract_address.`);
    }
    if (kind === "fortswap_vault") {
      if (!contractAddress || !/^fort1[a-z0-9]{58}$/.test(contractAddress)) {
        throw new Error(
          `requests[${i}] with kind="fortswap_vault" requires a valid fort1... contract_address.`
        );
      }
      if (!asset || !/^fort1[a-z0-9]{58}$/.test(asset)) {
        throw new Error(`requests[${i}] with kind="fortswap_vault" requires a valid fort1... asset.`);
      }
    }
    if (mode === "sufficient") {
      if (!amountRaw || !/^\d+$/.test(amountRaw)) {
        throw new Error(`requests[${i}] requires integer amount_base_units when mode="sufficient".`);
      }
    }
    requests.push({
      kind,
      ...(contractAddress ? { contract_address: contractAddress } : {}),
      ...(asset ? { asset } : {}),
      ...(amountRaw ? { amount_base_units: amountRaw } : {}),
    });
  }
  return { requests, mode };
}

function sumTopTwo(values: bigint[]): bigint {
  if (values.length === 0) return 0n;
  const sorted = [...values].sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));
  return sorted.length >= 2 ? sorted[0] + sorted[1] : sorted[0];
}

/**
 * B5: Evaluates ONLY consented shielded balances (FRC-34, FortSwap Vault, or native FORT).
 * Never returns note commitments, nullifiers, leaf indices, or viewing keys.
 */
export async function evaluateShieldedBalances(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  requests: ShieldedBalanceRequestItem[];
  mode: "balance" | "sufficient";
  consentedKeys: Set<string>;
}): Promise<ShieldedBalanceResponseItem[]> {
  await ensureFortZkReady();
  const out: ShieldedBalanceResponseItem[] = [];
  for (const req of args.requests) {
    const key = shieldedBalanceConsentKey(req);
    if (!args.consentedKeys.has(key)) continue;

    let total = 0n;
    let maxSpendable = 0n;
    if (req.kind === "native_fort") {
      const { notes } = await getFortitudeUnspentNotes(args.network, args.account);
      const vals = notes.map((n) => n.value);
      total = vals.reduce((a, b) => a + b, 0n);
      maxSpendable = sumTopTwo(vals);
    } else if (req.kind === "frc34" && req.contract_address) {
      const st = await syncFrc34AccountState(args.network, req.contract_address, args.account);
      total = st.totalBalance;
      maxSpendable = sumTopTwo(st.ownedNotes.map((n) => n.value));
    } else if (req.kind === "fortswap_vault" && req.contract_address && req.asset) {
      const st = await syncVaultAccountState(args.network, req.contract_address, args.account);
      const matching = st.ownedNotes.filter(
        (n) => n.assetAddress.toLowerCase() === req.asset!.toLowerCase()
      );
      total = matching.reduce((a, b) => a + b.value, 0n);
      maxSpendable = sumTopTwo(matching.map((n) => n.value));
    }

    if (args.mode === "sufficient") {
      const needed = BigInt(req.amount_base_units || "0");
      out.push({
        kind: req.kind,
        ...(req.contract_address ? { contract_address: req.contract_address } : {}),
        ...(req.asset ? { asset: req.asset } : {}),
        sufficient: maxSpendable >= needed,
      });
    } else {
      out.push({
        kind: req.kind,
        ...(req.contract_address ? { contract_address: req.contract_address } : {}),
        ...(req.asset ? { asset: req.asset } : {}),
        balance_base_units: total.toString(),
        max_spendable_base_units: maxSpendable.toString(),
      });
    }
  }
  return out;
}

/**
 * B3: Single-approval, crash-resumable `fortswap_redeem_claim` runner.
 * Step 1: `ShieldedAssetVault.shieldedClaimToNote` (ephemeral caller)
 * Step 2: `ShieldedAssetVault.shieldedWithdraw` (ephemeral caller, pays FRC-20 tag or fresh FRC-34 escrow claim)
 * Step 3 (FRC-34 only): `ShieldedFRC34Token.shieldedClaimFromEscrow` (ephemeral caller)
 * Persists state after each tx so any mid-flight failure can be resumed directly from Honeypot UI.
 */
export async function executeResumableVaultRedeemClaim(args: {
  network: NetworkConfig;
  account: FortitudeAccount;
  accountId: string;
  chainId: number;
  genesisHash: string;
  vaultAddress: string;
  /** FortSwap v0.8.7 pool/router contract that opened the Vault claim (`fromPool`, `SWAP-009`). */
  fromPool?: string;
  claimLabel: string;
  origin?: string | null;
  /** Originating WalletConnect sessionTopic bound to this claim (`WALLET-002`). */
  sessionTopic?: string | null;
  /** Internal-only opt-in for redeeming pre-scoped saved claims from the encrypted vault (`WALLET-005` B2). */
  allowInternalPreScoped?: boolean;
  claimNonceHex?: string;
  claimSecretHex?: string;
  gasLimit?: number;
  existingExit?: PendingVaultExitEntry;
  onStatus?: (msg: string) => void;
  onPersistExit: (entry: PendingVaultExitEntry) => Promise<void>;
  onMarkClaimRedeemed?: (
    claimCommitmentHex: string,
    txHash: string,
    binding?: SavedClaimBindingKey
  ) => Promise<void>;
}): Promise<{
  tx_hashes: string[];
  asset: string;
  amount_base_units: string;
  claim_commitment_hex: string;
}> {
  await ensureFortZkReady();
  const gasLimit = Math.min(10_000_000, Math.max(100_000, args.gasLimit ?? 6_000_000));
  const normalizedGenesis = args.genesisHash.trim().replace(/^0x/i, "").toLowerCase();
  const effectiveSessionTopic =
    args.existingExit?.sessionTopic?.trim() || args.sessionTopic?.trim() || undefined;
  const scopedLabel =
    args.existingExit?.scopedLabel ||
    namespaceClaimLabel(args.claimLabel, args.origin, {
      allowInternalPreScoped: args.allowInternalPreScoped,
    });

  const fetchL1Spends = async (needed: bigint) => {
    const { selected, finality, commitments, commitmentsByEpoch } =
      await ensureFortNotesForSpend({
        network: args.network,
        account: args.account,
        needed,
        chainId: args.chainId,
        genesisHash: normalizedGenesis,
        onStatus: args.onStatus,
      });
    return fetchFortConsistentMerklePaths(
      args.network,
      selected,
      finality,
      commitments,
      commitmentsByEpoch
    );
  };

  let state: PendingVaultExitEntry = args.existingExit
    ? {
        ...args.existingExit,
        ...(args.fromPool && !args.existingExit.fromPool ? { fromPool: args.fromPool } : {}),
        ...(normalizedGenesis && !args.existingExit.genesisHash
          ? { genesisHash: normalizedGenesis }
          : {}),
        ...(effectiveSessionTopic && !args.existingExit.sessionTopic
          ? { sessionTopic: effectiveSessionTopic }
          : {}),
      }
    : {
        id: `exit_${args.chainId}_${Date.now().toString(36)}`,
        chainId: args.chainId,
        ...(normalizedGenesis ? { genesisHash: normalizedGenesis } : {}),
        accountId: args.accountId,
        vaultAddress: args.vaultAddress,
        ...(args.fromPool ? { fromPool: args.fromPool } : {}),
        ...(args.origin ? { origin: args.origin } : {}),
        ...(effectiveSessionTopic ? { sessionTopic: effectiveSessionTopic } : {}),
        claimLabel: args.claimLabel.trim(),
        scopedLabel,
        claimCommitmentHex: "",
        claimNonceHex: args.claimNonceHex || "",
        step: "claim_to_note",
        updatedAt: Date.now(),
      };

  const txHashes: string[] = [];
  if (state.claimToNoteTxHash) txHashes.push(state.claimToNoteTxHash);
  if (state.withdrawTxHash) txHashes.push(state.withdrawTxHash);
  if (state.settleTxHash) txHashes.push(state.settleTxHash);

  // Step 1: shieldedClaimToNote
  if (state.step === "claim_to_note") {
    args.onStatus?.("Step 1/3: Proving ShieldedAssetVault.shieldedClaimToNote...");
    const { anchorRoot, spends } = await fetchL1Spends(fortShieldedCallFee(gasLimit));
    const built = await buildVaultClaimToNoteEnvelope({
      network: args.network,
      account: args.account,
      vaultAddress: args.vaultAddress,
      fromPool: state.fromPool || args.fromPool || "",
      claimLabel: args.claimSecretHex ? undefined : state.scopedLabel,
      sessionTopic: effectiveSessionTopic,
      allowInternalPreScoped: true,
      claimSecretHex: args.claimSecretHex,
      claimNonceHex: state.claimNonceHex || undefined,
      l1Spends: spends,
      l1AnchorRoot: anchorRoot,
      chainId: args.chainId,
      genesisHash: args.genesisHash,
      gasLimit,
    });
    args.onStatus?.("Step 1/3: Broadcasting shieldedClaimToNote...");
    const sub = await submitFortitudeTx(args.network, built.envelope);
    txHashes.push(sub.tx_hash);
    state = {
      ...state,
      claimCommitmentHex: built.claimCommitmentHex,
      claimNonceHex: built.claimNonceHex,
      assetAddress: built.assetAddress,
      amountBaseUnits: built.amount.toString(),
      claimToNoteTxHash: sub.tx_hash,
      step: "withdraw",
      updatedAt: Date.now(),
    };
    await args.onPersistExit(state);
    await args.onMarkClaimRedeemed?.(built.claimCommitmentHex, sub.tx_hash, {
      contractAddress: args.vaultAddress,
      chainId: args.chainId,
      genesisHash: normalizedGenesis,
      sessionTopic: effectiveSessionTopic,
      claimCommitmentHex: built.claimCommitmentHex,
    });

    args.onStatus?.("Step 1/3: Waiting for finality confirmation...");
    await waitForFortitudeTxReceipt(args.network, sub.tx_hash, 60_000, 2_000);
  }

  // Step 2: shieldedWithdraw
  if (state.step === "withdraw") {
    if (!state.assetAddress || !state.amountBaseUnits) {
      throw new Error("Resumable exit missing assetAddress or amountBaseUnits.");
    }
    args.onStatus?.("Step 2/3: Syncing Vault notes & proving shieldedWithdraw...");
    const { anchorRoot, spends } = await fetchL1Spends(fortShieldedCallFee(gasLimit));
    const deterministicTokenClaimLabel = `vexit:${state.claimCommitmentHex.slice(0, 24)}`;
    const built = await buildVaultWithdrawEnvelope({
      network: args.network,
      account: args.account,
      vaultAddress: args.vaultAddress,
      assetAddress: state.assetAddress,
      amount: BigInt(state.amountBaseUnits),
      tokenClaimLabel: deterministicTokenClaimLabel,
      l1Spends: spends,
      l1AnchorRoot: anchorRoot,
      chainId: args.chainId,
      genesisHash: args.genesisHash,
      gasLimit,
    });
    args.onStatus?.("Step 2/3: Broadcasting shieldedWithdraw...");
    const sub = await submitFortitudeTx(args.network, built.envelope);
    txHashes.push(sub.tx_hash);
    const needsEscrowSettle = built.assetKind === VAULT_KIND_FRC34_ESCROW && Boolean(built.tokenClaim);
    state = {
      ...state,
      withdrawTxHash: sub.tx_hash,
      ...(built.tokenClaim
        ? {
            tokenClaimLabel: built.tokenClaim.claimLabel,
            tokenClaimNonceHex: built.tokenClaim.claimNonceHex,
            tokenClaimCommitmentHex: built.tokenClaim.claimCommitmentHex,
          }
        : {}),
      step: needsEscrowSettle ? "claim_from_escrow" : "done",
      updatedAt: Date.now(),
    };
    await args.onPersistExit(state);

    args.onStatus?.("Step 2/3: Waiting for finality confirmation...");
    await waitForFortitudeTxReceipt(args.network, sub.tx_hash, 60_000, 2_000);
  }

  // Step 3 (FRC-34 only): shieldedClaimFromEscrow
  if (state.step === "claim_from_escrow") {
    if (!state.assetAddress || !state.tokenClaimLabel || !state.tokenClaimNonceHex) {
      throw new Error("Resumable exit missing FRC-34 escrow claim metadata.");
    }
    args.onStatus?.("Step 3/3: Proving FRC-34 shieldedClaimFromEscrow...");
    const { anchorRoot, spends } = await fetchL1Spends(fortShieldedCallFee(gasLimit));
    const built = await buildVaultSettleFrc34Envelope({
      network: args.network,
      account: args.account,
      tokenAddress: state.assetAddress,
      vaultAddress: args.vaultAddress,
      claimLabel: state.tokenClaimLabel,
      claimNonceHex: state.tokenClaimNonceHex,
      amount: state.amountBaseUnits ? BigInt(state.amountBaseUnits) : undefined,
      l1Spends: spends,
      l1AnchorRoot: anchorRoot,
      chainId: args.chainId,
      genesisHash: args.genesisHash,
      gasLimit,
    });
    args.onStatus?.("Step 3/3: Broadcasting shieldedClaimFromEscrow...");
    const sub = await submitFortitudeTx(args.network, built.envelope);
    txHashes.push(sub.tx_hash);
    state = {
      ...state,
      settleTxHash: sub.tx_hash,
      step: "done",
      updatedAt: Date.now(),
    };
    await args.onPersistExit(state);

    args.onStatus?.("Step 3/3: Waiting for finality confirmation...");
    await waitForFortitudeTxReceipt(args.network, sub.tx_hash, 60_000, 2_000);
  }

  return {
    tx_hashes: txHashes,
    asset: state.assetAddress || "",
    amount_base_units: state.amountBaseUnits || "0",
    claim_commitment_hex: state.claimCommitmentHex,
  };
}
