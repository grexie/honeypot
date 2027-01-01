/**
 * Honeypot — Deterministic 3-Way Encrypted Vault Payload Merger
 *
 * Reconciles concurrent vault edits across tabs or devices without losing contacts,
 * pending address requests, inbox keypairs, accounts, saved claims, or verified email state,
 * while still respecting deliberate deletions relative to the last synced base revision.
 */

import type {
  PendingAddressRequest,
  VaultContact,
  VaultPayload,
} from "../crypto/passkey";
import {
  dedupeFortitudeTags,
  getVerifiedEmailsList,
  hasCollectedAddresses,
  normalizeContactName,
} from "./contacts";

const REQUEST_STATUS_RANK: Record<PendingAddressRequest["status"], number> = {
  pending: 0,
  expired: 1,
  rejected: 2,
  approved: 3,
};

const EXIT_STEP_RANK: Record<
  NonNullable<VaultPayload["pendingVaultExits"]>[number]["step"],
  number
> = {
  claim_to_note: 0,
  withdraw: 1,
  claim_from_escrow: 2,
  done: 3,
};

function stableJson(v: unknown): string {
  return JSON.stringify(v ?? null);
}

function chooseScalar<T>(
  baseVal: T | undefined,
  remoteVal: T,
  localVal: T,
  hasBase: boolean
): T {
  if (!hasBase) return localVal !== undefined ? localVal : remoteVal;
  if (stableJson(localVal) !== stableJson(baseVal)) {
    return localVal;
  }
  return remoteVal;
}

function mergeTwoContacts(
  base: VaultContact | undefined,
  remote: VaultContact,
  local: VaultContact
): VaultContact {
  const localNewer = (local.updatedAt || 0) >= (remote.updatedAt || 0);
  const older = localNewer ? remote : local;
  const newer = localNewer ? local : remote;

  const pickField = <K extends "name" | "email" | "evmAddress" | "fortitudeForts3">(
    key: K
  ): VaultContact[K] => {
    const rVal = remote[key];
    const lVal = local[key];
    if (rVal === lVal) return rVal;
    if (base) {
      const bVal = base[key];
      const lChanged = lVal !== bVal;
      const rChanged = rVal !== bVal;
      if (lChanged && !rChanged) return lVal;
      if (rChanged && !lChanged) return rVal;
    }
    return (newer[key] ?? older[key]) as VaultContact[K];
  };

  const mergeSocial = (): VaultContact["social"] => {
    if (stableJson(remote.social) === stableJson(local.social)) return remote.social;
    if (base) {
      const lChanged = stableJson(local.social) !== stableJson(base.social);
      const rChanged = stableJson(remote.social) !== stableJson(base.social);
      if (lChanged && !rChanged) return local.social;
      if (rChanged && !lChanged) return remote.social;
    }
    const merged = {
      x: newer.social?.x ?? older.social?.x,
      telegram: newer.social?.telegram ?? older.social?.telegram,
      note: newer.social?.note ?? older.social?.note,
    };
    return merged.x || merged.telegram || merged.note ? merged : undefined;
  };

  // Dedupe Fortitude tags keeping the newer `collectedAt` per `(chainId, contract)`.
  const mergedTags = dedupeFortitudeTags(older.fortitudeTags ?? [], newer.fortitudeTags ?? []);
  const name = pickField("name") || remote.name || local.name;
  const email = pickField("email");
  const evmAddress = pickField("evmAddress");
  const fortitudeForts3 = pickField("fortitudeForts3");
  const social = mergeSocial();

  const candidate: VaultContact = {
    id: remote.id,
    name,
    ...(email ? { email } : {}),
    ...(social ? { social } : {}),
    ...(evmAddress ? { evmAddress } : {}),
    ...(fortitudeForts3 ? { fortitudeForts3 } : {}),
    fortitudeTags: mergedTags,
    status: newer.status ?? older.status ?? "active",
    createdAt: Math.min(remote.createdAt || Date.now(), local.createdAt || Date.now()),
    updatedAt: Math.max(remote.updatedAt || 0, local.updatedAt || 0),
  };

  if (hasCollectedAddresses(candidate)) {
    candidate.status = "active";
  }
  return candidate;
}

function mergeContacts(
  baseList: VaultContact[] | undefined,
  remoteList: VaultContact[] | undefined,
  localList: VaultContact[] | undefined
): VaultContact[] {
  const baseArr = baseList ?? [];
  const remoteArr = remoteList ?? [];
  const localArr = localList ?? [];

  const baseById = new Map<string, VaultContact>();
  const baseByName = new Map<string, VaultContact>();
  for (const c of baseArr) {
    baseById.set(c.id, c);
    baseByName.set(normalizeContactName(c.name), c);
  }

  const localById = new Map<string, VaultContact>();
  const localByName = new Map<string, VaultContact>();
  for (const c of localArr) {
    localById.set(c.id, c);
    localByName.set(normalizeContactName(c.name), c);
  }

  const consumedLocalIds = new Set<string>();
  const out: VaultContact[] = [];

  for (const r of remoteArr) {
    const rNorm = normalizeContactName(r.name);
    const l = localById.get(r.id) ?? localByName.get(rNorm);
    const b = baseById.get(r.id) ?? baseByName.get(rNorm);
    if (l) {
      consumedLocalIds.add(l.id);
      out.push(mergeTwoContacts(b, r, l));
    } else if (b) {
      // Existed in base, absent in local -> local deleted it; only resurrect if remote modified it more recently.
      if ((r.updatedAt || 0) > (b.updatedAt || 0)) {
        out.push({ ...r, fortitudeTags: [...(r.fortitudeTags ?? [])] });
      }
    } else {
      // Added in remote!
      out.push({ ...r, fortitudeTags: [...(r.fortitudeTags ?? [])] });
    }
  }

  for (const l of localArr) {
    if (consumedLocalIds.has(l.id)) continue;
    const lNorm = normalizeContactName(l.name);
    const b = baseById.get(l.id) ?? baseByName.get(lNorm);
    if (b) {
      // Existed in base, absent in remote -> remote deleted it; only resurrect if local modified it more recently.
      if ((l.updatedAt || 0) > (b.updatedAt || 0)) {
        out.push({ ...l, fortitudeTags: [...(l.fortitudeTags ?? [])] });
      }
    } else {
      // Added in local!
      out.push({ ...l, fortitudeTags: [...(l.fortitudeTags ?? [])] });
    }
  }

  return out;
}

function mergePendingRequests(
  baseList: PendingAddressRequest[] | undefined,
  remoteList: PendingAddressRequest[] | undefined,
  localList: PendingAddressRequest[] | undefined
): PendingAddressRequest[] {
  const baseMap = new Map((baseList ?? []).map((r) => [r.token, r]));
  const remoteMap = new Map((remoteList ?? []).map((r) => [r.token, r]));
  const localMap = new Map((localList ?? []).map((r) => [r.token, r]));
  const allTokens = new Set([...remoteMap.keys(), ...localMap.keys()]);
  const out: PendingAddressRequest[] = [];

  for (const tok of allTokens) {
    const r = remoteMap.get(tok);
    const l = localMap.get(tok);
    const b = baseMap.get(tok);
    if (r && l) {
      const rRank = REQUEST_STATUS_RANK[r.status] ?? 0;
      const lRank = REQUEST_STATUS_RANK[l.status] ?? 0;
      const winner = lRank > rRank ? l : r;
      const other = winner === l ? r : l;
      out.push({
        ...other,
        ...winner,
        respondedAt: winner.respondedAt ?? other.respondedAt,
      });
    } else if (r) {
      if (!b || REQUEST_STATUS_RANK[r.status] > REQUEST_STATUS_RANK[b.status]) {
        out.push({ ...r });
      }
    } else if (l) {
      if (!b || REQUEST_STATUS_RANK[l.status] > REQUEST_STATUS_RANK[b.status]) {
        out.push({ ...l });
      }
    }
  }

  return out.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0)).slice(0, 250);
}

function mergeKeyedList<T>(
  baseList: T[] | undefined,
  remoteList: T[] | undefined,
  localList: T[] | undefined,
  keyOf: (item: T) => string,
  mergePair: (b: T | undefined, r: T, l: T) => T = (b, r, l) =>
    b && stableJson(l) !== stableJson(b) && stableJson(r) === stableJson(b) ? l : r
): T[] {
  const baseMap = new Map((baseList ?? []).map((x) => [keyOf(x), x]));
  const remoteArr = remoteList ?? [];
  const localArr = localList ?? [];
  const localMap = new Map(localArr.map((x) => [keyOf(x), x]));
  const consumed = new Set<string>();
  const out: T[] = [];

  for (const r of remoteArr) {
    const k = keyOf(r);
    const l = localMap.get(k);
    const b = baseMap.get(k);
    if (l) {
      consumed.add(k);
      out.push(mergePair(b, r, l));
    } else if (!b || stableJson(r) !== stableJson(b)) {
      out.push(r);
    }
  }

  for (const l of localArr) {
    const k = keyOf(l);
    if (consumed.has(k)) continue;
    const b = baseMap.get(k);
    if (!b || stableJson(l) !== stableJson(b)) {
      out.push(l);
    }
  }

  return out;
}

/**
 * Deterministically merges a newer `remote` cloud vault with `local` mutations using optional
 * last-synced `base` so concurrent changes across tabs/devices combine cleanly without clobbering.
 */
export function mergeVaultPayloads(
  base: VaultPayload | null | undefined,
  remote: VaultPayload,
  local: VaultPayload
): VaultPayload {
  const hasBase = Boolean(base);

  const upgradedTo24Locally = local.wordCount === 24 && remote.wordCount === 12;
  const mnemonic = upgradedTo24Locally ? local.mnemonic : remote.mnemonic;
  const wordCount = upgradedTo24Locally ? 24 : remote.wordCount;

  const contacts = mergeContacts(base?.contacts, remote.contacts, local.contacts);
  const pendingAddressRequests = mergePendingRequests(
    base?.pendingAddressRequests,
    remote.pendingAddressRequests,
    local.pendingAddressRequests
  );

  // Never lose an established E2E contact inbox keypair (prefer remote if both exist).
  const contactInboxKey = remote.contactInboxKey ?? local.contactInboxKey;

  const baseEmails = base ? getVerifiedEmailsList(base) : undefined;
  const remoteEmails = getVerifiedEmailsList(remote);
  const localEmails = getVerifiedEmailsList(local);
  const mergedVerifiedEmails = mergeKeyedList(
    baseEmails,
    remoteEmails,
    localEmails,
    (e) => e.email.trim().toLowerCase(),
    (b, r, l) => {
      const lChanged = b ? stableJson(l) !== stableJson(b) : false;
      const rChanged = b ? stableJson(r) !== stableJson(b) : false;
      const primary = lChanged && !rChanged ? l : r;
      const fallback = primary === l ? r : l;
      return {
        email: primary.email.trim().toLowerCase(),
        verifiedAt: Math.max(r.verifiedAt || 0, l.verifiedAt || 0),
        ...(primary.displayName || fallback.displayName
          ? { displayName: primary.displayName || fallback.displayName }
          : {}),
      };
    }
  );
  const chosenDefault = chooseScalar(
    base?.verifiedEmail?.email?.trim().toLowerCase(),
    remote.verifiedEmail?.email?.trim().toLowerCase(),
    local.verifiedEmail?.email?.trim().toLowerCase(),
    hasBase
  );
  const verifiedEmail =
    (chosenDefault
      ? mergedVerifiedEmails.find((e) => e.email === chosenDefault)
      : undefined) ?? mergedVerifiedEmails[0];
  const verifiedEmails = verifiedEmail
    ? [verifiedEmail, ...mergedVerifiedEmails.filter((e) => e.email !== verifiedEmail.email)]
    : [];

  const pendingCandidate = chooseScalar(
    base?.pendingEmailVerification,
    remote.pendingEmailVerification,
    local.pendingEmailVerification,
    hasBase
  );
  const pendingEmailVerification =
    pendingCandidate &&
    verifiedEmails.some((e) => e.email === pendingCandidate.email.trim().toLowerCase())
      ? undefined
      : pendingCandidate;

  const accounts = mergeKeyedList(
    base?.accounts,
    remote.accounts,
    local.accounts,
    (a) => `${a.source}:${a.legacyId ?? ""}:${a.index}`
  );
  const legacyMnemonics = mergeKeyedList(
    base?.legacyMnemonics,
    remote.legacyMnemonics,
    local.legacyMnemonics,
    (m) => m.id
  );
  const importedKeys = mergeKeyedList(
    base?.importedKeys,
    remote.importedKeys,
    local.importedKeys,
    (k) => k.id
  );
  const importedWallets = mergeKeyedList(
    base?.importedWallets,
    remote.importedWallets,
    local.importedWallets,
    (w) => w.id
  );
  const customTokens = mergeKeyedList(
    base?.customTokens,
    remote.customTokens,
    local.customTokens,
    (t) => `${t.chainKey}:${t.address.trim().toLowerCase()}`
  );
  const customNetworks = mergeKeyedList(
    base?.customNetworks,
    remote.customNetworks,
    local.customNetworks,
    (n) => n.key
  );

  const savedClaims = mergeKeyedList(
    base?.savedClaims,
    remote.savedClaims,
    local.savedClaims,
    (c) =>
      `${c.contractAddress.toLowerCase()}:${c.chainId}:${c.genesisHash ?? ""}:${c.sessionTopic ?? ""}:${c.claimCommitmentHex.toLowerCase()}`,
    (_b, r, l) => ({
      ...r,
      ...l,
      fromContract: l.fromContract || r.fromContract,
      redeemedTxHash: l.redeemedTxHash || r.redeemedTxHash,
      createdAt: Math.min(r.createdAt || Date.now(), l.createdAt || Date.now()),
    })
  )
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))
    .slice(0, 200);

  const pendingVaultExits = mergeKeyedList(
    base?.pendingVaultExits,
    remote.pendingVaultExits,
    local.pendingVaultExits,
    (e) => e.id,
    (_b, r, l) => {
      const rRank = EXIT_STEP_RANK[r.step] ?? 0;
      const lRank = EXIT_STEP_RANK[l.step] ?? 0;
      const winner = lRank > rRank || (lRank === rRank && (l.updatedAt || 0) >= (r.updatedAt || 0)) ? l : r;
      const other = winner === l ? r : l;
      return { ...other, ...winner };
    }
  )
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
    .slice(0, 50);

  const actMap = new Map<string, VaultPayload["activity"][number]>();
  for (const ev of remote.activity ?? []) actMap.set(ev.id, ev);
  for (const ev of local.activity ?? []) {
    const prev = actMap.get(ev.id);
    if (!prev || (prev.status === "pending" && ev.status !== "pending")) {
      actMap.set(ev.id, ev);
    }
  }
  const activity = Array.from(actMap.values())
    .sort((a, b) => (b.ts || 0) - (a.ts || 0))
    .slice(0, 60);

  const updatedAt = Math.max(Date.now(), (remote.updatedAt || 0) + 1, (local.updatedAt || 0) + 1);

  return {
    ...remote,
    version: 1,
    createdAt: Math.min(remote.createdAt || Date.now(), local.createdAt || Date.now()),
    updatedAt,
    mnemonic,
    wordCount,
    legacyMnemonics,
    accounts,
    ...(importedKeys.length > 0 || remote.importedKeys || local.importedKeys
      ? { importedKeys }
      : {}),
    ...(importedWallets.length > 0 || remote.importedWallets || local.importedWallets
      ? { importedWallets }
      : {}),
    activeAccountId: chooseScalar(
      base?.activeAccountId,
      remote.activeAccountId,
      local.activeAccountId,
      hasBase
    ),
    activeChainKey: chooseScalar(
      base?.activeChainKey,
      remote.activeChainKey,
      local.activeChainKey,
      hasBase
    ),
    showTestnets: chooseScalar(
      base?.showTestnets,
      remote.showTestnets,
      local.showTestnets,
      hasBase
    ),
    autoLockMinutes: chooseScalar(
      base?.autoLockMinutes,
      remote.autoLockMinutes,
      local.autoLockMinutes,
      hasBase
    ),
    evmFeeCapOverrides: chooseScalar(
      base?.evmFeeCapOverrides,
      remote.evmFeeCapOverrides,
      local.evmFeeCapOverrides,
      hasBase
    ),
    mcpLinked: chooseScalar(base?.mcpLinked, remote.mcpLinked, local.mcpLinked, hasBase),
    mcpSharedAccountIds: chooseScalar(
      base?.mcpSharedAccountIds,
      remote.mcpSharedAccountIds,
      local.mcpSharedAccountIds,
      hasBase
    ),
    mcpShareContacts: chooseScalar(
      base?.mcpShareContacts,
      remote.mcpShareContacts,
      local.mcpShareContacts,
      hasBase
    ),
    revealPassphrase: chooseScalar(
      base?.revealPassphrase,
      remote.revealPassphrase,
      local.revealPassphrase,
      hasBase
    ),
    contacts,
    ...(contactInboxKey ? { contactInboxKey } : {}),
    pendingAddressRequests,
    verifiedEmail,
    ...(verifiedEmails.length > 0 || remote.verifiedEmails || local.verifiedEmails
      ? { verifiedEmails }
      : {}),
    pendingEmailVerification,
    customTokens,
    customNetworks,
    ...(savedClaims.length > 0 || remote.savedClaims || local.savedClaims ? { savedClaims } : {}),
    ...(pendingVaultExits.length > 0 || remote.pendingVaultExits || local.pendingVaultExits
      ? { pendingVaultExits }
      : {}),
    activity,
  };
}
