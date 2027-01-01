/**
 * Honeypot — Encrypted Address Book, `/connect/XXXXX-XXXXX-XXXXX` Deep Links,
 * Contact Name Deduplication, Additive Response Merging, Shareable Messages, & SES Email Helpers.
 */

import { isValidEvmAddress } from "../crypto/evm";
import {
  isValidFortAddress,
  isValidFortShieldedAddress,
  parseFortTag40,
} from "../crypto/fortitude";
import type {
  ConnectApprovedAddressItem,
  ConnectEncryptedEnvelope,
} from "../crypto/contactCrypto";
import type {
  AddressRequestItem,
  PendingAddressRequest,
  VaultContact,
  VaultContactFortitudeTag,
  VaultPayload,
  VerifiedEmailRecord,
} from "../crypto/passkey";
import { getKnownFortitudeContract } from "./tokens";

export const CONNECT_TOKEN_RE = /^[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}$/;
export const PENDING_CONNECT_TOKEN_KEY = "honeypot:pending_connect_token:v1";
export const PENDING_VERIFY_EMAIL_TOKEN_KEY = "honeypot:pending_verify_email_token:v1";
export const PENDING_APPROVE_BATCH_KEY = "honeypot:pending_approve_address_batch:v1";
export const CONNECT_LINK_TTL_MS = 90 * 24 * 60 * 60 * 1000;

export function normalizeContactName(name: string): string {
  return name.trim().replace(/\s+/g, " ").toLowerCase();
}

export function cleanContactDisplayName(name: string): string {
  return name.trim().replace(/\s+/g, " ").slice(0, 100);
}

export function isValidConnectToken(raw: string): boolean {
  return CONNECT_TOKEN_RE.test(raw.trim());
}

export function isValidEmailClient(raw: string): boolean {
  const s = raw.trim();
  if (s.length < 5 || s.length > 254) return false;
  return /^[^\s@<>"\\,;]+@[^\s@<>"\\,;.]+\.[^\s@<>"\\,;]{2,}$/.test(s);
}

/**
 * Returns the deduplicated list of verified sender emails stored in the encrypted vault,
 * placing the default (`verifiedEmail`) first for consistent UI selection and backward compatibility.
 */
export function getVerifiedEmailsList(
  payload: Pick<VaultPayload, "verifiedEmail" | "verifiedEmails">
): VerifiedEmailRecord[] {
  const map = new Map<string, VerifiedEmailRecord>();
  const add = (rec?: VerifiedEmailRecord) => {
    if (!rec?.email) return;
    const norm = rec.email.trim().toLowerCase();
    if (!norm) return;
    const prev = map.get(norm);
    map.set(norm, {
      email: norm,
      verifiedAt: Math.max(prev?.verifiedAt ?? 0, rec.verifiedAt || Date.now()),
      displayName: rec.displayName?.trim() || prev?.displayName || undefined,
    });
  };
  if (payload.verifiedEmail) add(payload.verifiedEmail);
  for (const r of payload.verifiedEmails ?? []) add(r);

  const list = Array.from(map.values());
  const defaultNorm = payload.verifiedEmail?.email?.trim().toLowerCase();
  if (defaultNorm) {
    list.sort((a, b) => (a.email === defaultNorm ? -1 : b.email === defaultNorm ? 1 : 0));
  }
  return list;
}

export function upsertVerifiedEmailInVault(
  payload: Pick<VaultPayload, "verifiedEmail" | "verifiedEmails" | "pendingEmailVerification">,
  rec: VerifiedEmailRecord,
  makeDefault = false
): {
  verifiedEmail: VerifiedEmailRecord;
  verifiedEmails: VerifiedEmailRecord[];
  pendingEmailVerification?: VaultPayload["pendingEmailVerification"];
} {
  const norm = rec.email.trim().toLowerCase();
  const clean: VerifiedEmailRecord = {
    email: norm,
    verifiedAt: rec.verifiedAt || Date.now(),
    ...(rec.displayName?.trim() ? { displayName: rec.displayName.trim() } : {}),
  };
  const current = getVerifiedEmailsList(payload);
  const idx = current.findIndex((e) => e.email === norm);
  const nextList = current.slice();
  if (idx >= 0) {
    nextList[idx] = {
      ...nextList[idx],
      ...clean,
      displayName:
        rec.displayName !== undefined
          ? rec.displayName.trim() || undefined
          : nextList[idx].displayName,
    };
  } else {
    nextList.push(clean);
  }
  const currentDefaultNorm = payload.verifiedEmail?.email?.trim().toLowerCase();
  const nextDefault =
    makeDefault || !currentDefaultNorm || currentDefaultNorm === norm
      ? nextList.find((e) => e.email === norm)!
      : (nextList.find((e) => e.email === currentDefaultNorm) ?? nextList[0]);
  const sorted = [
    nextDefault,
    ...nextList.filter((e) => e.email !== nextDefault.email),
  ];
  const clearPending =
    payload.pendingEmailVerification?.email?.trim().toLowerCase() === norm;
  return {
    verifiedEmail: nextDefault,
    verifiedEmails: sorted,
    pendingEmailVerification: clearPending ? undefined : payload.pendingEmailVerification,
  };
}

export function removeVerifiedEmailFromVault(
  payload: Pick<VaultPayload, "verifiedEmail" | "verifiedEmails">,
  emailToRemove?: string
): {
  verifiedEmail?: VerifiedEmailRecord;
  verifiedEmails: VerifiedEmailRecord[];
} {
  if (!emailToRemove) {
    return { verifiedEmail: undefined, verifiedEmails: [] };
  }
  const norm = emailToRemove.trim().toLowerCase();
  const remaining = getVerifiedEmailsList(payload).filter((e) => e.email !== norm);
  return {
    verifiedEmail: remaining[0],
    verifiedEmails: remaining,
  };
}

export function setDefaultVerifiedEmailInVault(
  payload: Pick<VaultPayload, "verifiedEmail" | "verifiedEmails">,
  email: string
): {
  verifiedEmail?: VerifiedEmailRecord;
  verifiedEmails: VerifiedEmailRecord[];
} {
  const norm = email.trim().toLowerCase();
  const list = getVerifiedEmailsList(payload);
  const target = list.find((e) => e.email === norm);
  if (!target) {
    return { verifiedEmail: list[0], verifiedEmails: list };
  }
  return {
    verifiedEmail: target,
    verifiedEmails: [target, ...list.filter((e) => e.email !== norm)],
  };
}

export function hasCollectedAddresses(contact: VaultContact): boolean {
  return Boolean(
    contact.evmAddress ||
      contact.fortitudeForts3 ||
      (contact.fortitudeTags && contact.fortitudeTags.length > 0)
  );
}

export function getPendingRequestsForContact(
  contact: VaultContact,
  pendingRequests: PendingAddressRequest[] = [],
  nowMs = Date.now()
): PendingAddressRequest[] {
  const norm = normalizeContactName(contact.name);
  return pendingRequests.filter((r) => {
    if (r.status !== "pending" || nowMs > r.expiresAt) return false;
    if (r.contactId && r.contactId === contact.id) return true;
    return normalizeContactName(r.contactName) === norm;
  });
}

export function deriveContactDisplayStatus(
  contact: VaultContact,
  pendingRequests: PendingAddressRequest[] = [],
  nowMs = Date.now()
): {
  status: "pending" | "active" | "rejected";
  hasPendingUpdate: boolean;
  pendingCount: number;
} {
  const openReqs = getPendingRequestsForContact(contact, pendingRequests, nowMs);
  const collected = hasCollectedAddresses(contact);
  if (collected) {
    return {
      status: "active",
      hasPendingUpdate: openReqs.length > 0,
      pendingCount: openReqs.length,
    };
  }
  if (openReqs.length > 0 || contact.status === "pending") {
    return {
      status: "pending",
      hasPendingUpdate: false,
      pendingCount: openReqs.length,
    };
  }
  if (contact.status === "rejected") {
    return {
      status: "rejected",
      hasPendingUpdate: false,
      pendingCount: 0,
    };
  }
  return {
    status: "active",
    hasPendingUpdate: false,
    pendingCount: 0,
  };
}

export function makeContactId(): string {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `ct_${hex}`;
}

export function dedupeFortitudeTags(
  existing: VaultContactFortitudeTag[],
  incoming: VaultContactFortitudeTag[]
): VaultContactFortitudeTag[] {
  const map = new Map<string, VaultContactFortitudeTag>();
  for (const t of existing) {
    const key = `${t.chainId}:${t.contract.trim().toLowerCase()}`;
    map.set(key, { ...t, contract: t.contract.trim().toLowerCase() });
  }
  for (const t of incoming) {
    const cleanContract = t.contract.trim().toLowerCase();
    const key = `${t.chainId}:${cleanContract}`;
    const prev = map.get(key);
    map.set(key, {
      chainId: t.chainId,
      contract: cleanContract,
      symbol: t.symbol || prev?.symbol,
      label: t.label || prev?.label,
      tag40: t.tag40.trim().toLowerCase(),
      collectedAt: t.collectedAt || Date.now(),
    });
  }
  return Array.from(map.values());
}

/**
 * Adds or updates a contact manually, deduplicating by `id` or normalized `name`
 * and strictly validating any supplied EVM / `forts3:` / `tag40` values.
 */
export function upsertContactManual(
  contacts: VaultContact[],
  input: {
    id?: string;
    name: string;
    email?: string;
    social?: { x?: string; telegram?: string; note?: string };
    evmAddress?: string;
    fortitudeForts3?: string;
    addTag40?: {
      chainId: number;
      contract: string;
      symbol?: string;
      label?: string;
      tag40: string;
    };
  },
  nowMs = Date.now()
): { contacts: VaultContact[]; contact: VaultContact } {
  const displayName = cleanContactDisplayName(input.name);
  if (!displayName) {
    throw new Error("Contact name is required.");
  }
  const email = input.email?.trim() ? input.email.trim().toLowerCase() : undefined;
  if (email && !isValidEmailClient(email)) {
    throw new Error("Enter a valid email address.");
  }
  const evm = input.evmAddress?.trim() || undefined;
  if (evm && !isValidEvmAddress(evm)) {
    throw new Error("Enter a valid EVM address (0x... 40 hex chars).");
  }
  const forts3 = input.fortitudeForts3?.trim() || undefined;
  if (forts3 && !isValidFortShieldedAddress(forts3)) {
    throw new Error("Enter a valid Fortitude ML-KEM-1024 forts3:... shielded address.");
  }

  let newTag: VaultContactFortitudeTag | undefined;
  if (input.addTag40) {
    const cleanContract = input.addTag40.contract.trim().toLowerCase();
    if (!isValidFortAddress(cleanContract)) {
      throw new Error("Contract address must be a valid Bech32m fort1... address.");
    }
    if (input.addTag40.chainId !== 4314 && input.addTag40.chainId !== 4134) {
      throw new Error("Fortitude tag40 chainId must be 4314 or 4134.");
    }
    parseFortTag40(input.addTag40.tag40, input.addTag40.chainId, cleanContract);
    const known = getKnownFortitudeContract(cleanContract, input.addTag40.chainId);
    newTag = {
      chainId: input.addTag40.chainId,
      contract: cleanContract,
      symbol: input.addTag40.symbol?.trim() || undefined,
      label: input.addTag40.label?.trim() || known?.name || undefined,
      tag40: input.addTag40.tag40.trim().toLowerCase(),
      collectedAt: nowMs,
    };
  }

  const norm = normalizeContactName(displayName);
  const existingIdx = contacts.findIndex(
    (c) => (input.id && c.id === input.id) || normalizeContactName(c.name) === norm
  );

  if (existingIdx >= 0) {
    const prev = contacts[existingIdx];
    const nextTags = newTag
      ? dedupeFortitudeTags(prev.fortitudeTags ?? [], [newTag])
      : prev.fortitudeTags ?? [];
    const nextEvm = input.evmAddress !== undefined ? evm : prev.evmAddress;
    const nextForts3 = input.fortitudeForts3 !== undefined ? forts3 : prev.fortitudeForts3;
    const nextSocial = input.social
      ? {
          x: input.social.x?.trim() || undefined,
          telegram: input.social.telegram?.trim() || undefined,
          note: input.social.note?.trim() || undefined,
        }
      : prev.social;
    const hasAny = Boolean(nextEvm || nextForts3 || nextTags.length > 0);
    const updated: VaultContact = {
      ...prev,
      name: displayName,
      email: input.email !== undefined ? email : prev.email,
      social:
        nextSocial && (nextSocial.x || nextSocial.telegram || nextSocial.note)
          ? nextSocial
          : undefined,
      evmAddress: nextEvm,
      fortitudeForts3: nextForts3,
      fortitudeTags: nextTags,
      status: hasAny ? "active" : prev.status ?? "active",
      updatedAt: nowMs,
    };
    const nextList = contacts.slice();
    nextList[existingIdx] = updated;
    return { contacts: nextList, contact: updated };
  }

  const created: VaultContact = {
    id: input.id || makeContactId(),
    name: displayName,
    ...(email ? { email } : {}),
    ...(input.social && (input.social.x || input.social.telegram || input.social.note)
      ? {
          social: {
            x: input.social.x?.trim() || undefined,
            telegram: input.social.telegram?.trim() || undefined,
            note: input.social.note?.trim() || undefined,
          },
        }
      : {}),
    ...(evm ? { evmAddress: evm } : {}),
    ...(forts3 ? { fortitudeForts3: forts3 } : {}),
    fortitudeTags: newTag ? [newTag] : [],
    status: "active",
    createdAt: nowMs,
    updatedAt: nowMs,
  };
  return { contacts: [created, ...contacts], contact: created };
}

export function removeContactAddress(
  contacts: VaultContact[],
  contactId: string,
  target:
    | { kind: "evm" }
    | { kind: "forts3" }
    | { kind: "tag40"; chainId: number; contract: string },
  nowMs = Date.now()
): VaultContact[] {
  return contacts.map((c) => {
    if (c.id !== contactId) return c;
    if (target.kind === "evm") {
      const { evmAddress: _drop, ...rest } = c;
      return { ...rest, updatedAt: nowMs };
    }
    if (target.kind === "forts3") {
      const { fortitudeForts3: _drop, ...rest } = c;
      return { ...rest, updatedAt: nowMs };
    }
    const clean = target.contract.trim().toLowerCase();
    return {
      ...c,
      fortitudeTags: (c.fortitudeTags ?? []).filter(
        (t) => !(t.chainId === target.chainId && t.contract.trim().toLowerCase() === clean)
      ),
      updatedAt: nowMs,
    };
  });
}

/**
 * Immediately adds `status: "pending"` contacts for newly requested names (reusing existing
 * contacts matched by `contactId` or normalized name without creating duplicates) and records
 * the outgoing `PendingAddressRequest` entries in `VaultPayload`.
 */
export function upsertContactsForCreatedRequests(
  payload: Pick<VaultPayload, "contacts" | "pendingAddressRequests">,
  createdRequests: Array<{
    token: string;
    contactId?: string;
    contactName: string;
    recipientEmail?: string;
    channel: "email" | "social" | "link";
    note?: string;
    items: AddressRequestItem[];
    expiresAt: number;
  }>,
  nowMs = Date.now()
): {
  contacts: VaultContact[];
  pendingAddressRequests: PendingAddressRequest[];
} {
  const nextContacts = (payload.contacts ?? []).map((c) => ({
    ...c,
    fortitudeTags: [...(c.fortitudeTags ?? [])],
  }));
  const nextReqs = [...(payload.pendingAddressRequests ?? [])];

  for (const req of createdRequests) {
    const displayName = cleanContactDisplayName(req.contactName);
    const norm = normalizeContactName(displayName);
    let idx = nextContacts.findIndex(
      (c) => (req.contactId && c.id === req.contactId) || normalizeContactName(c.name) === norm
    );
    let contactId: string;
    if (idx >= 0) {
      const existing = nextContacts[idx];
      contactId = existing.id;
      const email = existing.email || req.recipientEmail?.trim().toLowerCase() || undefined;
      nextContacts[idx] = {
        ...existing,
        ...(email ? { email } : {}),
        status: hasCollectedAddresses(existing) ? "active" : "pending",
        updatedAt: nowMs,
      };
    } else {
      contactId = req.contactId || makeContactId();
      const email = req.recipientEmail?.trim().toLowerCase() || undefined;
      nextContacts.unshift({
        id: contactId,
        name: displayName,
        ...(email ? { email } : {}),
        fortitudeTags: [],
        status: "pending",
        createdAt: nowMs,
        updatedAt: nowMs,
      });
    }

    const reqEntry: PendingAddressRequest = {
      token: req.token,
      contactId,
      contactName: displayName,
      ...(req.recipientEmail?.trim()
        ? { recipientEmail: req.recipientEmail.trim().toLowerCase() }
        : {}),
      channel: req.channel,
      ...(req.note?.trim() ? { note: req.note.trim() } : {}),
      items: req.items,
      createdAt: nowMs,
      expiresAt: req.expiresAt,
      status: "pending",
    };
    const existingReqIdx = nextReqs.findIndex((r) => r.token === req.token);
    if (existingReqIdx >= 0) {
      nextReqs[existingReqIdx] = reqEntry;
    } else {
      nextReqs.unshift(reqEntry);
    }
  }

  return {
    contacts: nextContacts,
    pendingAddressRequests: nextReqs.slice(0, 250),
  };
}

/**
 * Verifies and additively merges a decrypted `/connect/<token>` response into `VaultPayload.contacts`
 * and `VaultPayload.pendingAddressRequests`:
 * - Matches by `pendingReq.contactId` first, then case/whitespace-insensitive `normalizeContactName`.
 * - Verifies every `evm` (`0x...`), `fortitude_native` (`forts3:...`), and `fortitude_tag40`
 *   (`parseFortTag40(tag40, chainId, contract)` checksum) before merging.
 * - Preserves ALL previously collected addresses and tags while deduping `fortitudeTags` by `(chainId, contract)`.
 * - Transitions `pending` contact -> `active` on approval (or `rejected` if declined with zero collected addresses).
 */
export function mergeDecryptedConnectResponseIntoVault(
  payload: Pick<VaultPayload, "contacts" | "pendingAddressRequests">,
  response: {
    token: string;
    status: "approved" | "rejected";
    respondedAtMs: number;
    fallbackContactName?: string;
    approvedItems?: ConnectApprovedAddressItem[];
  },
  nowMs = Date.now()
): {
  contacts: VaultContact[];
  pendingAddressRequests: PendingAddressRequest[];
  mergedCount: number;
  rejectedCount: number;
  contactName: string;
} {
  const nextContacts = (payload.contacts ?? []).map((c) => ({
    ...c,
    fortitudeTags: [...(c.fortitudeTags ?? [])],
  }));
  const nextReqs = (payload.pendingAddressRequests ?? []).map((r) => ({ ...r }));

  const reqIdx = nextReqs.findIndex((r) => r.token === response.token);
  const matchedReq = reqIdx >= 0 ? nextReqs[reqIdx] : undefined;
  const contactName = cleanContactDisplayName(
    matchedReq?.contactName || response.fallbackContactName || `Contact ${response.token.slice(0, 5)}`
  );
  const norm = normalizeContactName(contactName);

  if (reqIdx >= 0) {
    nextReqs[reqIdx] = {
      ...nextReqs[reqIdx],
      status: response.status,
      respondedAt: response.respondedAtMs || nowMs,
    };
  }

  const findContactIdx = () =>
    nextContacts.findIndex(
      (c) =>
        (matchedReq?.contactId && c.id === matchedReq.contactId) ||
        normalizeContactName(c.name) === norm
    );

  if (response.status === "rejected") {
    const cIdx = findContactIdx();
    if (cIdx >= 0) {
      const c = nextContacts[cIdx];
      const stillHasOtherPending = getPendingRequestsForContact(c, nextReqs, nowMs).length > 0;
      if (!hasCollectedAddresses(c) && !stillHasOtherPending) {
        nextContacts[cIdx] = { ...c, status: "rejected", updatedAt: nowMs };
      }
    }
    return {
      contacts: nextContacts,
      pendingAddressRequests: nextReqs,
      mergedCount: 0,
      rejectedCount: 1,
      contactName,
    };
  }

  let validatedEvm: string | undefined;
  let validatedForts3: string | undefined;
  const validatedTags: VaultContactFortitudeTag[] = [];

  for (const item of response.approvedItems ?? []) {
    if (item.kind === "evm" && typeof item.address === "string" && isValidEvmAddress(item.address.trim())) {
      validatedEvm = item.address.trim();
    } else if (
      item.kind === "fortitude_native" &&
      typeof item.forts3 === "string" &&
      isValidFortShieldedAddress(item.forts3.trim())
    ) {
      validatedForts3 = item.forts3.trim();
    } else if (
      item.kind === "fortitude_tag40" &&
      typeof item.contract === "string" &&
      typeof item.tag40 === "string" &&
      (item.chainId === 4314 || item.chainId === 4134)
    ) {
      const cleanContract = item.contract.trim().toLowerCase();
      try {
        parseFortTag40(item.tag40, item.chainId, cleanContract);
        const known = getKnownFortitudeContract(cleanContract, item.chainId);
        validatedTags.push({
          chainId: item.chainId,
          contract: cleanContract,
          symbol: item.tokenSymbol || undefined,
          label: item.label || known?.name || undefined,
          tag40: item.tag40.trim().toLowerCase(),
          collectedAt: response.respondedAtMs || nowMs,
        });
      } catch {
        // Ignore tampered or invalid tag40 checksums fail-closed!
      }
    }
  }

  const validCount =
    (validatedEvm ? 1 : 0) + (validatedForts3 ? 1 : 0) + validatedTags.length;
  if (validCount === 0) {
    return {
      contacts: nextContacts,
      pendingAddressRequests: nextReqs,
      mergedCount: 0,
      rejectedCount: 0,
      contactName,
    };
  }

  const cIdx = findContactIdx();
  if (cIdx >= 0) {
    const prev = nextContacts[cIdx];
    nextContacts[cIdx] = {
      ...prev,
      ...(validatedEvm ? { evmAddress: validatedEvm } : {}),
      ...(validatedForts3 ? { fortitudeForts3: validatedForts3 } : {}),
      fortitudeTags: dedupeFortitudeTags(prev.fortitudeTags ?? [], validatedTags),
      status: "active",
      updatedAt: nowMs,
    };
  } else {
    nextContacts.unshift({
      id: matchedReq?.contactId || makeContactId(),
      name: contactName,
      ...(matchedReq?.recipientEmail ? { email: matchedReq.recipientEmail } : {}),
      ...(validatedEvm ? { evmAddress: validatedEvm } : {}),
      ...(validatedForts3 ? { fortitudeForts3: validatedForts3 } : {}),
      fortitudeTags: validatedTags,
      status: "active",
      createdAt: nowMs,
      updatedAt: nowMs,
    });
  }

  return {
    contacts: nextContacts,
    pendingAddressRequests: nextReqs,
    mergedCount: validCount,
    rejectedCount: 0,
    contactName,
  };
}

// --- Deep-Link Location Extraction & SessionStorage Persistence ---

export function extractConnectTokenFromLocation(loc: {
  pathname: string;
  search: string;
  hash: string;
}): { hadConnectPath: boolean; token: string | null; error: string | null; cleanUrl: string } {
  const m = /^\/connect\/([^/?#]+)\/?$/.exec(loc.pathname || "");
  if (!m) {
    return {
      hadConnectPath: false,
      token: null,
      error: null,
      cleanUrl: `${loc.pathname || "/"}${loc.search}${loc.hash}`,
    };
  }
  const raw = decodeURIComponent(m[1]).trim();
  if (!isValidConnectToken(raw)) {
    return {
      hadConnectPath: true,
      token: null,
      error: "Invalid Honeypot address request link format.",
      cleanUrl: "/",
    };
  }
  return {
    hadConnectPath: true,
    token: raw,
    error: null,
    cleanUrl: "/",
  };
}

export function extractVerifyEmailTokenFromLocation(loc: {
  pathname: string;
  search: string;
  hash: string;
}): { hadVerifyParam: boolean; token: string | null; cleanUrl: string } {
  const sp = new URLSearchParams(loc.search.startsWith("?") ? loc.search.slice(1) : loc.search);
  const action = (sp.get("action") || "").trim().toLowerCase();
  if (action !== "verify-email") {
    return {
      hadVerifyParam: false,
      token: null,
      cleanUrl: `${loc.pathname || "/"}${loc.search}${loc.hash}`,
    };
  }
  const token = (sp.get("token") || "").trim() || null;
  sp.delete("action");
  sp.delete("token");
  const qs = sp.toString();
  return {
    hadVerifyParam: true,
    token,
    cleanUrl: `${loc.pathname || "/"}${qs ? `?${qs}` : ""}${loc.hash || ""}`,
  };
}

export function extractApproveAddressBatchFromLocation(loc: {
  pathname: string;
  search: string;
  hash: string;
}): { hadBatchParam: boolean; batchId: string | null; cleanUrl: string } {
  const sp = new URLSearchParams(loc.search.startsWith("?") ? loc.search.slice(1) : loc.search);
  const action = (sp.get("action") || "").trim().toLowerCase();
  if (action !== "approve-address-requests") {
    return {
      hadBatchParam: false,
      batchId: null,
      cleanUrl: `${loc.pathname || "/"}${loc.search}${loc.hash}`,
    };
  }
  const batchId = (sp.get("batch") || sp.get("id") || "").trim() || null;
  return {
    hadBatchParam: true,
    batchId,
    cleanUrl: `${loc.pathname || "/"}${loc.search}${loc.hash}`,
  };
}

export function savePendingVerifyEmailToken(token: string): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.setItem(PENDING_VERIFY_EMAIL_TOKEN_KEY, token);
    }
  } catch {}
}

export function loadPendingVerifyEmailToken(): string | null {
  try {
    if (typeof sessionStorage === "undefined") return null;
    const raw = sessionStorage.getItem(PENDING_VERIFY_EMAIL_TOKEN_KEY);
    return raw && raw.startsWith("emv_") ? raw : null;
  } catch {
    return null;
  }
}

export function clearPendingVerifyEmailToken(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(PENDING_VERIFY_EMAIL_TOKEN_KEY);
    }
  } catch {}
}

export async function sha256EmailHex(email: string): Promise<string> {
  const norm = email.trim().toLowerCase();
  const data = new TextEncoder().encode(norm);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function savePendingConnectToken(token: string): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.setItem(PENDING_CONNECT_TOKEN_KEY, token);
    }
  } catch {}
}

export function loadPendingConnectToken(): string | null {
  try {
    if (typeof sessionStorage === "undefined") return null;
    const raw = sessionStorage.getItem(PENDING_CONNECT_TOKEN_KEY);
    if (!raw || !isValidConnectToken(raw)) {
      sessionStorage.removeItem(PENDING_CONNECT_TOKEN_KEY);
      return null;
    }
    return raw;
  } catch {
    return null;
  }
}

export function clearPendingConnectToken(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(PENDING_CONNECT_TOKEN_KEY);
    }
  } catch {}
}

// --- Shareable Messages, Social Links & Bulk CSV/TSV Parsing / Export ---

export function describeAddressRequestItem(item: AddressRequestItem): string {
  const known =
    item.kind === "fortitude_tag40" && item.contract
      ? getKnownFortitudeContract(item.contract, item.chainId)
      : null;
  const title =
    item.label ||
    known?.name ||
    (item.kind === "evm"
      ? item.tokenSymbol
        ? `${item.tokenSymbol} (EVM 0x…)`
        : "EVM Address (0x…)"
      : item.kind === "fortitude_native"
        ? "Fortitude Native FORT (forts3:)"
        : "Fortitude Contract Tag40 (ft1…)");
  const parts = [title];
  if (item.amount) parts.push(`(${item.amount})`);
  if (item.chainName) {
    parts.push(`on ${item.chainName}`);
  } else if (item.chainId) {
    parts.push(
      item.chainId === 4314
        ? "on Fortitude Maranaia"
        : item.chainId === 4134
          ? "on Fortitude Mainnet"
          : `on Chain ${item.chainId}`
    );
  }
  return parts.join(" ");
}

export function buildShareableRequestMessage(args: {
  contactName?: string;
  requesterName?: string;
  items: AddressRequestItem[];
  url: string;
  note?: string;
}): string {
  const greeting = args.contactName?.trim() ? `Hi ${args.contactName.trim()},` : "Hi,";
  const lines = [
    greeting,
    `Please share your wallet address(es) via Honeypot:`,
    ...args.items.map((it) => `• ${describeAddressRequestItem(it)}`),
  ];
  if (args.note?.trim()) {
    lines.push("", `Note: ${args.note.trim()}`);
  }
  lines.push("", `Approve securely here (expires in 90 days): ${args.url}`);
  return lines.join("\n");
}

export function buildXShareUrl(message: string): string {
  return `https://x.com/intent/tweet?text=${encodeURIComponent(message)}`;
}

export function buildTelegramShareUrl(url: string, message: string): string {
  return `https://t.me/share/url?url=${encodeURIComponent(url)}&text=${encodeURIComponent(message)}`;
}

export function buildBulkExportTsv(
  rows: Array<{
    contactName: string;
    recipientEmail?: string;
    url: string;
    message: string;
  }>
): string {
  const esc = (s: string) => s.replace(/\t/g, " ").replace(/\r?\n/g, " | ");
  const header = "Name\tEmail\tShort Link\tMessage";
  const body = rows.map(
    (r) => `${esc(r.contactName)}\t${esc(r.recipientEmail || "")}\t${esc(r.url)}\t${esc(r.message)}`
  );
  return [header, ...body].join("\n");
}

export interface ParsedBulkRecipientRow {
  contactName: string;
  recipientEmail?: string;
  channel: "email" | "social" | "link";
  amountOrNote?: string;
}

/**
 * Parses CSV or TSV rows pasted from Google Sheets / Excel:
 * `Name, Email (optional), Channel (email|social|link, optional), Amount/Note (optional)`
 */
export function parseBulkRecipientsCsvTsv(raw: string): ParsedBulkRecipientRow[] {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const out: ParsedBulkRecipientRow[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const delim = line.includes("\t") ? "\t" : ",";
    const cols = line.split(delim).map((c) => c.trim().replace(/^"(.*)"$/, "$1").trim());
    if (i === 0 && /^name$/i.test(cols[0] || "")) {
      continue; // skip header row
    }
    const contactName = cleanContactDisplayName(cols[0] || "");
    if (!contactName) continue;
    const rawEmail = cols[1] || "";
    const recipientEmail = isValidEmailClient(rawEmail) ? rawEmail.toLowerCase() : undefined;
    const rawChan = (cols[2] || "").toLowerCase();
    const channel: "email" | "social" | "link" =
      rawChan === "email" || rawChan === "social" || rawChan === "link"
        ? rawChan
        : recipientEmail
          ? "email"
          : "link";
    const amountOrNote = cols[3] ? cols.slice(3).join(", ").trim() : undefined;
    out.push({
      contactName,
      ...(recipientEmail ? { recipientEmail } : {}),
      channel,
      ...(amountOrNote ? { amountOrNote } : {}),
    });
  }
  return out;
}

// --- API Clients ---

export interface PublicConnectDescriptor {
  token: string;
  requesterName: string;
  requesterEmailVerified: boolean;
  contactName: string;
  note?: string;
  items: AddressRequestItem[];
  inboxPubKeyJwk: JsonWebKey;
  webhookHost?: string;
  webhookUrl?: string;
  userData?: string;
  expiresAtMs: number;
  status: "pending" | "approved" | "rejected" | "expired";
}

export async function createConnectBatchApi(
  args: {
    vaultId: string;
    authToken: string;
    inboxPubKeyJwk: JsonWebKey;
    requesterName: string;
    requesterEmail?: string;
    requests: Array<{
      contactName: string;
      note?: string;
      items: AddressRequestItem[];
      webhookUrl?: string;
      userData?: string;
    }>;
  },
  fetchFn: typeof fetch = fetch
): Promise<{
  ok: true;
  requests: Array<{
    index: number;
    contactName: string;
    token: string;
    url: string;
    expiresAtMs: number;
  }>;
}> {
  const res = await fetchFn("/api/connect/create-batch", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to create address request link(s) (HTTP ${res.status})`);
  }
  return data;
}

export async function fetchConnectRequestApi(
  token: string,
  fetchFn: typeof fetch = fetch
): Promise<{ statusCode: number; data?: PublicConnectDescriptor; error?: string; expired?: boolean }> {
  const res = await fetchFn(`/api/connect/${encodeURIComponent(token)}`, {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
    headers: { accept: "application/json" },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 410) {
    return {
      statusCode: 410,
      expired: true,
      error: data?.error || "This address request link has expired.",
    };
  }
  if (!res.ok) {
    return {
      statusCode: res.status,
      error: data?.error || `Failed to load address request (HTTP ${res.status})`,
    };
  }
  return { statusCode: 200, data: data as PublicConnectDescriptor };
}

export async function respondConnectRequestApi(
  token: string,
  body:
    | { action: "reject" }
    | {
        action: "approve";
        encryptedPayload: ConnectEncryptedEnvelope;
        webhookItems?: ConnectApprovedAddressItem[];
      },
  fetchFn: typeof fetch = fetch
): Promise<{
  ok: true;
  status: "approved" | "rejected";
  webhookDelivered?: boolean;
  webhookStatus?: number;
  webhookError?: string;
}> {
  const res = await fetchFn(`/api/connect/${encodeURIComponent(token)}/respond`, {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to submit response (HTTP ${res.status})`);
  }
  return data;
}

export interface ConnectInboxEntry {
  sk: string;
  token: string;
  status: "approved" | "rejected";
  respondedAtMs: number;
  encryptedPayload?: ConnectEncryptedEnvelope;
}

export async function fetchConnectInboxApi(
  args: { vaultId: string; authToken: string },
  fetchFn: typeof fetch = fetch
): Promise<ConnectInboxEntry[]> {
  const res = await fetchFn("/api/connect/inbox", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to fetch inbox (HTTP ${res.status})`);
  }
  return Array.isArray(data.entries) ? data.entries : [];
}

export async function ackConnectInboxApi(
  args: { vaultId: string; authToken: string; sks: string[] },
  fetchFn: typeof fetch = fetch
): Promise<number> {
  if (args.sks.length === 0) return 0;
  const res = await fetchFn("/api/connect/inbox/ack", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to acknowledge inbox entries (HTTP ${res.status})`);
  }
  return Number(data.deleted ?? 0);
}

export interface ServerVerifiedEmailHashEntry {
  emailHash: string;
  verifiedAtMs: number;
}

export async function fetchEmailStatusApi(
  args: { vaultId: string; authToken: string; email?: string },
  fetchFn: typeof fetch = fetch
): Promise<{
  verified: boolean;
  hasVerifiedEmail: boolean;
  sesConfigured: boolean;
  verifiedAtMs?: number;
  emailHash?: string;
  verifiedEmails: ServerVerifiedEmailHashEntry[];
}> {
  const res = await fetchFn("/api/email/status", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to check email status (HTTP ${res.status})`);
  }
  const verifiedEmails: ServerVerifiedEmailHashEntry[] = Array.isArray(data.verifiedEmails)
    ? data.verifiedEmails
        .filter((e: any) => typeof e?.emailHash === "string" && e.emailHash.length > 0)
        .map((e: any) => ({
          emailHash: String(e.emailHash),
          verifiedAtMs: typeof e.verifiedAtMs === "number" ? e.verifiedAtMs : Date.now(),
        }))
    : typeof data.emailHash === "string" && data.emailHash.length > 0
      ? [{ emailHash: data.emailHash, verifiedAtMs: Number(data.verifiedAtMs) || Date.now() }]
      : [];
  return {
    verified: Boolean(data.verified),
    hasVerifiedEmail: Boolean(data.hasVerifiedEmail ?? data.verified ?? verifiedEmails.length > 0),
    sesConfigured: Boolean(data.sesConfigured),
    verifiedAtMs: typeof data.verifiedAtMs === "number" ? data.verifiedAtMs : undefined,
    emailHash: typeof data.emailHash === "string" ? data.emailHash : undefined,
    verifiedEmails,
  };
}

export async function startEmailVerifyApi(
  args: { vaultId: string; authToken: string; email: string; displayName?: string },
  fetchFn: typeof fetch = fetch
): Promise<{ sent: true; expiresAtMs: number }> {
  const res = await fetchFn("/api/email/verify/start", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to start email verification (HTTP ${res.status})`);
  }
  return data;
}

export async function confirmEmailVerifyApi(
  args:
    | { token: string; vaultId?: string; authToken?: string }
    | { vaultId: string; authToken: string; email: string; code: string },
  fetchFn: typeof fetch = fetch
): Promise<{
  verified: true;
  verifiedAtMs: number;
  emailHash?: string;
  alreadyVerified?: boolean;
  verifiedEmails?: ServerVerifiedEmailHashEntry[];
}> {
  const res = await fetchFn("/api/email/verify/confirm", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to confirm email verification (HTTP ${res.status})`);
  }
  return data;
}

export async function unlinkEmailApi(
  args: { vaultId: string; authToken: string; email?: string; emailHash?: string },
  fetchFn: typeof fetch = fetch
): Promise<{ remainingCount: number; verifiedEmails: ServerVerifiedEmailHashEntry[] }> {
  const res = await fetchFn("/api/email/unlink", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to unlink email (HTTP ${res.status})`);
  }
  return {
    remainingCount: Number(data.remainingCount ?? 0),
    verifiedEmails: Array.isArray(data.verifiedEmails) ? data.verifiedEmails : [],
  };
}

export async function sendRequestEmailApi(
  args: {
    vaultId: string;
    authToken: string;
    senderEmail: string;
    senderName?: string;
    token: string;
    recipientEmail: string;
  },
  fetchFn: typeof fetch = fetch
): Promise<{ sent: true; messageId: string }> {
  const res = await fetchFn("/api/email/send-request", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to send email (HTTP ${res.status})`);
  }
  return data;
}

export async function sendRequestEmailBatchApi(
  args: {
    vaultId: string;
    authToken: string;
    senderEmail: string;
    senderName?: string;
    requests: Array<{ token: string; recipientEmail: string }>;
  },
  fetchFn: typeof fetch = fetch
): Promise<{
  sentCount: number;
  results: Array<{ token: string; ok: boolean; messageId?: string; error?: string }>;
}> {
  const res = await fetchFn("/api/email/send-request-batch", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(args),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data?.ok) {
    throw new Error(data?.error || `Failed to send batch emails (HTTP ${res.status})`);
  }
  return data;
}
