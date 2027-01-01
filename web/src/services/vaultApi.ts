/**
 * Honeypot — Zero-Knowledge Cloud Vault Sync & Split-Key Browser Sessions backed by `solid:db`
 *
 * - Stores ONLY WebAuthn PRF AES-256-GCM encrypted ciphertexts in `solid:db` (DynamoDB)
 *   plus a local encrypted mirror in `localStorage` so the user can always unlock even if offline.
 * - Tab-scoped session continuity stores ONLY an AES-256-GCM wrapped session envelope + opaque
 *   random API session token in `sessionStorage`; the server holds the complementary `wrapSecret`
 *   in `solid:db` with TTL & instant lock revocation so the raw vault encryption key NEVER sits
 *   in `sessionStorage` or on the server.
 */

import type { EncryptedVaultEnvelope, WrappedSessionSecrets } from "../crypto/passkey";

export const LOCAL_VAULT_KEY = "honeypot:encrypted_vault:v1";
export const LOCAL_VAULT_BY_CRED_PREFIX = "honeypot:encrypted_vault:v1:cred:";
const SESSION_STORAGE_KEY = "honeypot:session:v1";

export interface StoredVaultRecord {
  vaultId: string;
  credentialId?: string;
  seedFingerprint?: string;
  envelope: EncryptedVaultEnvelope;
  updatedAt: number;
}

export interface StoredSessionRecord {
  version: 1;
  sessionId: string;
  sessionToken: string;
  vaultId: string;
  credentialId?: string;
  wrappedSession: WrappedSessionSecrets;
  expiresAt: number;
}

export function loadLocalVaultRecord(): StoredVaultRecord | null {
  try {
    const raw = localStorage.getItem(LOCAL_VAULT_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as StoredVaultRecord;
  } catch {
    return null;
  }
}

export function loadLocalVaultRecordForCredential(credentialId?: string): StoredVaultRecord | null {
  if (!credentialId) return loadLocalVaultRecord();
  try {
    const perCred = localStorage.getItem(`${LOCAL_VAULT_BY_CRED_PREFIX}${credentialId}`);
    if (perCred) {
      const parsed = JSON.parse(perCred) as StoredVaultRecord;
      if (parsed && (!parsed.credentialId || parsed.credentialId === credentialId)) {
        return parsed;
      }
    }
  } catch {}
  const fallback = loadLocalVaultRecord();
  if (fallback && fallback.credentialId === credentialId) {
    return fallback;
  }
  return null;
}

export function saveLocalVaultRecord(rec: StoredVaultRecord): void {
  try {
    const serialized = JSON.stringify(rec);
    localStorage.setItem(LOCAL_VAULT_KEY, serialized);
    if (rec.credentialId) {
      localStorage.setItem(`${LOCAL_VAULT_BY_CRED_PREFIX}${rec.credentialId}`, serialized);
    }
  } catch {
    // ignore quota errors in private browsing
  }
}

export function clearLocalVaultRecord(): void {
  try {
    localStorage.removeItem(LOCAL_VAULT_KEY);
  } catch {}
}

export function loadSessionStorageRecord(): StoredSessionRecord | null {
  try {
    if (typeof sessionStorage === "undefined") return null;
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredSessionRecord;
    if (
      !parsed ||
      parsed.version !== 1 ||
      typeof parsed.sessionId !== "string" ||
      typeof parsed.sessionToken !== "string" ||
      typeof parsed.vaultId !== "string" ||
      !parsed.wrappedSession
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function saveSessionStorageRecord(rec: StoredSessionRecord): void {
  try {
    if (typeof sessionStorage === "undefined") return;
    sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(rec));
  } catch {}
}

export function clearSessionStorageRecord(): void {
  try {
    if (typeof sessionStorage === "undefined") return;
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch {}
}

/**
 * Reconciles a cloud vault record with the local mirror so a stale cloud snapshot
 * (e.g. from an earlier transient sync failure) NEVER overwrites newer local edits.
 */
export function reconcileVaultRecords(
  cloudRec: StoredVaultRecord | null,
  localRec: StoredVaultRecord | null,
  expectedCredentialId?: string
): { record: StoredVaultRecord | null; needsCloudPush: boolean } {
  const localMatches =
    localRec !== null &&
    ((cloudRec !== null && localRec.vaultId === cloudRec.vaultId) ||
      (expectedCredentialId !== undefined && localRec.credentialId === expectedCredentialId) ||
      (cloudRec === null && expectedCredentialId === undefined));

  if (cloudRec && localMatches && localRec) {
    const localTs = Number(localRec.updatedAt) || 0;
    const cloudTs = Number(cloudRec.updatedAt) || 0;
    if (localTs > cloudTs) {
      return { record: localRec, needsCloudPush: true };
    }
    saveLocalVaultRecord(cloudRec);
    return { record: cloudRec, needsCloudPush: false };
  }
  if (cloudRec) {
    saveLocalVaultRecord(cloudRec);
    return { record: cloudRec, needsCloudPush: false };
  }
  if (localMatches && localRec) {
    return { record: localRec, needsCloudPush: true };
  }
  return { record: null, needsCloudPush: false };
}

export async function pushEncryptedVaultToCloud(params: {
  vaultId: string;
  credentialId?: string;
  seedFingerprint?: string;
  authHash: string;
  authToken: string;
  previousAuthToken?: string;
  envelope: EncryptedVaultEnvelope;
  updatedAt: number;
  expectedUpdatedAt?: number;
}): Promise<{ ok: boolean; synced: boolean; conflict?: boolean; error?: string }> {
  // Never sync a legacy PBKDF2-encrypted vault back to the server (`Grok WALLET-005`)!
  if (
    params.envelope.scheme === "passphrase-pbkdf2-aes256gcm" ||
    params.envelope.scheme === "passphrase-pbkdf2-hkdf-aes256gcm"
  ) {
    throw new Error(
      "Security block: refusing to sync a legacy PBKDF2-encrypted vault; upgrade encryption to Argon2id first."
    );
  }

  const persistLocalIfNewer = () => {
    const existing = loadLocalVaultRecordForCredential(params.credentialId);
    if (
      existing &&
      existing.vaultId === params.vaultId &&
      (Number(existing.updatedAt) || 0) > params.updatedAt
    ) {
      return;
    }
    saveLocalVaultRecord({
      vaultId: params.vaultId,
      credentialId: params.credentialId,
      seedFingerprint: params.seedFingerprint,
      envelope: params.envelope,
      updatedAt: params.updatedAt,
    });
  };

  const bodyStr = JSON.stringify(params);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch("/api/vault/put", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: bodyStr,
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data?.ok) {
        persistLocalIfNewer();
        return { ok: true, synced: true };
      }
      if (res.status === 409) {
        // Never overwrite localStorage with stale ciphertext when server detects a newer revision!
        return {
          ok: false,
          synced: false,
          conflict: true,
          error: data?.error || "cloud vault has a newer update",
        };
      }
      if (res.status === 429 && attempt === 0) {
        await new Promise((r) => setTimeout(r, 1200));
        continue;
      }
      persistLocalIfNewer();
      return { ok: false, synced: false, error: data?.error || `HTTP ${res.status}` };
    } catch (err: any) {
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
      persistLocalIfNewer();
      return { ok: false, synced: false, error: err?.message || "cloud sync unreachable" };
    }
  }
  persistLocalIfNewer();
  return { ok: false, synced: false, error: "cloud sync failed" };
}

export async function fetchEncryptedVaultFromCloud(query: {
  vaultId?: string;
  credentialId?: string;
  seedFingerprint?: string;
  authToken: string;
}): Promise<StoredVaultRecord | null> {
  try {
    const res = await fetch("/api/vault/get", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(query),
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data?.found && data?.vault?.envelope) {
      return {
        vaultId: data.vault.vaultId,
        credentialId: data.vault.credentialId,
        seedFingerprint: data.vault.seedFingerprint,
        envelope: data.vault.envelope,
        updatedAt: data.vault.updatedAt ?? Date.now(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function deleteEncryptedVaultFromCloud(params: {
  vaultId: string;
  authToken: string;
}): Promise<{ ok: boolean; deleted: boolean; error?: string }> {
  try {
    const res = await fetch("/api/vault/delete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.ok) {
      return { ok: false, deleted: false, error: data?.error || `HTTP ${res.status}` };
    }
    return { ok: true, deleted: Boolean(data.deleted) };
  } catch (err: any) {
    return { ok: false, deleted: false, error: err?.message || "cloud delete unreachable" };
  }
}

export async function createApiSession(params: {
  vaultId: string;
  authToken: string;
  ttlSeconds?: number;
}): Promise<{
  sessionId: string;
  sessionToken: string;
  wrapSecret: string;
  expiresAt: number;
  maxExpiresAt?: number;
} | null> {
  try {
    const cappedTtl = Math.max(60, Math.min(3600, Math.floor(params.ttlSeconds ?? 900)));
    const res = await fetch("/api/session/create", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...params, ttlSeconds: cappedTtl }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (
      data?.ok &&
      typeof data.sessionId === "string" &&
      typeof data.sessionToken === "string" &&
      typeof data.wrapSecret === "string"
    ) {
      return {
        sessionId: data.sessionId,
        sessionToken: data.sessionToken,
        wrapSecret: data.wrapSecret,
        expiresAt: Number(data.expiresAt) || Date.now() + 900_000,
        maxExpiresAt: typeof data.maxExpiresAt === "number" ? data.maxExpiresAt : undefined,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function resumeApiSession(params: {
  sessionId: string;
  sessionToken: string;
}): Promise<{
  vaultId: string;
  wrapSecret: string;
  expiresAt: number;
  maxExpiresAt?: number;
} | null> {
  try {
    const res = await fetch("/api/session/resume", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data?.ok && typeof data.vaultId === "string" && typeof data.wrapSecret === "string") {
      return {
        vaultId: data.vaultId,
        wrapSecret: data.wrapSecret,
        expiresAt: Number(data.expiresAt) || Date.now() + 900_000,
        maxExpiresAt: typeof data.maxExpiresAt === "number" ? data.maxExpiresAt : undefined,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function revokeApiSession(params: {
  sessionId: string;
  sessionToken: string;
}): Promise<void> {
  try {
    await fetch("/api/session/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
      keepalive: true,
    });
  } catch {}
}

export interface McpTokenInfo {
  tokenHash: string;
  client_id: string;
  createdAtMs: number;
  expiresAtMs: number;
}

export async function listMcpTokens(params: {
  vaultId: string;
  authToken: string;
}): Promise<McpTokenInfo[]> {
  try {
    const res = await fetch("/api/mcp/tokens/list", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data?.tokens) ? data.tokens : [];
  } catch {
    return [];
  }
}

export async function revokeMcpTokens(params: {
  vaultId: string;
  authToken: string;
  tokenHash?: string;
  all?: boolean;
}): Promise<{ ok: boolean; revoked: number }> {
  try {
    const res = await fetch("/api/mcp/tokens/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    const data = await res.json().catch(() => ({}));
    return { ok: Boolean(res.ok && data?.ok), revoked: Number(data?.revoked) || 0 };
  } catch {
    return { ok: false, revoked: 0 };
  }
}

export async function deleteMcpProfileAndTokens(params: {
  vaultId: string;
  authToken: string;
}): Promise<{ ok: boolean; revokedTokens: number }> {
  try {
    const res = await fetch("/api/mcp/profile/delete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    const data = await res.json().catch(() => ({}));
    return {
      ok: Boolean(res.ok && data?.ok),
      revokedTokens: Number(data?.revokedTokens) || 0,
    };
  } catch {
    return { ok: false, revokedTokens: 0 };
  }
}
