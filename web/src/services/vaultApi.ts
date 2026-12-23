/**
 * Honeypot — Zero-Knowledge Cloud Vault Sync backed by Solid Hosted `solid:db`
 *
 * Stores ONLY WebAuthn PRF AES-256-GCM encrypted ciphertexts in `solid:db` (DynamoDB)
 * plus a local encrypted mirror in `localStorage` so the user can always unlock even if offline.
 * Plaintext seed phrases and private keys NEVER touch storage or the network.
 */

import type { EncryptedVaultEnvelope } from "../crypto/passkey";

const LOCAL_VAULT_KEY = "honeypot:encrypted_vault:v1";

export interface StoredVaultRecord {
  vaultId: string;
  credentialId?: string;
  seedFingerprint?: string;
  envelope: EncryptedVaultEnvelope;
  updatedAt: number;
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

export function saveLocalVaultRecord(rec: StoredVaultRecord): void {
  localStorage.setItem(LOCAL_VAULT_KEY, JSON.stringify(rec));
}

export function clearLocalVaultRecord(): void {
  localStorage.removeItem(LOCAL_VAULT_KEY);
}

export async function pushEncryptedVaultToCloud(params: {
  vaultId: string;
  credentialId?: string;
  seedFingerprint?: string;
  authHash: string;
  authToken?: string;
  previousAuthToken?: string;
  envelope: EncryptedVaultEnvelope;
  updatedAt: number;
}): Promise<{ ok: boolean; synced: boolean; error?: string }> {
  saveLocalVaultRecord({
    vaultId: params.vaultId,
    credentialId: params.credentialId,
    seedFingerprint: params.seedFingerprint,
    envelope: params.envelope,
    updatedAt: params.updatedAt,
  });

  try {
    const res = await fetch("/api/vault/put", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    const data = await res.json();
    if (!res.ok || !data?.ok) {
      return { ok: false, synced: false, error: data?.error || `HTTP ${res.status}` };
    }
    return { ok: true, synced: true };
  } catch (err: any) {
    return { ok: false, synced: false, error: err?.message || "cloud sync unreachable" };
  }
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
      const rec: StoredVaultRecord = {
        vaultId: data.vault.vaultId,
        credentialId: data.vault.credentialId,
        seedFingerprint: data.vault.seedFingerprint,
        envelope: data.vault.envelope,
        updatedAt: data.vault.updatedAt ?? Date.now(),
      };
      saveLocalVaultRecord(rec);
      return rec;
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
