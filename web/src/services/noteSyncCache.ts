/**
 * Honeypot — Persistent Cursor-Based Fortitude Note Commitment Cache & Volatile Session Scanner
 *
 * Security & Scalability Design (`v0.7.0`, lifting the 40k-note scan ceiling):
 * 1. **Public commitments ONLY in IndexedDB:** Persists only public on-chain 32-byte note
 *    commitments (`N * 32` packed bytes), `epoch`, and `nextCursor` in IndexedDB keyed by
 *    `(chainId, genesisHash)`. Zero private keys, plaintext note values, blindings, or
 *    shared secrets ever touch IndexedDB or localStorage!
 * 2. **Volatile RAM session state for decrypted notes:** Decrypted `OwnedShieldedNote[]`,
 *    per-account `lastScannedCursor`, and known `spentNullifiers` stay strictly in volatile
 *    memory and are wiped immediately on `clearVolatileNoteSyncCache()` (called on wallet lock).
 * 3. **Zero 40k cap:** Paginates incrementally from `cursor` in 1,000-note batches up to the
 *    full depth-20 epoch capacity (`1,048,576` leaves) with automatic epoch rollover reset.
 */

import type { OwnedShieldedNote } from "../crypto/fortitude";

export const NOTE_SYNC_PAGE_LIMIT = 200;
export const MAX_EPOCH_LEAVES = 1_048_576;

const IDB_NAME = "honeypot-fort-note-sync-v3";
const IDB_STORE = "public_commitments";
const IDB_NULLIFIERS_STORE = "public_nullifiers";
export const NULLIFIER_IDB_CHUNK_SIZE = 4096;

interface PersistedCommitmentsRecord {
  key: string;
  epoch: number;
  count: number;
  packed: Uint8Array;
  updatedAt: number;
}

interface PersistedNullifiersRecord {
  key: string;
  lastHeight: number;
  nullifiers?: string[];
  chunkCount?: number;
  totalCount?: number;
  updatedAt: number;
}

export interface VolatileAccountNoteState {
  epoch: number;
  /** Per-epoch scan cursors so prior epochs remain tracked across note-tree rollovers (`WALLET-015`). */
  lastScannedCursorByEpoch: Map<number, number>;
  /** Owned notes keyed by `${noteEpoch}:${leaf_index}` so rollovers never wipe prior-epoch notes! */
  ownedNotes: Map<string, OwnedShieldedNote & { epoch?: number }>;
  spentNullifiers: Set<string>;
}

const memoryCommitments = new Map<string, PersistedCommitmentsRecord>();
const memoryNullifiers = new Map<string, { lastHeight: number; nullifiers: Set<string> }>();
const pendingSubmittedNullifiers = new Map<string, Map<string, number>>();
const volatileAccountState = new Map<string, VolatileAccountNoteState>();

const DEFAULT_PENDING_NULLIFIER_TTL_MS = 90_000;

export function chainCacheKey(chainId: number, genesisHash?: string): string {
  const g = (genesisHash ?? "").replace(/^0x/i, "").toLowerCase();
  return `${chainId}:${g || "default"}`;
}

export function epochCommitmentsCacheKey(
  chainId: number,
  genesisHash: string | undefined,
  epoch: number
): string {
  return `${chainCacheKey(chainId, genesisHash)}:e${epoch}`;
}

export function accountCacheKey(chainId: number, genesisHash: string | undefined, displayId: string): string {
  return `${chainCacheKey(chainId, genesisHash)}:${displayId.toLowerCase()}`;
}

export function clearVolatileNoteSyncCache(): void {
  for (const state of volatileAccountState.values()) {
    state.ownedNotes.clear();
    state.spentNullifiers.clear();
    state.lastScannedCursorByEpoch.clear();
  }
  volatileAccountState.clear();
  pendingSubmittedNullifiers.clear();
}

export function markSubmittedPublicNullifiers(
  chainId: number,
  genesisHash: string | undefined,
  nullifiers: Iterable<string>,
  ttlMs = DEFAULT_PENDING_NULLIFIER_TTL_MS
): void {
  const key = chainCacheKey(chainId, genesisHash);
  let map = pendingSubmittedNullifiers.get(key);
  if (!map) {
    map = new Map();
    pendingSubmittedNullifiers.set(key, map);
  }
  const expiresAt = Date.now() + ttlMs;
  for (const raw of nullifiers) {
    const clean = String(raw).trim().replace(/^0x/i, "").toLowerCase();
    if (/^[0-9a-f]{64}$/.test(clean)) {
      map.set(clean, expiresAt);
    }
  }
}

export function getPendingSubmittedPublicNullifiers(
  chainId: number,
  genesisHash: string | undefined
): Set<string> {
  const key = chainCacheKey(chainId, genesisHash);
  const map = pendingSubmittedNullifiers.get(key);
  const out = new Set<string>();
  if (!map) return out;
  const now = Date.now();
  for (const [nf, exp] of map.entries()) {
    if (exp > now) out.add(nf);
    else map.delete(nf);
  }
  return out;
}

export async function resetCachedPublicNullifiers(
  chainId: number,
  genesisHash: string | undefined
): Promise<void> {
  const key = chainCacheKey(chainId, genesisHash);
  memoryNullifiers.delete(key);
  pendingSubmittedNullifiers.delete(key);
  const acctPrefix = `${key}:`;
  for (const [ak, state] of volatileAccountState.entries()) {
    if (ak.startsWith(acctPrefix)) {
      state.spentNullifiers.clear();
    }
  }
  const db = await openIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_NULLIFIERS_STORE, "readwrite");
      const store = tx.objectStore(IDB_NULLIFIERS_STORE);
      store.delete(key);
      store.delete(`${key}:meta`);
      const range =
        typeof IDBKeyRange !== "undefined"
          ? IDBKeyRange.bound(`${key}:c`, `${key}:c\uffff`)
          : null;
      if (range) {
        store.delete(range);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
  db.close();
}

export function clearAllNoteSyncCachesForTests(): void {
  clearVolatileNoteSyncCache();
  memoryCommitments.clear();
  memoryNullifiers.clear();
}

export function getVolatileAccountNoteState(
  chainId: number,
  genesisHash: string | undefined,
  displayId: string,
  epoch: number
): VolatileAccountNoteState {
  const key = accountCacheKey(chainId, genesisHash, displayId);
  let cur = volatileAccountState.get(key);
  if (!cur) {
    cur = {
      epoch,
      lastScannedCursorByEpoch: new Map(),
      ownedNotes: new Map(),
      spentNullifiers: new Set(),
    };
    volatileAccountState.set(key, cur);
  } else if (epoch > cur.epoch) {
    // Advance active epoch WITHOUT clearing prior-epoch ownedNotes (`WALLET-015`)!
    cur.epoch = epoch;
  }
  return cur;
}

function openIdb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 2);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: "key" });
        }
        if (!db.objectStoreNames.contains(IDB_NULLIFIERS_STORE)) {
          db.createObjectStore(IDB_NULLIFIERS_STORE, { keyPath: "key" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export async function loadCachedCommitments(
  chainId: number,
  genesisHash: string | undefined,
  epoch: number
): Promise<Uint8Array[]> {
  const key = epochCommitmentsCacheKey(chainId, genesisHash, epoch);
  const mem = memoryCommitments.get(key);
  if (mem && mem.epoch === epoch) {
    return unpackCommitments(mem.packed, mem.count);
  }
  const db = await openIdb();
  if (!db) return [];
  const rec = await new Promise<PersistedCommitmentsRecord | null>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve((req.result as PersistedCommitmentsRecord) ?? null);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  db.close();
  if (!rec || rec.epoch !== epoch || !(rec.packed instanceof Uint8Array)) {
    return [];
  }
  if (rec.packed.byteLength !== rec.count * 32) {
    return [];
  }
  memoryCommitments.set(key, rec);
  return unpackCommitments(rec.packed, rec.count);
}

export async function saveCachedCommitments(
  chainId: number,
  genesisHash: string | undefined,
  epoch: number,
  commitments: Uint8Array[]
): Promise<void> {
  const key = epochCommitmentsCacheKey(chainId, genesisHash, epoch);
  const packed = packCommitments(commitments);
  const rec: PersistedCommitmentsRecord = {
    key,
    epoch,
    count: commitments.length,
    packed,
    updatedAt: Date.now(),
  };
  memoryCommitments.set(key, rec);
  const db = await openIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(rec);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
  db.close();
}

/**
 * Loads public spent L1 nullifiers synced in bulk from blocks (chunked in IndexedDB, ZERO private data — `PRIVACY-004`, `WALLET-014`).
 */
export async function loadCachedPublicNullifiers(
  chainId: number,
  genesisHash: string | undefined
): Promise<{ lastHeight: number; nullifiers: Set<string> }> {
  const key = chainCacheKey(chainId, genesisHash);
  const mem = memoryNullifiers.get(key);
  if (mem) {
    return { lastHeight: mem.lastHeight, nullifiers: new Set(mem.nullifiers) };
  }
  const db = await openIdb();
  if (!db) return { lastHeight: 0, nullifiers: new Set() };
  const set = new Set<string>();
  let lastHeight = 0;
  try {
    const metaRec = await new Promise<PersistedNullifiersRecord | null>((resolve) => {
      try {
        const tx = db.transaction(IDB_NULLIFIERS_STORE, "readonly");
        const req = tx.objectStore(IDB_NULLIFIERS_STORE).get(`${key}:meta`);
        req.onsuccess = () => resolve((req.result as PersistedNullifiersRecord) ?? null);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
    if (metaRec && typeof metaRec.chunkCount === "number" && metaRec.chunkCount >= 0) {
      lastHeight = Number(metaRec.lastHeight) || 0;
      for (let c = 0; c < metaRec.chunkCount; c++) {
        const chunkRec = await new Promise<PersistedNullifiersRecord | null>((resolve) => {
          try {
            const tx = db.transaction(IDB_NULLIFIERS_STORE, "readonly");
            const req = tx.objectStore(IDB_NULLIFIERS_STORE).get(`${key}:c${c}`);
            req.onsuccess = () => resolve((req.result as PersistedNullifiersRecord) ?? null);
            req.onerror = () => resolve(null);
          } catch {
            resolve(null);
          }
        });
        if (chunkRec && Array.isArray(chunkRec.nullifiers)) {
          for (const nf of chunkRec.nullifiers) set.add(nf);
        }
      }
    } else {
      // Legacy unchunked record fallback
      const legacyRec = await new Promise<PersistedNullifiersRecord | null>((resolve) => {
        try {
          const tx = db.transaction(IDB_NULLIFIERS_STORE, "readonly");
          const req = tx.objectStore(IDB_NULLIFIERS_STORE).get(key);
          req.onsuccess = () => resolve((req.result as PersistedNullifiersRecord) ?? null);
          req.onerror = () => resolve(null);
        } catch {
          resolve(null);
        }
      });
      if (legacyRec && Array.isArray(legacyRec.nullifiers)) {
        lastHeight = Number(legacyRec.lastHeight) || 0;
        for (const nf of legacyRec.nullifiers) set.add(nf);
      }
    }
  } finally {
    db.close();
  }
  if (set.size > 0 || lastHeight > 0) {
    memoryNullifiers.set(key, { lastHeight, nullifiers: set });
  }
  return { lastHeight, nullifiers: new Set(set) };
}

export async function saveCachedPublicNullifiers(
  chainId: number,
  genesisHash: string | undefined,
  lastHeight: number,
  nullifiers: Set<string>
): Promise<void> {
  const key = chainCacheKey(chainId, genesisHash);
  memoryNullifiers.set(key, { lastHeight, nullifiers: new Set(nullifiers) });
  const db = await openIdb();
  if (!db) return;
  const all = Array.from(nullifiers);
  const chunkCount = Math.ceil(all.length / NULLIFIER_IDB_CHUNK_SIZE);
  const now = Date.now();
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_NULLIFIERS_STORE, "readwrite");
      const store = tx.objectStore(IDB_NULLIFIERS_STORE);
      store.delete(key);
      for (let c = 0; c < chunkCount; c++) {
        const slice = all.slice(c * NULLIFIER_IDB_CHUNK_SIZE, (c + 1) * NULLIFIER_IDB_CHUNK_SIZE);
        store.put({
          key: `${key}:c${c}`,
          lastHeight,
          nullifiers: slice,
          updatedAt: now,
        });
      }
      store.put({
        key: `${key}:meta`,
        lastHeight,
        chunkCount,
        totalCount: all.length,
        updatedAt: now,
      });
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
  db.close();
}

export function packCommitments(commitments: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(commitments.length * 32);
  for (let i = 0; i < commitments.length; i++) {
    if (commitments[i].length !== 32) {
      throw new Error(`Invalid commitment length at index ${i}: ${commitments[i].length}`);
    }
    out.set(commitments[i], i * 32);
  }
  return out;
}

export function unpackCommitments(packed: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = new Array(count);
  for (let i = 0; i < count; i++) {
    out[i] = packed.slice(i * 32, (i + 1) * 32);
  }
  return out;
}
