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

export const NOTE_SYNC_PAGE_LIMIT = 1000;
export const MAX_EPOCH_LEAVES = 1_048_576;

const IDB_NAME = "honeypot-fort-note-sync-v1";
const IDB_STORE = "public_commitments";

interface PersistedCommitmentsRecord {
  key: string;
  epoch: number;
  count: number;
  packed: Uint8Array;
  updatedAt: number;
}

export interface VolatileAccountNoteState {
  epoch: number;
  lastScannedCursor: number;
  ownedNotes: Map<number, OwnedShieldedNote>;
  spentNullifiers: Set<string>;
}

const memoryCommitments = new Map<string, PersistedCommitmentsRecord>();
const volatileAccountState = new Map<string, VolatileAccountNoteState>();

export function chainCacheKey(chainId: number, genesisHash?: string): string {
  const g = (genesisHash ?? "").replace(/^0x/i, "").toLowerCase();
  return `${chainId}:${g || "default"}`;
}

export function accountCacheKey(chainId: number, genesisHash: string | undefined, displayId: string): string {
  return `${chainCacheKey(chainId, genesisHash)}:${displayId.toLowerCase()}`;
}

export function clearVolatileNoteSyncCache(): void {
  for (const state of volatileAccountState.values()) {
    state.ownedNotes.clear();
    state.spentNullifiers.clear();
  }
  volatileAccountState.clear();
}

export function getVolatileAccountNoteState(
  chainId: number,
  genesisHash: string | undefined,
  displayId: string,
  epoch: number
): VolatileAccountNoteState {
  const key = accountCacheKey(chainId, genesisHash, displayId);
  let cur = volatileAccountState.get(key);
  if (!cur || cur.epoch !== epoch) {
    cur = {
      epoch,
      lastScannedCursor: 0,
      ownedNotes: new Map(),
      spentNullifiers: new Set(),
    };
    volatileAccountState.set(key, cur);
  }
  return cur;
}

function openIdb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: "key" });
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
  const key = chainCacheKey(chainId, genesisHash);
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
  const key = chainCacheKey(chainId, genesisHash);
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
