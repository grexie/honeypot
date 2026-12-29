/**
 * Honeypot — Unified EVM JSON-RPC, Fortitude Testnet RPC & Live USD Price Client
 *
 * All external traffic flows through Honeypot's Solid Hosted `/api/*` zero-trust egress proxy
 * so the browser adheres strictly to Solid Hosted's `default-src 'self'` CSP.
 */

import {
  computeLocalNoteMerklePath,
  FORTITUDE_TESTNET_ROSTER,
  parseJsonSafeBigInt,
  strictBftQuorum,
  verifyFinalityCertificate,
  verifyNoteMerklePath,
  type FinalityCertificateJson,
} from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import { encodeErc20Allowance, encodeErc20BalanceOf } from "../crypto/evm";
import {
  decodeFip4String,
  decodeU256Le,
  encodeFrc20BalanceOf,
  encodeFrc20IconUrl,
  ensureFortZkReady,
  getFortShieldedContractTag,
  scanFortOwnedNotes,
  stringifyFortJson,
  type FortitudeAccount,
  type FortTxEnvelope,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedNoteRecord,
  type ShieldedPaymentAddress,
  type ShieldedTxEnvelope,
} from "../crypto/fortitude";
import type { NetworkConfig } from "./networks";
import { syncFrc34AccountState } from "./frc34";
import {
  getVolatileAccountNoteState,
  loadCachedCommitments,
  MAX_EPOCH_LEAVES,
  NOTE_SYNC_PAGE_LIMIT,
  saveCachedCommitments,
} from "./noteSyncCache";
import { DEFAULT_FORT_TFRC20_ADDR, type TokenConfig } from "./tokens";

let rpcIdCounter = 1;

function sanitizeHttpError(label: string, status: number, rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return `${label} returned HTTP ${status}`;
  if (/^<!doctype|^<html|^<\?xml|<head>|<body/i.test(trimmed)) {
    const titleMatch = trimmed.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    const hint = titleMatch?.[1]?.replace(/\s+/g, " ").trim();
    return hint
      ? `${label} error (HTTP ${status}: ${hint})`
      : `${label} temporarily unavailable (HTTP ${status})`;
  }
  return trimmed.length > 220 ? `${trimmed.slice(0, 220)}…` : trimmed;
}

export async function evmRpcCall<T = any>(
  network: NetworkConfig,
  method: string,
  params: unknown[] = []
): Promise<T> {
  const res = await fetch("/api/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chainId: network.chainId,
      rpcUrl: network.rpcUrl,
      payload: {
        jsonrpc: "2.0",
        id: rpcIdCounter++,
        method,
        params,
      },
    }),
  });
  const text = await res.text();
  let data: any;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(sanitizeHttpError(`${network.shortName} RPC`, res.status, text));
  }
  if (!res.ok) {
    throw new Error(data?.error || data?.message || `${network.shortName} RPC HTTP ${res.status}`);
  }
  if (data?.error) {
    throw new Error(data.error.message || JSON.stringify(data.error));
  }
  return data.result as T;
}

export async function getEvmNativeBalance(
  network: NetworkConfig,
  address: `0x${string}`
): Promise<bigint> {
  const hex = await evmRpcCall<string>(network, "eth_getBalance", [address, "latest"]);
  return BigInt(hex || "0x0");
}

export async function getErc20Balance(
  network: NetworkConfig,
  tokenAddress: `0x${string}`,
  owner: `0x${string}`
): Promise<bigint> {
  const data = encodeErc20BalanceOf(owner);
  const res = await evmRpcCall<string>(network, "eth_call", [
    { to: tokenAddress, data },
    "latest",
  ]);
  if (!res || res === "0x") return 0n;
  return BigInt(res);
}

export async function getErc20Allowance(
  network: NetworkConfig,
  tokenAddress: `0x${string}`,
  owner: `0x${string}`,
  spender: `0x${string}`
): Promise<bigint> {
  const data = encodeErc20Allowance(owner, spender);
  const res = await evmRpcCall<string>(network, "eth_call", [
    { to: tokenAddress, data },
    "latest",
  ]);
  if (!res || res === "0x") return 0n;
  return BigInt(res);
}

export async function getEvmTxParams(
  network: NetworkConfig,
  from: `0x${string}`,
  tx: { to?: `0x${string}`; value?: bigint; data?: `0x${string}` }
): Promise<{
  nonce: number;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}> {
  const [nonceHex, gasPriceHex] = await Promise.all([
    evmRpcCall<string>(network, "eth_getTransactionCount", [from, "pending"]),
    evmRpcCall<string>(network, "eth_gasPrice", []),
  ]);
  const nonce = Number(BigInt(nonceHex || "0x0"));
  const basePrice = BigInt(gasPriceHex || "0x3b9aca00");
  let gas = 21_000n;
  try {
    const estHex = await evmRpcCall<string>(network, "eth_estimateGas", [
      {
        from,
        to: tx.to,
        value: tx.value ? `0x${tx.value.toString(16)}` : undefined,
        data: tx.data && tx.data !== "0x" ? tx.data : undefined,
      },
    ]);
    gas = (BigInt(estHex) * 125n) / 100n; // +25% safety margin
  } catch {
    gas = tx.data && tx.data !== "0x" ? 180_000n : 21_000n;
  }

  let priority = 1_000_000_000n;
  try {
    const prioHex = await evmRpcCall<string>(network, "eth_maxPriorityFeePerGas", []);
    if (prioHex) priority = BigInt(prioHex);
  } catch {
    priority = basePrice / 10n > 0n ? basePrice / 10n : 1_000_000_000n;
  }
  const maxFeePerGas = (basePrice * 135n) / 100n + priority;
  return { nonce, gas, maxFeePerGas, maxPriorityFeePerGas: priority };
}

export async function broadcastEvmRawTx(
  network: NetworkConfig,
  signedRawHex: `0x${string}`
): Promise<string> {
  return evmRpcCall<string>(network, "eth_sendRawTransaction", [signedRawHex]);
}

export async function waitForEvmTransactionReceipt(
  network: NetworkConfig,
  txHash: string,
  timeoutMs = 90_000
): Promise<{ status: string; blockNumber: string }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const receipt = await evmRpcCall<{ status?: string; blockNumber?: string } | null>(
      network,
      "eth_getTransactionReceipt",
      [txHash]
    ).catch(() => null);
    if (receipt && receipt.blockNumber) {
      if (receipt.status === "0x0") {
        throw new Error(`Approval transaction reverted on-chain (${txHash}).`);
      }
      return {
        status: receipt.status ?? "0x1",
        blockNumber: receipt.blockNumber,
      };
    }
    await new Promise((r) => setTimeout(r, 2500));
  }
  throw new Error(`Timed out waiting for confirmation of transaction ${txHash}.`);
}

// --- Fortitude Testnet RPC via `/api/fortitude` ---

export async function fortitudeApi<T = any>(
  network: NetworkConfig,
  path: string,
  options: { method?: "GET" | "POST"; body?: unknown; rawBody?: string } = {}
): Promise<T> {
  const method = options.method ?? "GET";
  const reqBody = options.rawBody
    ? `{"method":${JSON.stringify(method)},"path":${JSON.stringify(path)},"rpcUrl":${JSON.stringify(network.rpcUrl)},"body":${options.rawBody}}`
    : JSON.stringify({
        method,
        path,
        rpcUrl: network.rpcUrl,
        body: options.body,
      });
  // `[C2]` Bounded retry with exponential backoff on HTTP 503/429 for idempotent reads & `/call`
  const retryable = method === "GET" || path === "/call";
  const maxAttempts = retryable ? 3 : 1;
  let lastErr: Error | null = null;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      const res = await fetch("/api/fortitude", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: reqBody,
        signal: typeof AbortSignal !== "undefined" && "timeout" in AbortSignal ? AbortSignal.timeout(12_000) : undefined,
      });
      if ((res.status === 503 || res.status === 429) && attempt + 1 < maxAttempts) {
        const retryAfter = Number(res.headers.get("retry-after") || "0");
        const delayMs = retryAfter > 0 ? Math.min(retryAfter * 1000, 4000) : 450 * (1 << attempt);
        await new Promise((r) => setTimeout(r, delayMs));
        continue;
      }
      const text = await res.text();
      let data: any;
      try {
        data = parseJsonSafeBigInt(text);
      } catch {
        throw new Error(sanitizeHttpError("Fortitude RPC", res.status, text));
      }
      if (!res.ok) {
        throw new Error(data?.error || data?.message || `Fortitude RPC HTTP ${res.status}`);
      }
      return data as T;
    } catch (err: any) {
      lastErr = err instanceof Error ? err : new Error(String(err));
      if (attempt + 1 < maxAttempts) {
        await new Promise((r) => setTimeout(r, 450 * (1 << attempt)));
        continue;
      }
    }
  }
  throw lastErr ?? new Error("Fortitude RPC request failed");
}

export async function getFortitudeAccountState(
  network: NetworkConfig,
  fortAddress: string
): Promise<{ nonce: number; balance: bigint }> {
  const data = await fortitudeApi<{ nonce: number; balance: string | number }>(
    network,
    `/account/${encodeURIComponent(fortAddress)}`
  );
  return {
    nonce: Number(data.nonce ?? 0),
    balance: BigInt(data.balance ?? "0"),
  };
}

export async function listFortitudeNotes(
  network: NetworkConfig,
  from = 0,
  limit = 200
): Promise<ShieldedNoteRecord[]> {
  return fortitudeApi<ShieldedNoteRecord[]>(network, `/notes?from=${from}&limit=${limit}`);
}

export async function getFortitudeNoteMerklePath(
  network: NetworkConfig,
  leafIndex: number
): Promise<{ height?: number; note_root: string; path: NoteMerklePath }> {
  return fortitudeApi<{ height?: number; note_root: string; path: NoteMerklePath }>(
    network,
    `/note-path/${leafIndex}`
  );
}

export async function isFortitudeNullifierSpent(
  network: NetworkConfig,
  nullifierHex: string
): Promise<boolean> {
  const res = await fortitudeApi<{ spent: boolean }>(
    network,
    `/nullifier/${encodeURIComponent(nullifierHex.replace(/^0x/i, ""))}`
  );
  return Boolean(res?.spent);
}

interface CompactShieldedNoteRecord {
  leaf_index: number;
  commitment: string | number[];
}

interface NotesEnvelopeResponse<T> {
  epoch: number;
  from: number;
  limit: number;
  next_cursor: number;
  has_more: boolean;
  notes: T[];
}

function parseNoteCommitmentBytes(raw: string | number[] | Uint8Array): Uint8Array {
  const bytes =
    typeof raw === "string"
      ? hexToBytes(raw)
      : raw instanceof Uint8Array
        ? raw
        : Uint8Array.from(raw);
  if (bytes.length !== 32) {
    throw new Error(`Invalid note commitment length: ${bytes.length}`);
  }
  return bytes;
}

export async function listFortitudeCompactNotes(
  network: NetworkConfig,
  from = 0,
  limit = NOTE_SYNC_PAGE_LIMIT
): Promise<CompactShieldedNoteRecord[]> {
  return fortitudeApi<CompactShieldedNoteRecord[]>(
    network,
    `/notes?from=${from}&limit=${limit}&compact=1`
  );
}

/**
 * Fetches a cursor-paginated page of `/notes` (works seamlessly against both `v0.6.0` array
 * responses and `v0.7.0` `envelope=1` cursor responses).
 */
async function listFortitudeNotesCursorPage<T extends { leaf_index: number }>(
  network: NetworkConfig,
  cursor: number,
  limit: number,
  compact: boolean
): Promise<{ notes: T[]; nextCursor: number; hasMore: boolean; epoch?: number }> {
  const qs = `/notes?cursor=${cursor}&from=${cursor}&limit=${limit}${compact ? "&compact=1" : ""}&envelope=1`;
  const resp = await fortitudeApi<T[] | NotesEnvelopeResponse<T>>(network, qs);
  if (Array.isArray(resp)) {
    const nextCursor = resp.length > 0 ? resp[resp.length - 1].leaf_index + 1 : cursor;
    return {
      notes: resp,
      nextCursor,
      hasMore: resp.length >= limit && nextCursor > cursor,
    };
  }
  const notes = Array.isArray(resp?.notes) ? resp.notes : [];
  const nextCursor =
    typeof resp?.next_cursor === "number" && resp.next_cursor > cursor
      ? resp.next_cursor
      : notes.length > 0
        ? notes[notes.length - 1].leaf_index + 1
        : cursor;
  return {
    notes,
    nextCursor,
    hasMore: Boolean(resp?.has_more) && nextCursor > cursor,
    epoch: typeof resp?.epoch === "number" ? resp.epoch : undefined,
  };
}

/**
 * Incrementally syncs all public note commitments past 40,000+ notes using persistent IndexedDB
 * cursor checkpointing (`noteSyncCache.ts`) in 1,000-note pages up to full depth-20 epoch capacity.
 */
async function syncAllFortNoteCommitments(
  network: NetworkConfig,
  existing?: Uint8Array[],
  knownEpoch?: number
): Promise<Uint8Array[]> {
  let epoch = knownEpoch ?? 0;
  if (knownEpoch === undefined) {
    try {
      const st = await getFortitudeStatus(network);
      if (typeof st?.note_tree_epoch === "number") epoch = st.note_tree_epoch;
    } catch {
      // Fallback to epoch 0 when status unavailable
    }
  }
  const commitments =
    existing && existing.length > 0
      ? existing.slice()
      : await loadCachedCommitments(network.chainId, network.genesisHash, epoch);

  let cursor = commitments.length;
  let appended = false;
  while (cursor < MAX_EPOCH_LEAVES) {
    const page = await listFortitudeNotesCursorPage<CompactShieldedNoteRecord>(
      network,
      cursor,
      NOTE_SYNC_PAGE_LIMIT,
      true
    );
    if (page.epoch !== undefined && page.epoch !== epoch) {
      // Active note-tree epoch rolled over: reset active-epoch cursor cleanly.
      epoch = page.epoch;
      commitments.length = 0;
      cursor = 0;
      appended = true;
      continue;
    }
    if (page.notes.length === 0) break;
    for (const rec of page.notes) {
      if (rec.leaf_index !== commitments.length) {
        throw new Error(
          `Non-contiguous Fortitude note leaf_index ${rec.leaf_index} (expected ${commitments.length}).`
        );
      }
      commitments.push(parseNoteCommitmentBytes(rec.commitment));
      appended = true;
    }
    if (!page.hasMore || page.nextCursor <= cursor) break;
    cursor = page.nextCursor;
  }
  if (appended) {
    await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
  }
  return commitments;
}

/**
 * Incrementally scans shielded notes for `account` using a volatile RAM session cursor +
 * persistent IndexedDB public commitment cache (supports >40,000 notes with zero 40k cap
 * and zero private data persisted to disk).
 */
export async function getFortitudeUnspentNotes(
  network: NetworkConfig,
  account: FortitudeAccount
): Promise<{ notes: OwnedShieldedNote[]; totalBalance: bigint; commitments: Uint8Array[] }> {
  await ensureFortZkReady();
  let epoch = 0;
  try {
    const st = await getFortitudeStatus(network);
    if (typeof st?.note_tree_epoch === "number") epoch = st.note_tree_epoch;
  } catch {
    // Fallback to epoch 0
  }

  const acctState = getVolatileAccountNoteState(
    network.chainId,
    network.genesisHash,
    account.address,
    epoch
  );
  const commitments = await loadCachedCommitments(network.chainId, network.genesisHash, epoch);

  let cursor = acctState.lastScannedCursor;
  let commitsChanged = false;
  while (cursor < MAX_EPOCH_LEAVES) {
    const page = await listFortitudeNotesCursorPage<ShieldedNoteRecord>(
      network,
      cursor,
      NOTE_SYNC_PAGE_LIMIT,
      false
    );
    if (page.epoch !== undefined && page.epoch !== epoch) {
      epoch = page.epoch;
      commitments.length = 0;
      acctState.epoch = epoch;
      acctState.lastScannedCursor = 0;
      acctState.ownedNotes.clear();
      cursor = 0;
      commitsChanged = true;
      continue;
    }
    if (page.notes.length === 0) break;

    for (const rec of page.notes) {
      const parsedCm = parseNoteCommitmentBytes(rec.commitment as any);
      if (rec.leaf_index < commitments.length) {
        if (!bytesEqual32(parsedCm, commitments[rec.leaf_index])) {
          // Self-heal commitment cache on chain reset / divergence
          commitments.length = rec.leaf_index;
          commitments.push(parsedCm);
          commitsChanged = true;
        }
      } else if (rec.leaf_index === commitments.length) {
        commitments.push(parsedCm);
        commitsChanged = true;
      }
    }
    const newlyOwned = scanFortOwnedNotes(account, page.notes);
    for (const owned of newlyOwned) {
      acctState.ownedNotes.set(owned.leaf_index, owned);
    }
    acctState.lastScannedCursor = page.nextCursor;
    if (!page.hasMore || page.nextCursor <= cursor) break;
    cursor = page.nextCursor;
  }

  if (commitsChanged) {
    await saveCachedCommitments(network.chainId, network.genesisHash, epoch, commitments);
  }
  // Ensure commitment array is complete if account scanned ahead of or behind public cache
  const fullCommitments =
    commitments.length < acctState.lastScannedCursor
      ? await syncAllFortNoteCommitments(network, commitments, epoch)
      : commitments;

  const unspent: OwnedShieldedNote[] = [];
  let totalBalance = 0n;
  for (const n of acctState.ownedNotes.values()) {
    if (n.value <= 0n || acctState.spentNullifiers.has(n.nullifier_hex)) continue;
    const spent = await isFortitudeNullifierSpent(network, n.nullifier_hex);
    if (spent) {
      acctState.spentNullifiers.add(n.nullifier_hex);
    } else {
      unspent.push(n);
      totalBalance += n.value;
    }
  }
  unspent.sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
  return { notes: unspent, totalBalance, commitments: fullCommitments };
}

export function selectFortNotesForSpend(
  notes: OwnedShieldedNote[],
  needed: bigint
): OwnedShieldedNote[] {
  const single = notes.find((n) => n.value >= needed);
  if (single) return [single];
  if (notes.length >= 2 && notes[0].value + notes[1].value >= needed) {
    return [notes[0], notes[1]];
  }
  throw new Error("Insufficient shielded FORT note balance (max 2 notes per ZK-STARK spend).");
}

function bytesEqual32(a: Uint8Array, b: Uint8Array | number[] | string): boolean {
  const bBytes = typeof b === "string" ? hexToBytes(b) : b;
  if (a.length !== 32 || bBytes.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ bBytes[i];
  return diff === 0;
}

function assertVerifiedFinalityCert(network: NetworkConfig, cert: FinalityCertificateJson, label: string): void {
  // `[H4]` Fail closed on ALL Fortitude networks (never silently skip verification on non-4314 chains!).
  const roster =
    network.chainId === 4314
      ? Array.from(FORTITUDE_TESTNET_ROSTER)
      : (network as NetworkConfig & { trustedValidators?: readonly string[] }).trustedValidators
      ? Array.from((network as NetworkConfig & { trustedValidators?: readonly string[] }).trustedValidators!)
      : [];
  if (roster.length === 0) {
    throw new Error(
      `Fortitude ${label} cannot be verified: no pinned validator roster configured for chain ${network.chainId}.`
    );
  }
  const expectedGenesis = network.genesisHash ? hexToBytes(network.genesisHash) : undefined;
  const minQuorum = strictBftQuorum(roster.length);
  const valid = verifyFinalityCertificate(
    cert,
    network.chainId,
    roster,
    minQuorum,
    expectedGenesis
  );
  if (!valid) {
    throw new Error(
      `Fortitude ${label} failed strict ${minQuorum}-of-${roster.length} ML-DSA-65 verification against pinned validator roster.`
    );
  }
}

export async function getFortitudeFinalityAtHeight(
  network: NetworkConfig,
  height: number
): Promise<FinalityCertificateJson> {
  if (!Number.isSafeInteger(height) || height < 0) {
    throw new Error("Invalid Fortitude finality height.");
  }
  const cert = await fortitudeApi<FinalityCertificateJson>(network, `/finality/${height}`);
  assertVerifiedFinalityCert(network, cert, `/finality/${height}`);
  return cert;
}

/**
 * Computes consistent depth-20 KoalaBear Poseidon2 note Merkle paths locally from compact
 * `/notes?compact=1` commitments and authenticates the resulting `note_root` against a
 * quorum-verified `FinalityCertificate` (`[L-04]`, `[HP-05]`):
 * - NEVER queries `/note-path/{leafIndex}`, preventing an untrusted RPC node from learning
 *   which leaf indices the wallet intends to spend.
 * - Verifies every locally computed path against the quorum-certified `note_root`.
 */
export async function fetchFortConsistentMerklePaths(
  network: NetworkConfig,
  chosenNotes: OwnedShieldedNote[],
  verifiedFinality?: FinalityCertificateJson,
  preloadedCommitments?: Uint8Array[]
): Promise<{
  anchorRoot: Uint8Array;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
}> {
  if (chosenNotes.length === 0) {
    throw new Error("At least one shielded note is required to build Merkle paths.");
  }
  await ensureFortZkReady();
  let latestCert = verifiedFinality ?? (await getFortitudeFinalityLatest(network));
  assertVerifiedFinalityCert(network, latestCert, "/finality/latest");

  let commitments =
    preloadedCommitments && preloadedCommitments.length > 0
      ? preloadedCommitments.slice()
      : await syncAllFortNoteCommitments(network);

  for (let attempt = 0; attempt < 3; attempt++) {
    const maxLeaf = chosenNotes.reduce((m, n) => Math.max(m, n.leaf_index), 0);
    if (commitments.length <= maxLeaf) {
      commitments = await syncAllFortNoteCommitments(network, commitments);
    }
    if (commitments.length <= maxLeaf) {
      throw new Error(
        `Local note tree has ${commitments.length} leaves; cannot prove leaf #${maxLeaf}.`
      );
    }

    const computed = chosenNotes.map((note) =>
      computeLocalNoteMerklePath(commitments, note.leaf_index)
    );
    const anchorRoot = computed[0].noteRoot;

    // Bind locally computed noteRoot to quorum-verified FinalityCertificate ([HP-05]).
    let rootCertified = bytesEqual32(anchorRoot, latestCert.roots.note_root);
    if (!rootCertified && attempt < 2) {
      // A block may have landed while scanning; refresh compact tail commitments and finality cert.
      commitments = await syncAllFortNoteCommitments(network, commitments);
      await new Promise((r) => setTimeout(r, 400));
      latestCert = await getFortitudeFinalityLatest(network);
      assertVerifiedFinalityCert(network, latestCert, "/finality/latest");
      const retriedFirst = computeLocalNoteMerklePath(commitments, chosenNotes[0].leaf_index);
      if (bytesEqual32(retriedFirst.noteRoot, latestCert.roots.note_root)) {
        const retried = chosenNotes.map((note) =>
          computeLocalNoteMerklePath(commitments, note.leaf_index)
        );
        for (let idx = 0; idx < chosenNotes.length; idx++) {
          if (!verifyNoteMerklePath(chosenNotes[idx].commitment, retried[idx].path, retriedFirst.noteRoot)) {
            throw new Error(
              `Local KoalaBear Poseidon2 Merkle path verification failed for leaf #${chosenNotes[idx].leaf_index}.`
            );
          }
        }
        return {
          anchorRoot: retriedFirst.noteRoot,
          spends: chosenNotes.map((note, idx) => ({
            note,
            merklePath: retried[idx].path,
          })),
        };
      }
      continue;
    }

    if (!rootCertified) {
      throw new Error(
        "Refusing to sign: locally computed note_root could not be authenticated against any verified FinalityCertificate."
      );
    }

    for (let idx = 0; idx < chosenNotes.length; idx++) {
      const note = chosenNotes[idx];
      const path = computed[idx].path;
      if (
        !path ||
        path.leaf_index !== note.leaf_index ||
        !verifyNoteMerklePath(note.commitment, path, anchorRoot)
      ) {
        throw new Error(
          `Local KoalaBear Poseidon2 Merkle path verification failed for leaf #${note.leaf_index}.`
        );
      }
    }
    return {
      anchorRoot,
      spends: chosenNotes.map((note, idx) => ({
        note,
        merklePath: computed[idx].path,
      })),
    };
  }
  throw new Error("Note commitment root advanced while syncing compact notes; please retry.");
}

/**
 * Returns the pinned per-network FRC-20 contract address.
 * Never overrides contract addresses from untrusted RPC `/faucet/info` responses (`[HP-05]`).
 */
export function resolvePinnedFortFrc20Contract(
  network: NetworkConfig,
  fallbackAddr: string
): string {
  if (network.key === "fortitude-testnet" && fallbackAddr.toLowerCase() === DEFAULT_FORT_TFRC20_ADDR.toLowerCase()) {
    return DEFAULT_FORT_TFRC20_ADDR;
  }
  return fallbackAddr;
}

export async function getFortitudeFrc20Balance(
  network: NetworkConfig,
  contractAddress: string,
  account: FortitudeAccount
): Promise<bigint> {
  const pinnedContract = resolvePinnedFortFrc20Contract(network, contractAddress);
  const callerTag = await getFortShieldedContractTag(account, pinnedContract);
  const calldata = encodeFrc20BalanceOf(callerTag);
  try {
    const res = await fortitudeApi<{ output_hex: string }>(network, "/call", {
      method: "POST",
      body: {
        to: pinnedContract,
        data_hex: bytesToHex(calldata),
      },
    });
    if (res?.output_hex) {
      return decodeU256Le(hexToBytes(res.output_hex));
    }
  } catch {
    // fallback below
  }
  return 0n;
}

const GRANTS_DAO_VOTING_POWER_SELECTOR = "22c8724f"; // effectiveVotingPower(tag32) -> uint128 LE

export async function getFortitudeGrantsReputation(
  network: NetworkConfig,
  contractAddress: string,
  account: FortitudeAccount
): Promise<bigint> {
  try {
    const callerTag = await getFortShieldedContractTag(account, contractAddress);
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: contractAddress,
        data_hex: GRANTS_DAO_VOTING_POWER_SELECTOR + bytesToHex(callerTag),
      },
    });
    if (res?.output_hex) {
      const bytes = hexToBytes(res.output_hex);
      const len = Math.min(bytes.length, 16);
      let v = 0n;
      for (let i = 0; i < len; i++) {
        v |= BigInt(bytes[i]) << (8n * BigInt(i));
      }
      return v;
    }
  } catch {
    // non-fatal
  }
  return 0n;
}

const frc20IconCache = new Map<string, string | null>();

export async function getFortitudeFrc20IconUrl(
  network: NetworkConfig,
  contractAddress: string
): Promise<string | null> {
  const cacheKey = `${network.rpcUrl}:${contractAddress}`;
  if (frc20IconCache.has(cacheKey)) {
    return frc20IconCache.get(cacheKey) ?? null;
  }
  try {
    const res = await fortitudeApi<{ output_hex?: string }>(network, "/call", {
      method: "POST",
      body: {
        to: contractAddress,
        data_hex: bytesToHex(encodeFrc20IconUrl()),
      },
    });
    if (res?.output_hex) {
      const decoded = decodeFip4String(hexToBytes(res.output_hex)).trim();
      const isSafeDataRaster = /^data:image\/(?:png|jpeg|jpg|webp|gif);base64,/i.test(decoded);
      if (decoded.startsWith("https://") || isSafeDataRaster) {
        frc20IconCache.set(cacheKey, decoded);
        return decoded;
      }
    }
  } catch {
    // ignore
  }
  frc20IconCache.set(cacheKey, null);
  return null;
}

export async function submitFortitudeTx(
  network: NetworkConfig,
  envelope: ShieldedTxEnvelope | FortTxEnvelope
): Promise<{ tx_hash: string }> {
  return fortitudeApi<{ tx_hash: string }>(network, "/tx", {
    method: "POST",
    rawBody: stringifyFortJson(envelope),
  });
}

export async function getFortitudeStatus(
  network: NetworkConfig
): Promise<{
  chain_id: number;
  genesis_hash?: string;
  height?: number;
  version?: string;
  note_tree_epoch?: number;
}> {
  return fortitudeApi(network, "/status");
}

export async function getFortitudeFinalityLatest(
  network: NetworkConfig
): Promise<FinalityCertificateJson> {
  const cert = await fortitudeApi<FinalityCertificateJson>(network, "/finality/latest");
  assertVerifiedFinalityCert(network, cert, "/finality/latest");
  return cert;
}

export async function getFortitudeFaucetInfo(
  network: NetworkConfig
): Promise<{ chain_id: number; frc20_contract?: string; enabled?: boolean; verification?: string }> {
  return fortitudeApi(network, "/faucet/info");
}

export async function requestFortitudeFaucet(
  network: NetworkConfig,
  req: {
    asset: "FORT" | "FRC20" | "FORT_SHIELDED";
    address?: string;
    owner_tag_hex?: string;
    shielded_address?: ShieldedPaymentAddress;
  }
): Promise<{ ok: boolean; amount: string; tx_hash?: string; message: string }> {
  return fortitudeApi(network, "/faucet", {
    method: "POST",
    body: req,
  });
}

// --- Batch Token Balances & Spot USD Prices ---

export interface TokenBalanceEntry {
  token: TokenConfig;
  rawBalance: bigint;
  usdPrice: number;
}

export async function fetchAllTokenBalances(
  network: NetworkConfig,
  tokens: TokenConfig[],
  evmAddress?: `0x${string}`,
  fortAccount?: FortitudeAccount
): Promise<{ balances: Record<string, bigint>; errors: Record<string, string> }> {
  const balances: Record<string, bigint> = {};
  const errors: Record<string, string> = {};
  await Promise.all(
    tokens.map(async (tok) => {
      try {
        if (network.kind === "fortitude") {
          if (!fortAccount) {
            balances[tok.address] = 0n;
            return;
          }
          if (tok.kind === "native") {
            const { totalBalance } = await getFortitudeUnspentNotes(network, fortAccount);
            balances[tok.address] = totalBalance;
          } else if (tok.kind === "frc34") {
            const { totalBalance } = await syncFrc34AccountState(network, tok.address, fortAccount);
            balances[tok.address] = totalBalance;
          } else if (tok.kind === "reputation") {
            balances[tok.address] = await getFortitudeGrantsReputation(
              network,
              tok.address,
              fortAccount
            );
          } else {
            balances[tok.address] = await getFortitudeFrc20Balance(network, tok.address, fortAccount);
          }
        } else {
          if (!evmAddress) {
            balances[tok.address] = 0n;
            return;
          }
          if (tok.kind === "native") {
            balances[tok.address] = await getEvmNativeBalance(network, evmAddress);
          } else {
            balances[tok.address] = await getErc20Balance(
              network,
              tok.address as `0x${string}`,
              evmAddress
            );
          }
        }
      } catch (err: any) {
        errors[tok.address] = err instanceof Error ? err.message : String(err || "RPC error");
      }
    })
  );
  return { balances, errors };
}

export interface FortitudeTxReceiptResult {
  txHash: string;
  blockHeight: number;
  success: boolean;
  status: string;
  fuelConsumed?: number;
  gasPaid?: string;
  deployedContract?: string | null;
  error?: string | null;
}

/**
 * Polls Fortitude RPC `/tx/<hash>` until the transaction is finalized/included with a receipt.
 * Throws if the on-chain receipt reports `success === false` (reverted) or times out.
 */
export async function waitForFortitudeTxReceipt(
  network: NetworkConfig,
  txHash: string,
  timeoutMs = 45_000,
  pollMs = 2_000
): Promise<FortitudeTxReceiptResult> {
  const cleanHash = txHash.trim().replace(/^0x/i, "").toLowerCase();
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const data = await fortitudeApi<{
        status?: string;
        block_height?: number;
        finalized?: boolean;
        receipt?: {
          success?: boolean;
          status?: string;
          block_height?: number;
          fuel_consumed?: number;
          gas_paid?: string | number;
          deployed_contract?: string | null;
          error?: string | null;
        } | null;
      }>(network, `/tx/${cleanHash}`);
      const rcpt = data?.receipt;
      if (rcpt && typeof rcpt.success === "boolean") {
        const result: FortitudeTxReceiptResult = {
          txHash: cleanHash,
          blockHeight: Number(rcpt.block_height ?? data.block_height ?? 0),
          success: rcpt.success,
          status: String(rcpt.status || data.status || (rcpt.success ? "finalized" : "failed")),
          fuelConsumed: rcpt.fuel_consumed,
          gasPaid: rcpt.gas_paid !== undefined ? String(rcpt.gas_paid) : undefined,
          deployedContract: rcpt.deployed_contract ?? null,
          error: rcpt.error ?? null,
        };
        if (!result.success) {
          throw new Error(
            result.error ||
              `On-chain transaction reverted (status: ${result.status}, block #${result.blockHeight}).`
          );
        }
        return result;
      }
      if (data?.status === "failed" || data?.status === "reverted") {
        throw new Error(`Transaction failed on-chain (status: ${data.status}).`);
      }
    } catch (err: any) {
      const msg = String(err?.message || "");
      // Re-throw explicit on-chain revert failures immediately; keep polling on transient 404/mempool lag
      if (msg.includes("reverted") || msg.includes("failed on-chain")) {
        throw err;
      }
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  throw new Error(
    `Timed out waiting for on-chain receipt for tx 0x${cleanHash.slice(0, 12)}… (check Fortscan to confirm finality).`
  );
}

export async function fetchSpotUsdPrices(priceKeys: string[]): Promise<Record<string, number>> {
  const unique = Array.from(new Set(priceKeys.filter(Boolean)));
  if (unique.length === 0) return {};
  try {
    const res = await fetch("/api/prices", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ coins: unique }),
    });
    if (!res.ok) return {};
    const data = await res.json();
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries<any>(data?.coins ?? {})) {
      if (typeof v?.price === "number") out[k] = v.price;
    }
    return out;
  } catch {
    return {};
  }
}
