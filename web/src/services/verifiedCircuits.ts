/**
 * Honeypot — Fortscan-Verified FIP-114 Level 2 Circuit Resolver
 *
 * Security invariants (`WALLET-006`, `Grok WALLET-003`):
 * - Honeypot NEVER blindly trusts an unverified or mismatched third-party circuit.
 * - Live on-chain bytecode is fetched from `/code/<addr>`, its SHA3-256 hash is independently
 *   verified to match both RPC `code_hash` AND Fortscan's `code_hash`, and EVERY remote Fortscan
 *   circuit's 32-byte `verifier_id_hex` MUST appear verbatim inside the live on-chain bytecode!
 * - For standard contracts with bundled pinned circuits (`FRC34`, `ScopedPermitFRC20`), Honeypot
 *   prefers the bundled pinned circuit FIRST whenever its `verifier_id_hex` matches the live
 *   on-chain bytecode, preventing a compromised Fortscan from substituting malicious circuits.
 */

import { sha3_256 } from "@noble/hashes/sha3";
import type { CompiledForlicaCircuitJson, Fip4ContractAbi } from "libfortitude";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import type { NetworkConfig } from "./networks";

export interface VerifiedContractCircuits {
  contractAddress: string;
  chainId: number;
  codeHash: string;
  bytecode: Uint8Array | null;
  contractName: string | null;
  forcVersion: string | null;
  abi: Fip4ContractAbi | null;
  circuits: CompiledForlicaCircuitJson[];
  fetchedAtMs: number;
}

export interface ResolvedCircuit {
  circuit: CompiledForlicaCircuitJson;
  source: "fortscan-verified" | "bundled";
  /** Protocol V15 `FTL2ST02` (`2`) — contract-bound statements are unconditionally required (`WALLET-001`, `ZK-010`). */
  statementVersion: 2;
  codeHash?: string;
  contractName?: string | null;
  abi?: Fip4ContractAbi | null;
}

/**
 * Strictly pinned canonical verifier IDs (`forc 0.8.7`+ / Protocol V15 `FTL2ST02`) for typed wallet
 * actions that touch the wallet's global `spendSk` or wallet-derived claim secrets (`Grok WALLET-001`).
 * Typed actions MUST NEVER run against arbitrary untrusted remote circuit verifier IDs.
 */
export const PINNED_TYPED_ACTION_VERIFIER_IDS: Readonly<Record<string, ReadonlySet<string>>> =
  Object.freeze({
    consumeScopedPermitAndCall: new Set([
      "8cf64c3b1ad09df90ac7e55e9cb7eca5d10cf1e3f406c3c333348000d7e1c46e",
    ]),
    shieldedTransfer: new Set([
      "87ed3c145e8e458452229549b846f34f585fdec211dddc4d011df247b5cd3bcb",
    ]),
    shieldedMint: new Set([
      "a11d0570203455369ca94e288b3672a473ef3e6f9023eaac2b90022a07327455",
    ]),
    shieldedFaucet: new Set([
      "5b9d453d9467f88d6c50a1ded0aaf0db75b35f59bd569791ccfc0ffb0e8d7fe3",
    ]),
    shieldedDepositToEscrow: new Set([
      "e30a07f3326124dc3f3fb3ba23b523270378d2e6d236691ee9998abdda32a652",
    ]),
    shieldedClaimFromEscrow: new Set([
      "177473f99e7ed831cf4ea4d5c3d39f1b6b056ed79f5b0cffe2e25f03582ecdb3",
    ]),
    shieldedClaimToNote: new Set([
      "8284a617be9a36f29e1f9791c61e663a2a7aa57ac336af71b691f4f74fe55acf",
    ]),
    shieldedWithdraw: new Set([
      "f05077ef6c3b340f1406e35ee7ec2c4c6ba53cf48830886e783f90dab930a0f3",
    ]),
  });

const ASCII_FTL2ST02 = new TextEncoder().encode("FTL2ST02");
const ASCII_FTL2ST01 = new TextEncoder().encode("FTL2ST01");

function bytecodeContainsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (haystack.length < needle.length) return false;
  const limit = haystack.length - needle.length;
  outer: for (let i = 0; i <= limit; i++) {
    if (haystack[i] !== needle[0]) continue;
    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/**
 * Enforces Protocol V15 contract-bound `FTL2ST02` (`2`) unconditionally (`Grok WALLET-001`, `ZK-010`).
 * Rejects any live contract bytecode that uses legacy unbound `FTL2ST01` or omits `FTL2ST02`.
 * When `bytecode` is absent (offline bundled pinned circuit fallback), returns `2`.
 */
export function detectL2StatementVersion(bytecode?: Uint8Array | null): 2 {
  if (!bytecode || bytecode.length === 0) return 2;
  if (bytecodeContainsBytes(bytecode, ASCII_FTL2ST02)) return 2;
  if (bytecodeContainsBytes(bytecode, ASCII_FTL2ST01)) {
    throw new Error(
      "Security block: legacy unbound FTL2ST01 L2 contracts are rejected; contract-bound FTL2ST02 (Protocol V15) is unconditionally required."
    );
  }
  throw new Error(
    "Security block: contract bytecode does not enforce contract-bound FTL2ST02 (Protocol V15) L2 statements."
  );
}

const verifiedCache = new Map<string, VerifiedContractCircuits>();
const CACHE_TTL_MS = 5 * 60 * 1000;

export function clearVerifiedCircuitsCache(): void {
  verifiedCache.clear();
}

function normalizeHex64(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().replace(/^0x/i, "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(clean) ? clean : null;
}

/**
 * Checks whether the 32-byte `verifier_id_hex` literally appears as a contiguous 32-byte needle
 * inside the live on-chain contract bytecode (matching `fortscan/verify.rs:verify_all_needles_present`).
 */
export function isVerifierIdCommittedInBytecode(
  bytecode: Uint8Array,
  verifierIdHex: string
): boolean {
  const norm = normalizeHex64(verifierIdHex);
  if (!norm || bytecode.length < 32) return false;
  const needle = hexToBytes(norm);
  const limit = bytecode.length - 32;
  outer: for (let i = 0; i <= limit; i++) {
    if (bytecode[i] !== needle[0]) continue;
    for (let j = 1; j < 32; j++) {
      if (bytecode[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

interface LiveOnchainCode {
  codeHash: string;
  bytecode: Uint8Array | null;
}

async function fetchLiveOnchainCode(
  network: NetworkConfig,
  contractAddr: string
): Promise<LiveOnchainCode | null> {
  // Prefer `/code/<addr>` so we obtain BOTH `code_hash` AND `bytecode_hex` and can independently
  // verify SHA3-256(bytecode) === code_hash AND that every remote verifier_id is embedded in bytecode!
  try {
    const codeRes = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        rpcUrl: network.rpcUrl,
        path: `/code/${encodeURIComponent(contractAddr)}`,
        method: "GET",
      }),
    });
    if (codeRes.ok) {
      const data = await codeRes.json();
      const rawHex =
        typeof data?.bytecode_hex === "string"
          ? data.bytecode_hex
          : typeof data?.code_hex === "string"
            ? data.code_hex
            : typeof data?.bytecode === "string"
              ? data.bytecode
              : null;
      const reportedHash =
        normalizeHex64(data?.code_hash) ?? normalizeHex64(data?.codeHash);
      if (rawHex && rawHex.trim().length >= 64) {
        const bytecode = hexToBytes(rawHex.trim());
        const computedHash = bytesToHex(sha3_256(bytecode)).toLowerCase();
        if (reportedHash && reportedHash !== computedHash) {
          throw new Error(
            `RPC /code/${contractAddr} returned bytecode whose SHA3-256 (${computedHash.slice(0, 12)}…) disagrees with reported code_hash (${reportedHash.slice(0, 12)}…).`
          );
        }
        return { codeHash: computedHash, bytecode };
      }
      if (reportedHash) {
        return { codeHash: reportedHash, bytecode: null };
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("disagrees with reported code_hash")) {
      throw err;
    }
  }

  // Fallback to `/account/<addr>` for code_hash only (remote circuits remain rejected without bytecode)
  try {
    const res = await fetch("/api/fortitude", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        rpcUrl: network.rpcUrl,
        path: `/account/${encodeURIComponent(contractAddr)}`,
        method: "GET",
      }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const h =
      normalizeHex64(data?.code_hash) ??
      normalizeHex64(data?.account?.code_hash) ??
      normalizeHex64(data?.codeHash);
    return h ? { codeHash: h, bytecode: null } : null;
  } catch {
    return null;
  }
}

/**
 * Fetches Fortscan verified source + `l2_circuits` for `contractAddr` via Honeypot's
 * same-origin proxy (`/api/fortscan/sources/<addr>?chain=<id>`), cross-checks `chain_id` and
 * `SHA3-256(liveBytecode) === code_hash`, and gates EVERY remote circuit strictly on its
 * `verifier_id_hex` being embedded verbatim inside the live on-chain bytecode (`WALLET-006`, `Grok WALLET-003`).
 */
export async function fetchVerifiedContractCircuits(
  network: NetworkConfig,
  contractAddr: string
): Promise<VerifiedContractCircuits | null> {
  const addr = contractAddr.trim().toLowerCase();
  if (!/^fort1[a-z0-9]{58}$/.test(addr)) return null;

  const cacheKey = `${network.chainId}:${addr}`;
  const cached = verifiedCache.get(cacheKey);
  if (cached && Date.now() - cached.fetchedAtMs < CACHE_TTL_MS) {
    return cached;
  }

  const [srcRes, liveCode] = await Promise.all([
    fetch(
      `/api/fortscan/sources/${encodeURIComponent(addr)}?chain=${encodeURIComponent(network.chainId)}`,
      { headers: { accept: "application/json" }, cache: "no-store" }
    ).catch(() => null),
    fetchLiveOnchainCode(network, addr),
  ]);

  if (!srcRes || !srcRes.ok) return null;
  const data = await srcRes.json().catch(() => null);
  if (!data || data.verified !== true || data.onchain_matched !== true) {
    return null;
  }
  if (data.chain_id !== undefined && Number(data.chain_id) !== network.chainId) {
    throw new Error(
      `Fortscan verified manifest chain_id (${data.chain_id}) does not match active network (${network.chainId}).`
    );
  }

  const verifiedCodeHash = normalizeHex64(data.code_hash);
  if (!verifiedCodeHash) return null;

  // Fail closed if live RPC reports a different on-chain code_hash!
  if (!liveCode || liveCode.codeHash !== verifiedCodeHash) {
    throw new Error(
      `Fortscan verified code_hash (${verifiedCodeHash.slice(0, 12)}…) does not match live on-chain code_hash (${liveCode ? liveCode.codeHash.slice(0, 12) + "…" : "missing"}) for ${addr}.`
    );
  }

  // Strictly read Fortscan's verified `l2_circuits` (never untrusted `data.abi.circuits`),
  // AND require every remote circuit's 32-byte `verifier_id_hex` to appear in live on-chain bytecode!
  const rawCircuits = Array.isArray(data.l2_circuits) ? data.l2_circuits : [];

  const circuits = rawCircuits.filter((c: any): c is CompiledForlicaCircuitJson => {
    if (
      !c ||
      typeof c !== "object" ||
      typeof c.function_name !== "string" ||
      typeof c.verifier_id_hex !== "string" ||
      !Array.isArray(c.public_bindings) ||
      !Array.isArray(c.private_bindings) ||
      !c.program
    ) {
      return false;
    }
    if (!liveCode.bytecode) {
      return false;
    }
    return isVerifierIdCommittedInBytecode(liveCode.bytecode, c.verifier_id_hex);
  });

  let parsedAbi: Fip4ContractAbi | null = null;
  if (data.abi && typeof data.abi === "object") {
    if (Array.isArray(data.abi)) {
      parsedAbi = { entries: data.abi };
    } else if (Array.isArray(data.abi.entries)) {
      parsedAbi = data.abi as Fip4ContractAbi;
    }
  }

  const entry: VerifiedContractCircuits = {
    contractAddress: addr,
    chainId: network.chainId,
    codeHash: verifiedCodeHash,
    bytecode: liveCode.bytecode,
    contractName:
      typeof data.contract_name === "string"
        ? data.contract_name
        : typeof data?.abi?.contract === "string"
          ? data.abi.contract
          : null,
    forcVersion: typeof data.forc_version === "string" ? data.forc_version : null,
    abi: parsedAbi,
    circuits,
    fetchedAtMs: Date.now(),
  };
  verifiedCache.set(cacheKey, entry);
  return entry;
}

/**
 * Resolves a compiled FIP-114 Level 2 circuit descriptor for `(contractAddr, functionName)`.
 * Security order (`Grok WALLET-001`, `Grok WALLET-003`, `WALLET-006`):
 * 0. Live bytecode MUST enforce contract-bound `FTL2ST02` (never legacy unbound `FTL2ST01`).
 * 1. If `bundledFallback` has a pinned circuit whose `verifier_id_hex` is committed in the live
 *    on-chain bytecode, ALWAYS prefer the bundled pinned circuit over any remote Fortscan payload!
 * 2. Otherwise, use Fortscan's on-chain bytecode-committed `l2_circuits` — and when
 *    `opts.allowedVerifierIds` is set (required for all typed actions touching `spendSk` or
 *    wallet-derived claim secrets), strictly REJECT any circuit whose `verifier_id_hex` is not
 *    in the pinned allowlist!
 * 3. Only if `!requireVerified` and Fortscan has no verified entry, allow `bundledFallback`
 *    (still gated on `opts.allowedVerifierIds`).
 */
export async function resolveVerifiedCircuit(
  network: NetworkConfig,
  contractAddr: string,
  functionName: string,
  bundledFallback?: readonly CompiledForlicaCircuitJson[],
  requireVerified = false,
  opts?: { allowedVerifierIds?: ReadonlySet<string> | readonly string[] }
): Promise<ResolvedCircuit> {
  const verified = await fetchVerifiedContractCircuits(network, contractAddr);
  const bundledMatch = bundledFallback?.find(
    (c) => c.function_name === functionName || c.selector === functionName
  );

  // Unconditionally reject legacy FTL2ST01-only contracts before accepting any circuit (`Grok WALLET-001`)
  const statementVersion = detectL2StatementVersion(verified?.bytecode);

  const allowedSet: Set<string> | null = opts?.allowedVerifierIds
    ? new Set(
        Array.from(opts.allowedVerifierIds)
          .map((id) => normalizeHex64(id))
          .filter((id): id is string => Boolean(id))
      )
    : null;

  const assertVerifierAllowed = (verifierIdHex: string, sourceLabel: string) => {
    if (!allowedSet) return;
    const norm = normalizeHex64(verifierIdHex);
    if (!norm || !allowedSet.has(norm)) {
      throw new Error(
        `Security block: ${sourceLabel} circuit verifier_id (${verifierIdHex}) for ${contractAddr}::${functionName} is not in Honeypot's pinned allowlist for this typed action.`
      );
    }
  };

  // 1. Prefer bundled pinned circuit whenever its verifier_id is directly committed in live bytecode!
  if (
    bundledMatch &&
    verified?.bytecode &&
    isVerifierIdCommittedInBytecode(verified.bytecode, bundledMatch.verifier_id_hex)
  ) {
    assertVerifierAllowed(bundledMatch.verifier_id_hex, "bundled");
    return {
      circuit: bundledMatch,
      source: "bundled",
      statementVersion,
      codeHash: verified.codeHash,
      contractName: verified.contractName,
      abi: verified.abi,
    };
  }

  // 2. Fall back to bytecode-committed remote Fortscan `l2_circuits`
  if (verified) {
    const match = verified.circuits.find(
      (c) => c.function_name === functionName || c.selector === functionName
    );
    if (match) {
      assertVerifierAllowed(match.verifier_id_hex, "remote");
      return {
        circuit: match,
        source: "fortscan-verified",
        statementVersion,
        codeHash: verified.codeHash,
        contractName: verified.contractName,
        abi: verified.abi,
      };
    }
  }

  // 3. Offline / unverified standard bundled fallback (only when `!requireVerified`)
  if (!requireVerified && bundledMatch) {
    assertVerifierAllowed(bundledMatch.verifier_id_hex, "bundled");
    return {
      circuit: bundledMatch,
      source: "bundled",
      statementVersion,
      codeHash: verified?.codeHash,
      contractName: verified?.contractName,
      abi: verified?.abi ?? null,
    };
  }

  throw new Error(
    `No bytecode-committed verified FIP-114 L2 circuit found for ${contractAddr}::${functionName}. Verify the contract source on Fortscan first.`
  );
}
