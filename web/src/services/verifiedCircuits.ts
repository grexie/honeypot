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
  forcDigest?: string | null;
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
 * Strictly pinned canonical verifier IDs (`libfortitude v0.9.0` / Protocol V17 `FTL2ST02`) for typed wallet
 * actions that touch the wallet's global `spendSk` or wallet-derived claim secrets (`Codex WALLET-01`, `Grok WALLET-001`).
 * Typed actions MUST NEVER run against arbitrary untrusted remote circuit verifier IDs or unscoped legacy IDs.
 */
export const PINNED_TYPED_ACTION_VERIFIER_IDS: Readonly<Record<string, ReadonlySet<string>>> =
  Object.freeze({
    consumeScopedPermitAndCall: new Set([
      "df8b8b20cd59446f06ddcae64b9bac1f2b1ff9162fff806e93aab2b2b63c03c0",
    ]),
    shieldedTransfer: new Set([
      "af2785cf7818af538b0f6ae4e92ed4fb3acdcb84b3327af3d9a94ff5b90cbb53",
    ]),
    shieldedMint: new Set([
      "0488b8356f361c41e3aeaab5c44ea69298f1513f63d46f517a26e5c6e2c8a6c9",
    ]),
    shieldedBurn: new Set([
      "ef739cba03a7527ebbf64ac42ab1a4a0edc202e172cf0a1c7b5ac558ca97ad7e",
    ]),
    shieldedFaucet: new Set([
      "5e4fb6dec2f80986f04ae1a612034f07bb4150e12389651cde57e2586ca49331",
    ]),
    shieldedDepositToEscrow: new Set([
      "8995527e1d9f32093504f7ffbd968665ce10841ceffc850b8c848535ae8bec62",
    ]),
    shieldedClaimFromEscrow: new Set([
      "75a658b6c002dfced1a5cd642c15e63b0babbf3809ac2db8ef349493aceecb75",
    ]),
    shieldedClaimToNote: new Set([
      "b1d761985e28afd8413d76f2e4395ccfbffd2cf7cb23a577e5cd40a2c20a6f82",
    ]),
    shieldedWithdraw: new Set([
      "410068eb61259ebb40d6942c2a72ce7439cff659a916faedfc4f046801982289",
    ]),
  });

export interface LegacyScopedCircuitTuple {
  readonly functionName: string;
  readonly chainId: number;
  readonly genesisHash: string;
  readonly codeHash: string;
  readonly forcDigest: string;
  readonly statementVersion: 2;
  readonly verifierId: string;
}

/**
 * Explicit registry for legacy circuit tuples, scoped unconditionally by the full 6-tuple
 * `(chainId, genesisHash, codeHash, forcDigest, statementVersion, verifierId)` (`Codex WALLET-01`).
 * Empty by default for v0.9.0 so unscoped legacy verifier IDs are cleanly rejected.
 */
export const LEGACY_SCOPED_CIRCUIT_TUPLES: readonly LegacyScopedCircuitTuple[] = Object.freeze([]);

const LEGACY_V0811_VERIFIER_IDS: ReadonlySet<string> = new Set([
  "8cf64c3b1ad09df90ac7e55e9cb7eca5d10cf1e3f406c3c333348000d7e1c46e",
  "87ed3c145e8e458452229549b846f34f585fdec211dddc4d011df247b5cd3bcb",
  "a11d0570203455369ca94e288b3672a473ef3e6f9023eaac2b90022a07327455",
  "5b9d453d9467f88d6c50a1ded0aaf0db75b35f59bd569791ccfc0ffb0e8d7fe3",
  "e30a07f3326124dc3f3fb3ba23b523270378d2e6d236691ee9998abdda32a652",
  "177473f99e7ed831cf4ea4d5c3d39f1b6b056ed79f5b0cffe2e25f03582ecdb3",
  "8284a617be9a36f29e1f9791c61e663a2a7aa57ac336af71b691f4f74fe55acf",
  "f05077ef6c3b340f1406e35ee7ec2c4c6ba53cf48830886e783f90dab930a0f3",
]);

export function matchesLegacyScopedCircuitTuple(
  tuple: LegacyScopedCircuitTuple,
  candidate: {
    functionName: string;
    chainId: number;
    genesisHash?: string | null;
    codeHash?: string | null;
    forcDigest?: string | null;
    statementVersion: 2;
    verifierId: string;
  }
): boolean {
  const normGenesis = normalizeHex64(candidate.genesisHash);
  const normCode = normalizeHex64(candidate.codeHash);
  const normForc = normalizeHex64(candidate.forcDigest);
  const normVid = normalizeHex64(candidate.verifierId);
  const tupleGenesis = normalizeHex64(tuple.genesisHash);
  const tupleCode = normalizeHex64(tuple.codeHash);
  const tupleForc = normalizeHex64(tuple.forcDigest);
  const tupleVid = normalizeHex64(tuple.verifierId);
  if (!normGenesis || !normCode || !normForc || !normVid) return false;
  if (!tupleGenesis || !tupleCode || !tupleForc || !tupleVid) return false;
  return (
    tuple.functionName === candidate.functionName &&
    tuple.chainId === candidate.chainId &&
    tupleGenesis === normGenesis &&
    tupleCode === normCode &&
    tupleForc === normForc &&
    tuple.statementVersion === candidate.statementVersion &&
    tupleVid === normVid
  );
}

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
    forcDigest:
      normalizeHex64(data.forc_digest) ?? normalizeHex64(data.forc_digest_hex) ?? null,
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
  opts?: {
    allowedVerifierIds?: ReadonlySet<string> | readonly string[];
    legacyTuples?: readonly LegacyScopedCircuitTuple[];
  }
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
  const legacyTuples = opts?.legacyTuples ?? LEGACY_SCOPED_CIRCUIT_TUPLES;

  const assertVerifierAllowed = (
    circuit: CompiledForlicaCircuitJson,
    sourceLabel: string
  ) => {
    if (!allowedSet) return;
    const verifierIdHex = circuit.verifier_id_hex;
    const norm = normalizeHex64(verifierIdHex);
    if (norm && allowedSet.has(norm)) return;

    if (norm && legacyTuples.length > 0 && verified) {
      const circuitForcDigest =
        normalizeHex64((circuit as any).forc_digest_hex ?? (circuit as any).forc_digest) ??
        verified.forcDigest ??
        null;
      const matchedLegacy = legacyTuples.some((t) =>
        matchesLegacyScopedCircuitTuple(t, {
          functionName,
          chainId: network.chainId,
          genesisHash: network.genesisHash,
          codeHash: verified.codeHash,
          forcDigest: circuitForcDigest,
          statementVersion,
          verifierId: norm,
        })
      );
      if (matchedLegacy) return;
    }

    if (norm && LEGACY_V0811_VERIFIER_IDS.has(norm)) {
      throw new Error(
        `Compatibility error: ${sourceLabel} circuit verifier_id (${verifierIdHex}) for ${contractAddr}::${functionName} is a legacy v0.8.11 verifier ID incompatible with v0.9.0 and lacks an explicit scoped (chain, genesis, codeHash, forcDigest, statementVersion, verifierId) exception.`
      );
    }

    throw new Error(
      `Security block / compatibility error: ${sourceLabel} circuit verifier_id (${verifierIdHex}) for ${contractAddr}::${functionName} is not in Honeypot's pinned allowlist for this v0.9.0 typed action.`
    );
  };

  // 1. Prefer bundled pinned circuit whenever its verifier_id is directly committed in live bytecode!
  if (
    bundledMatch &&
    verified?.bytecode &&
    isVerifierIdCommittedInBytecode(verified.bytecode, bundledMatch.verifier_id_hex)
  ) {
    assertVerifierAllowed(bundledMatch, "bundled");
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
      assertVerifierAllowed(match, "remote");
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
    assertVerifierAllowed(bundledMatch, "bundled");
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
