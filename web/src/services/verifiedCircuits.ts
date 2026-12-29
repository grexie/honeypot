/**
 * Honeypot — Fortscan-Verified FIP-114 Level 2 Circuit Resolver
 *
 * Solves circuit name mismatches (e.g. `ShieldedFRC34Token::shieldedTransfer` vs
 * canonical `FRC34::shieldedTransfer`, custom Vault/Router/Permit contracts) by
 * fetching Fortscan's verified `l2_circuits` manifest AND independently verifying
 * the contract's live on-chain SHA3-256 `code_hash` against the Fortitude RPC!
 *
 * Security invariant:
 * - Honeypot NEVER blindly trusts an unverified or mismatched third-party circuit.
 * - Live on-chain `code_hash` MUST match Fortscan's `code_hash` and `onchain_matched === true`.
 */

import type { CompiledForlicaCircuitJson, Fip4ContractAbi } from "libfortitude";
import type { NetworkConfig } from "./networks";

export interface VerifiedContractCircuits {
  contractAddress: string;
  chainId: number;
  codeHash: string;
  contractName: string | null;
  forcVersion: string | null;
  abi: Fip4ContractAbi | null;
  circuits: CompiledForlicaCircuitJson[];
  fetchedAtMs: number;
}

export interface ResolvedCircuit {
  circuit: CompiledForlicaCircuitJson;
  source: "fortscan-verified" | "bundled";
  codeHash?: string;
  contractName?: string | null;
  abi?: Fip4ContractAbi | null;
}

const verifiedCache = new Map<string, VerifiedContractCircuits>();
const CACHE_TTL_MS = 5 * 60 * 1000;

function normalizeHex64(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().replace(/^0x/i, "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(clean) ? clean : null;
}

async function fetchLiveOnchainCodeHash(
  network: NetworkConfig,
  contractAddr: string
): Promise<string | null> {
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
    return (
      normalizeHex64(data?.code_hash) ??
      normalizeHex64(data?.account?.code_hash) ??
      normalizeHex64(data?.codeHash)
    );
  } catch {
    return null;
  }
}

/**
 * Fetches Fortscan verified source + `l2_circuits` for `contractAddr` via Honeypot's
 * same-origin proxy (`/api/fortscan/sources/<addr>`) and cross-checks `code_hash` against
 * the live Fortitude RPC before accepting any circuit descriptor.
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

  const [srcRes, liveCodeHash] = await Promise.all([
    fetch(
      `/api/fortscan/sources/${encodeURIComponent(addr)}?chain=${encodeURIComponent(network.chainId)}`,
      { headers: { accept: "application/json" }, cache: "no-store" }
    ).catch(() => null),
    fetchLiveOnchainCodeHash(network, addr),
  ]);

  if (!srcRes || !srcRes.ok) return null;
  const data = await srcRes.json().catch(() => null);
  if (!data || data.verified !== true || data.onchain_matched !== true) {
    return null;
  }

  const verifiedCodeHash = normalizeHex64(data.code_hash);
  if (!verifiedCodeHash) return null;

  // Fail closed if live RPC reports a different on-chain code_hash!
  if (!liveCodeHash || liveCodeHash !== verifiedCodeHash) {
    throw new Error(
      `Fortscan verified code_hash (${verifiedCodeHash.slice(0, 12)}…) does not match live on-chain code_hash (${liveCodeHash ? liveCodeHash.slice(0, 12) + "…" : "missing"}) for ${addr}.`
    );
  }

  const rawCircuits = Array.isArray(data.l2_circuits)
    ? data.l2_circuits
    : Array.isArray(data?.abi?.circuits)
      ? data.abi.circuits
      : [];

  const circuits = rawCircuits.filter(
    (c: any): c is CompiledForlicaCircuitJson =>
      c &&
      typeof c === "object" &&
      typeof c.function_name === "string" &&
      typeof c.verifier_id_hex === "string" &&
      Array.isArray(c.public_bindings) &&
      Array.isArray(c.private_bindings) &&
      Boolean(c.program)
  );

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
 * Prefers Fortscan's on-chain-code-hash-verified `l2_circuits` so non-canonical contract names
 * (e.g. `ShieldedFRC34Token`, `ScopedPermitFRC20`, `ShieldedAssetVault`) prove seamlessly.
 */
export async function resolveVerifiedCircuit(
  network: NetworkConfig,
  contractAddr: string,
  functionName: string,
  bundledFallback?: readonly CompiledForlicaCircuitJson[],
  requireVerified = false
): Promise<ResolvedCircuit> {
  const verified = await fetchVerifiedContractCircuits(network, contractAddr);
  if (verified) {
    const match = verified.circuits.find(
      (c) => c.function_name === functionName || c.selector === functionName
    );
    if (match) {
      return {
        circuit: match,
        source: "fortscan-verified",
        codeHash: verified.codeHash,
        contractName: verified.contractName,
        abi: verified.abi,
      };
    }
  }

  if (!requireVerified && bundledFallback) {
    const fallback = bundledFallback.find(
      (c) => c.function_name === functionName || c.selector === functionName
    );
    if (fallback) {
      return {
        circuit: fallback,
        source: "bundled",
        codeHash: verified?.codeHash,
        contractName: verified?.contractName,
        abi: verified?.abi ?? null,
      };
    }
  }

  throw new Error(
    `No verified FIP-114 L2 circuit found for ${contractAddr}::${functionName}. Verify the contract source on Fortscan first.`
  );
}
