/**
 * Honeypot — Pure WalletConnect Fragment Extraction, Chain/Genesis Validation & Faucet Policy.
 * Zero DOM/React imports so Node unit tests exercise the exact production logic.
 */

export const FORTITUDE_WEBSITE_FAUCET_URL = "https://fortitude.grexie.com/engineering/faucet/";

export interface FortNetworkLike {
  key: string;
  name: string;
  shortName: string;
  chainId: number;
  caip2: string;
  kind: "evm" | "fortitude";
  rpcUrl: string;
  genesisHash?: string;
}

export interface ExtractedWcLocation {
  uri: string | null;
  cleanUrl: string;
  hadWcParam: boolean;
}

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Extracts a WalletConnect pairing URI from `location.hash` (`#wc=...` / `#uri=...`, preferred
 * so the ephemeral pairing secret is never sent in HTTP URLs) or legacy `location.search`
 * (`?wc=...` / `?uri=...`). Fragment takes precedence over query.
 * Returns `cleanUrl` with WC parameters removed so callers can immediately call `history.replaceState`.
 */
export function extractWcUriFromLocation(loc: {
  pathname: string;
  search: string;
  hash: string;
}): ExtractedWcLocation {
  let uri: string | null = null;
  let hadHashWc = false;
  let hadSearchWc = false;

  const rawHash = loc.hash.startsWith("#") ? loc.hash.slice(1) : loc.hash;
  let remainingHash = rawHash;
  if (rawHash) {
    // Handle raw unencoded fragment `#wc=wc:topic@2?relay-protocol=irn&symKey=...`
    // as well as URL-encoded `#wc=wc%3A...` and multi-param `#foo=bar&wc=...`.
    const rawMatch = /^(wc|uri)=(wc:.*)$/i.exec(rawHash);
    if (rawMatch) {
      hadHashWc = true;
      uri = rawMatch[2].trim() || null;
      remainingHash = "";
    } else {
      const hp = new URLSearchParams(rawHash);
      if (hp.has("wc") || hp.has("uri")) {
        hadHashWc = true;
        const candidate = hp.get("wc") || hp.get("uri") || "";
        uri = candidate ? candidate.trim() : null;
        if (uri && !uri.startsWith("wc:")) {
          const decoded = safeDecode(uri).trim();
          if (decoded.startsWith("wc:")) uri = decoded;
        }
        hp.delete("wc");
        hp.delete("uri");
        remainingHash = hp.toString();
      }
    }
  }

  const sp = new URLSearchParams(loc.search.startsWith("?") ? loc.search.slice(1) : loc.search);
  if (sp.has("wc") || sp.has("uri")) {
    hadSearchWc = true;
    if (!uri) {
      const candidate = sp.get("wc") || sp.get("uri") || "";
      uri = candidate ? candidate.trim() : null;
      if (uri && !uri.startsWith("wc:")) {
        const decoded = safeDecode(uri).trim();
        if (decoded.startsWith("wc:")) uri = decoded;
      }
    }
    sp.delete("wc");
    sp.delete("uri");
  }

  const qs = sp.toString();
  const base = loc.pathname || "/";
  const cleanSearch = qs ? `?${qs}` : "";
  const cleanHash = remainingHash ? `#${remainingHash}` : "";
  return {
    uri,
    cleanUrl: `${base}${cleanSearch}${cleanHash}`,
    hadWcParam: hadHashWc || hadSearchWc,
  };
}

/**
 * Strictly parses a Fortitude CAIP-2 identifier (`fortitude:<positive integer>`).
 * Returns `null` on missing, malformed, leading-zero, or non-Fortitude values.
 */
export function parseFortitudeCaip2(chainId: unknown): number | null {
  if (typeof chainId !== "string") return null;
  const m = /^fortitude:([1-9]\d*)$/.exec(chainId.trim());
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/**
 * Normalizes a 32-byte genesis hash from either a 64-char hex string (optional `0x`)
 * or a 32-element byte array (`number[]`), returning lowercase 64-char hex or `null`.
 */
export function normalizeGenesisHash(input: unknown): string | null {
  if (typeof input === "string") {
    const clean = input.trim().replace(/^0x/i, "").toLowerCase();
    return /^[0-9a-f]{64}$/.test(clean) ? clean : null;
  }
  if (Array.isArray(input) && input.length === 32) {
    let out = "";
    for (const b of input) {
      if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255) {
        return null;
      }
      out += b.toString(16).padStart(2, "0");
    }
    return out;
  }
  return null;
}

export function normalizeRpcUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export function resolveLiveFortitudeIdentity(
  status: any,
  finality?: any
): { ok: true; chainId: number; genesisHash: string } | { ok: false; error: string } {
  if (!status || typeof status !== "object") {
    return { ok: false, error: "Active Fortitude RPC did not return a valid /status response." };
  }
  const statusChain = status.chain_id;
  if (typeof statusChain !== "number" || !Number.isSafeInteger(statusChain) || statusChain <= 0) {
    return { ok: false, error: "Active Fortitude RPC returned an invalid chain_id." };
  }

  const statusGenesis = normalizeGenesisHash(status.genesis_hash);
  const finalityGenesis = finality ? normalizeGenesisHash(finality.genesis_hash) : null;

  if (finality && typeof finality === "object" && finality.chain_id !== undefined) {
    if (Number(finality.chain_id) !== statusChain) {
      return {
        ok: false,
        error: `Active Fortitude RPC chain_id mismatch between /status (${statusChain}) and /finality/latest (${finality.chain_id}).`,
      };
    }
  }
  if (statusGenesis && finalityGenesis && statusGenesis !== finalityGenesis) {
    return {
      ok: false,
      error: "Active Fortitude RPC genesis_hash mismatch between /status and /finality/latest.",
    };
  }
  const liveGenesis = statusGenesis ?? finalityGenesis;
  if (!liveGenesis) {
    return {
      ok: false,
      error: "Active Fortitude RPC did not return a valid 32-byte genesis_hash.",
    };
  }
  return { ok: true, chainId: statusChain, genesisHash: liveGenesis };
}

function parseNonNegativeBigInt(raw: unknown): bigint | null {
  if (raw === undefined || raw === null || raw === "") return 0n;
  if (typeof raw === "bigint") return raw >= 0n ? raw : null;
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) && raw >= 0 ? BigInt(raw) : null;
  }
  if (typeof raw === "string") {
    const t = raw.trim();
    if (/^(?:0x[0-9a-fA-F]+|\d+)$/.test(t)) {
      try {
        const v = BigInt(t);
        return v >= 0n ? v : null;
      } catch {
        return null;
      }
    }
  }
  return null;
}

function parseTxDataBytes(raw: unknown): Uint8Array | null {
  if (raw === undefined || raw === null) return new Uint8Array();
  if (Array.isArray(raw)) {
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      const b = raw[i];
      if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255) {
        return null;
      }
      out[i] = b;
    }
    return out;
  }
  if (typeof raw === "string") {
    const clean = raw.trim().replace(/^0x/i, "");
    if (!clean) return new Uint8Array();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  return null;
}

export interface FortDerivedSlotSpec {
  byte_offset: number;
  claim?: {
    contract_address: string;
    claim_label: string;
    claim_nonce_hex?: string;
    /** Optional pool/router/contract that opens the claim (R5-7; defaults to call target / permit spender). */
    from_contract?: string;
  };
  scoped_tag_contract?: string;
}

export interface FortPayoutSlotSpec {
  byte_offset: number;
  encoding: "fip115_sealed";
  amount_base_units: bigint;
  memo?: string;
}

export type FortSignTxValidationResult =
  | {
      ok: true;
      network: FortNetworkLike;
      chainId: number;
      genesisHash: string;
      to: string;
      dataBytes: Uint8Array;
      value: bigint;
      gasLimit: number;
      sponsored: boolean;
      sponsorUrl?: string;
      derivedSlots?: FortDerivedSlotSpec[];
      payoutSlots?: FortPayoutSlotSpec[];
    }
  | {
      ok: false;
      code: number;
      error: string;
    };

function isAllowedSponsorUrl(rawUrl: string, _peerUrl?: string): { ok: true; url: string } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid sponsor_url format." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "sponsor_url must use https://." };
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return { ok: false, error: "sponsor_url cannot contain credentials or fragments." };
  }
  // Strictly aligned with Honeypot DEFAULT_CSP `connect-src` — official Fortitude sponsor origins only (`WALLET-016` M7)!
  const ALLOWED_SPONSOR_ORIGINS = new Set([
    "https://grants.fortitude.grexie.com",
    "https://fortscan.grexie.com",
    "https://fortscan.solid.grexie.com",
  ]);
  if (!ALLOWED_SPONSOR_ORIGINS.has(parsed.origin.toLowerCase())) {
    return {
      ok: false,
      error: "sponsor_url must target an official allowlisted Fortitude sponsor origin.",
    };
  }
  return { ok: true, url: parsed.toString() };
}

/**
 * Strictly validates a WalletConnect `fort_signTransaction` request before signing.
 * Disallows any implicit fallback to Chain 4314 or mismatched chains, genesis hashes, or RPC networks.
 */
export function validateFortSignTransactionRequest(input: {
  reqChainId: unknown;
  sessionChains?: string[];
  peerUrl?: string;
  txObj: unknown;
  allNetworks: FortNetworkLike[];
  activeNetwork: FortNetworkLike;
  liveStatus: unknown;
  liveFinality?: unknown;
}): FortSignTxValidationResult {
  const reqChainNum = parseFortitudeCaip2(input.reqChainId);
  if (reqChainNum === null || typeof input.reqChainId !== "string") {
    return {
      ok: false,
      code: 4902,
      error: `Invalid or missing Fortitude chain identifier: ${String(input.reqChainId ?? "")}. Implicit fallback is disallowed.`,
    };
  }
  const reqCaip2 = input.reqChainId.trim();

  if (Array.isArray(input.sessionChains) && !input.sessionChains.includes(reqCaip2)) {
    return {
      ok: false,
      code: 4100,
      error: `Chain ${reqCaip2} is not authorized in this WalletConnect session.`,
    };
  }

  const targetNet = input.allNetworks.find(
    (n) => n.kind === "fortitude" && n.caip2 === reqCaip2 && n.chainId === reqChainNum
  );
  if (!targetNet) {
    return {
      ok: false,
      code: 4902,
      error: `Unsupported Fortitude chain: ${reqCaip2}. Implicit fallback is disallowed.`,
    };
  }

  if (
    input.activeNetwork.kind !== "fortitude" ||
    input.activeNetwork.key !== targetNet.key ||
    input.activeNetwork.caip2 !== reqCaip2 ||
    input.activeNetwork.chainId !== reqChainNum
  ) {
    return {
      ok: false,
      code: 4902,
      error: `Active Honeypot network (${input.activeNetwork.caip2}) does not match requested chain (${reqCaip2}). Switch networks before signing.`,
    };
  }

  if (!input.txObj || typeof input.txObj !== "object" || Array.isArray(input.txObj)) {
    return {
      ok: false,
      code: -32602,
      error: "fort_signTransaction requires a transaction object parameter.",
    };
  }
  const tx = input.txObj as Record<string, unknown>;

  const hasSnakeChain = tx.chain_id !== undefined && tx.chain_id !== null;
  const hasCamelChain = tx.chainId !== undefined && tx.chainId !== null;
  if (hasSnakeChain) {
    if (typeof tx.chain_id !== "number" || !Number.isSafeInteger(tx.chain_id) || tx.chain_id !== reqChainNum) {
      return {
        ok: false,
        code: -32602,
        error: `Transaction chain_id (${String(tx.chain_id)}) does not match requested chain (${reqChainNum}).`,
      };
    }
  }
  if (hasCamelChain) {
    if (typeof tx.chainId !== "number" || !Number.isSafeInteger(tx.chainId) || tx.chainId !== reqChainNum) {
      return {
        ok: false,
        code: -32602,
        error: `Transaction chainId (${String(tx.chainId)}) does not match requested chain (${reqChainNum}).`,
      };
    }
  }

  const reqRpcRaw = tx.rpc_url ?? tx.rpcUrl;
  if (reqRpcRaw !== undefined && reqRpcRaw !== null) {
    if (
      typeof reqRpcRaw !== "string" ||
      normalizeRpcUrl(reqRpcRaw) !== normalizeRpcUrl(input.activeNetwork.rpcUrl)
    ) {
      return {
        ok: false,
        code: 4902,
        error: "Requested RPC URL does not match Honeypot's active Fortitude RPC network.",
      };
    }
  }

  const hasSnakeGenesis = tx.genesis_hash !== undefined && tx.genesis_hash !== null;
  const hasCamelGenesis = tx.genesisHash !== undefined && tx.genesisHash !== null;
  const snakeGen = hasSnakeGenesis ? normalizeGenesisHash(tx.genesis_hash) : null;
  const camelGen = hasCamelGenesis ? normalizeGenesisHash(tx.genesisHash) : null;
  if ((hasSnakeGenesis && !snakeGen) || (hasCamelGenesis && !camelGen)) {
    return {
      ok: false,
      code: -32602,
      error: "Invalid genesis_hash format (expected 64-char hex or 32-byte array).",
    };
  }
  if (snakeGen && camelGen && snakeGen !== camelGen) {
    return {
      ok: false,
      code: -32602,
      error: "Conflicting genesis_hash and genesisHash fields in transaction request.",
    };
  }
  const requestedGenesis = snakeGen ?? camelGen;
  if (!requestedGenesis) {
    return {
      ok: false,
      code: -32602,
      error:
        "fort_signTransaction requires an explicit 64-hex genesis_hash matching the active Fortitude network.",
    };
  }

  const live = resolveLiveFortitudeIdentity(input.liveStatus, input.liveFinality);
  if (!live.ok) {
    return { ok: false, code: 4902, error: live.error };
  }
  if (live.chainId !== reqChainNum) {
    return {
      ok: false,
      code: 4902,
      error: `Active Fortitude RPC reports chain ${live.chainId}, expected ${reqChainNum}.`,
    };
  }
  if (live.genesisHash !== requestedGenesis) {
    return {
      ok: false,
      code: 4902,
      error: "Requested genesis_hash does not match the active Fortitude RPC genesis_hash.",
    };
  }

  if (input.activeNetwork.genesisHash) {
    const pinned = normalizeGenesisHash(input.activeNetwork.genesisHash);
    if (!pinned || pinned !== live.genesisHash || pinned !== requestedGenesis) {
      return {
        ok: false,
        code: 4902,
        error: "Active Fortitude RPC genesis_hash does not match Honeypot's pinned network genesis.",
      };
    }
  }

  const to = typeof tx.to === "string" ? tx.to.trim() : "";
  if (!to) {
    return {
      ok: false,
      code: -32602,
      error: "fort_signTransaction requires a non-empty recipient/contract address (`to`).",
    };
  }

  const dataBytes = parseTxDataBytes(tx.data);
  if (dataBytes === null) {
    return {
      ok: false,
      code: -32602,
      error: "Invalid transaction data field (expected byte array or hex string).",
    };
  }

  const value = parseNonNegativeBigInt(tx.value);
  if (value === null) {
    return {
      ok: false,
      code: -32602,
      error: "Invalid transaction value (expected non-negative integer or hex amount).",
    };
  }

  let gasLimit = 5_000_000;
  if (tx.gas_limit !== undefined && tx.gas_limit !== null) {
    if (
      typeof tx.gas_limit !== "number" ||
      !Number.isSafeInteger(tx.gas_limit) ||
      tx.gas_limit <= 0 ||
      tx.gas_limit > 10_000_000
    ) {
      return {
        ok: false,
        code: -32602,
        error: "Invalid gas_limit (expected integer between 1 and 10,000,000).",
      };
    }
    gasLimit = tx.gas_limit;
  }

  let sponsored = false;
  let sponsorUrl: string | undefined;
  const rawSponsorUrl = tx.sponsor_url ?? tx.sponsorUrl;
  if (tx.sponsored === true || rawSponsorUrl !== undefined) {
    if (tx.sponsored !== true && rawSponsorUrl !== undefined && rawSponsorUrl !== null) {
      return {
        ok: false,
        code: -32602,
        error: "sponsor_url requires sponsored: true.",
      };
    }
    if (dataBytes.length === 0) {
      return {
        ok: false,
        code: -32602,
        error: "Gas sponsorship is only permitted for smart contract calls (non-empty data).",
      };
    }
    if (typeof rawSponsorUrl !== "string" || !rawSponsorUrl.trim()) {
      return {
        ok: false,
        code: -32602,
        error: "sponsored: true requires an explicit HTTPS sponsor_url.",
      };
    }
    const checked = isAllowedSponsorUrl(rawSponsorUrl, input.peerUrl);
    if (!checked.ok) {
      return { ok: false, code: -32602, error: checked.error };
    }
    sponsored = true;
    sponsorUrl = checked.url;
  }

  // Validate optional B2 `derived_slots` & B8 `payout_slots` (strict bounds & non-overlapping ranges)
  const slotCheck = validateSlotSpecsForBytes(
    dataBytes,
    tx.derived_slots ?? tx.derivedSlots,
    tx.payout_slots ?? tx.payoutSlots,
    tx.scoped_tag_slots ?? tx.scopedTagSlots,
    4
  );
  if (!slotCheck.ok) {
    return { ok: false, code: -32602, error: slotCheck.error };
  }
  const { derivedSlots, payoutSlots } = slotCheck;

  return {
    ok: true,
    network: targetNet,
    chainId: reqChainNum,
    genesisHash: live.genesisHash,
    to,
    dataBytes,
    value,
    gasLimit,
    sponsored,
    ...(sponsorUrl ? { sponsorUrl } : {}),
    ...(derivedSlots?.length ? { derivedSlots } : {}),
    ...(payoutSlots?.length ? { payoutSlots } : {}),
  };
}

export interface FortScopedTagSlotSpec {
  byte_offset: number;
  contract_address: string;
}

/**
 * Shared non-overlapping bounds validator for `derived_slots`, `payout_slots`, and
 * `scoped_tag_slots` across BOTH `fort_signTransaction` (`minOffset = 4`) and
 * `fort_signScopedPermit` / `honeypot_create_permit_link` (`minOffset = 0`, `R4-6`).
 * Rejects untrusted `origin:` prefix / `|` delimiter in claim labels (`WALLET-005`, `R4-5`).
 */
export function validateSlotSpecsForBytes(
  dataBytes: Uint8Array,
  rawDerived: unknown,
  rawPayout: unknown,
  rawScopedTags?: unknown,
  minOffset = 4
):
  | {
      ok: true;
      derivedSlots?: FortDerivedSlotSpec[];
      payoutSlots?: FortPayoutSlotSpec[];
      scopedTagSlots?: FortScopedTagSlotSpec[];
    }
  | { ok: false; error: string } {
  const occupiedRanges: Array<[number, number]> = [];
  const checkSlotRange = (start: number, len: number, label: string): string | null => {
    if (!Number.isSafeInteger(start) || start < minOffset || start + len > dataBytes.length) {
      return `${label} byte_offset (${start}) + ${len} out of payload bounds (${dataBytes.length} bytes, min offset ${minOffset}).`;
    }
    const end = start + len;
    for (const [s, e] of occupiedRanges) {
      if (start < e && s < end) {
        return `${label} at offset ${start} overlaps another slot [${s}, ${e}).`;
      }
    }
    occupiedRanges.push([start, end]);
    return null;
  };

  let scopedTagSlots: FortScopedTagSlotSpec[] | undefined;
  if (rawScopedTags !== undefined && rawScopedTags !== null) {
    if (!Array.isArray(rawScopedTags) || rawScopedTags.length > 16) {
      return { ok: false, error: "scoped_tag_slots must be an array of at most 16 entries." };
    }
    scopedTagSlots = [];
    for (let i = 0; i < rawScopedTags.length; i++) {
      const s = rawScopedTags[i] as Record<string, unknown>;
      if (!s || typeof s !== "object") {
        return { ok: false, error: `scoped_tag_slots[${i}] must be an object.` };
      }
      const off = Number(s.byte_offset);
      const err = checkSlotRange(off, 32, `scoped_tag_slots[${i}]`);
      if (err) return { ok: false, error: err };
      const addr = typeof s.contract_address === "string" ? s.contract_address.trim() : "";
      if (!/^fort1[a-z0-9]{58}$/.test(addr)) {
        return { ok: false, error: `scoped_tag_slots[${i}].contract_address must be a valid fort1... address.` };
      }
      scopedTagSlots.push({ byte_offset: off, contract_address: addr });
    }
  }

  let derivedSlots: FortDerivedSlotSpec[] | undefined;
  if (rawDerived !== undefined && rawDerived !== null) {
    if (!Array.isArray(rawDerived) || rawDerived.length > 16) {
      return { ok: false, error: "derived_slots must be an array of at most 16 entries." };
    }
    derivedSlots = [];
    for (let i = 0; i < rawDerived.length; i++) {
      const s = rawDerived[i] as Record<string, unknown>;
      if (!s || typeof s !== "object") {
        return { ok: false, error: `derived_slots[${i}] must be an object.` };
      }
      const off = Number(s.byte_offset);
      const err = checkSlotRange(off, 32, `derived_slots[${i}]`);
      if (err) return { ok: false, error: err };
      if (s.claim && typeof s.claim === "object") {
        const c = s.claim as Record<string, unknown>;
        const addr = typeof c.contract_address === "string" ? c.contract_address.trim() : "";
        const label = typeof c.claim_label === "string" ? c.claim_label.trim() : "";
        const nonceHex =
          typeof c.claim_nonce_hex === "string" && c.claim_nonce_hex.trim()
            ? c.claim_nonce_hex.trim().replace(/^0x/i, "").toLowerCase()
            : undefined;
        if (!/^fort1[a-z0-9]{58}$/.test(addr)) {
          return { ok: false, error: `derived_slots[${i}].claim.contract_address must be a valid fort1... address.` };
        }
        if (!label || label.length > 128 || /^origin:/i.test(label) || label.includes("|")) {
          return {
            ok: false,
            error: `derived_slots[${i}].claim.claim_label must be 1..=128 characters and must not start with 'origin:' or contain '|'.`,
          };
        }
        if (nonceHex && !/^[0-9a-f]{64}$/.test(nonceHex)) {
          return { ok: false, error: `derived_slots[${i}].claim.claim_nonce_hex must be 64 hex chars.` };
        }
        const rawFromSnake =
          typeof c.from_contract === "string" && c.from_contract.trim()
            ? c.from_contract.trim()
            : undefined;
        const rawFromCamel =
          typeof c.fromContract === "string" && c.fromContract.trim()
            ? c.fromContract.trim()
            : undefined;
        if (rawFromSnake && rawFromCamel && rawFromSnake !== rawFromCamel) {
          return {
            ok: false,
            error: `derived_slots[${i}].claim specifies conflicting from_contract and fromContract values.`,
          };
        }
        const fromContract = rawFromSnake ?? rawFromCamel;
        if (
          (c.from_contract !== undefined && c.from_contract !== null && c.from_contract !== "" && !rawFromSnake) ||
          (c.fromContract !== undefined && c.fromContract !== null && c.fromContract !== "" && !rawFromCamel) ||
          (fromContract && !/^fort1[a-z0-9]{58}$/.test(fromContract))
        ) {
          return {
            ok: false,
            error: `derived_slots[${i}].claim.from_contract must be a valid fort1... address.`,
          };
        }
        derivedSlots.push({
          byte_offset: off,
          claim: {
            contract_address: addr,
            claim_label: label,
            ...(nonceHex ? { claim_nonce_hex: nonceHex } : {}),
            ...(fromContract ? { from_contract: fromContract } : {}),
          },
        });
      } else if (
        typeof s.scoped_tag_contract === "string" &&
        /^fort1[a-z0-9]{58}$/.test(s.scoped_tag_contract.trim())
      ) {
        derivedSlots.push({ byte_offset: off, scoped_tag_contract: s.scoped_tag_contract.trim() });
      } else {
        return {
          ok: false,
          error: `derived_slots[${i}] must specify claim: { contract_address, claim_label } or scoped_tag_contract.`,
        };
      }
    }
  }

  let payoutSlots: FortPayoutSlotSpec[] | undefined;
  if (rawPayout !== undefined && rawPayout !== null) {
    if (!Array.isArray(rawPayout) || rawPayout.length > 4) {
      return { ok: false, error: "payout_slots must be an array of at most 4 entries." };
    }
    payoutSlots = [];
    for (let i = 0; i < rawPayout.length; i++) {
      const s = rawPayout[i] as Record<string, unknown>;
      if (!s || typeof s !== "object") {
        return { ok: false, error: `payout_slots[${i}] must be an object.` };
      }
      if (s.encoding !== "fip115_sealed") {
        return { ok: false, error: `payout_slots[${i}].encoding must be "fip115_sealed".` };
      }
      const off = Number(s.byte_offset);
      const err = checkSlotRange(off, 1813, `payout_slots[${i}]`);
      if (err) return { ok: false, error: err };
      const amt = parseNonNegativeBigInt(s.amount_base_units);
      if (amt === null || amt <= 0n || amt > (1n << 128n) - 1n) {
        return {
          ok: false,
          error: `payout_slots[${i}].amount_base_units must be a positive u128 integer.`,
        };
      }
      payoutSlots.push({
        byte_offset: off,
        encoding: "fip115_sealed",
        amount_base_units: amt,
        ...(typeof s.memo === "string" && s.memo ? { memo: s.memo.slice(0, 64) } : {}),
      });
    }
  }

  return {
    ok: true,
    ...(derivedSlots?.length ? { derivedSlots } : {}),
    ...(payoutSlots?.length ? { payoutSlots } : {}),
    ...(scopedTagSlots?.length ? { scopedTagSlots } : {}),
  };
}

/**
 * Determines whether the Honeypot faucet buttons should redirect users to the verified
 * GitHub login claim UI on fortitude.grexie.com for both FORT and tFRC20.
 */
export function shouldRedirectFaucetToGistUi(
  info: { verification?: string } | null | undefined,
  httpErrorMessage?: string
): boolean {
  if (info?.verification === "github-oauth-v1" || info?.verification === "github-gist-v1") {
    return true;
  }
  if (httpErrorMessage) {
    const lower = httpErrorMessage.toLowerCase();
    if (
      lower.includes("github login") ||
      lower.includes("sign in with github") ||
      lower.includes("gist") ||
      lower.includes("http 403")
    ) {
      return true;
    }
  }
  return false;
}

export type FortGetTag40ValidationResult =
  | {
      ok: true;
      contract: string;
      chainId: 4314 | 4134;
      label?: string;
    }
  | {
      ok: false;
      code: number;
      error: string;
    };

/**
 * Strictly validates a WalletConnect `fort_getTag40` / `fort_getContractTag` request before
 * prompting the user for explicit approval. Accepts both Maranaia `4314` and Mainnet `4134`
 * because `tag40` derivation is offline cryptography and does not broadcast on-chain transactions.
 */
export function validateFortGetTag40Request(input: {
  reqChainId: unknown;
  paramObj: unknown;
}): FortGetTag40ValidationResult {
  const reqChainNum = parseFortitudeCaip2(input.reqChainId);
  if (!input.paramObj || typeof input.paramObj !== "object" || Array.isArray(input.paramObj)) {
    return {
      ok: false,
      code: -32602,
      error: "fort_getTag40 requires an object parameter `{ contract, chainId? }`.",
    };
  }
  const p = input.paramObj as Record<string, unknown>;
  const c1 = typeof p.contract === "string" ? p.contract.trim().toLowerCase() : "";
  const c2 = typeof p.contract_address === "string" ? p.contract_address.trim().toLowerCase() : "";
  const c3 = typeof p.contractAddress === "string" ? p.contractAddress.trim().toLowerCase() : "";
  const nonEmptyContracts = Array.from(new Set([c1, c2, c3].filter(Boolean)));
  if (nonEmptyContracts.length > 1) {
    return {
      ok: false,
      code: -32602,
      error: "Conflicting contract / contract_address / contractAddress fields in fort_getTag40.",
    };
  }
  const contract = nonEmptyContracts[0] ?? "";
  if (!/^fort1[a-z0-9]{58}$/.test(contract)) {
    return {
      ok: false,
      code: -32602,
      error: "fort_getTag40 requires a valid Bech32m fort1... contract address.",
    };
  }

  const parseOptChain = (v: unknown): number | null | "invalid" => {
    if (v === undefined || v === null || v === "") return null;
    if (typeof v === "number") return Number.isSafeInteger(v) ? v : "invalid";
    if (typeof v === "string" && /^[1-9]\d*$/.test(v.trim())) return Number(v.trim());
    return "invalid";
  };
  const pCamel = parseOptChain(p.chainId);
  const pSnake = parseOptChain(p.chain_id);
  const pShort = parseOptChain(p.chain);
  if (pCamel === "invalid" || pSnake === "invalid" || pShort === "invalid") {
    return {
      ok: false,
      code: -32602,
      error: "Invalid chainId in fort_getTag40 (expected 4314 or 4134).",
    };
  }
  const paramChains = Array.from(
    new Set([pCamel, pSnake, pShort].filter((x): x is number => x !== null))
  );
  if (paramChains.length > 1) {
    return {
      ok: false,
      code: -32602,
      error: "Conflicting chainId / chain_id / chain fields in fort_getTag40.",
    };
  }
  const resolvedChain = paramChains[0] ?? reqChainNum;
  if (resolvedChain !== 4314 && resolvedChain !== 4134) {
    return {
      ok: false,
      code: 4902,
      error: `Unsupported Fortitude chainId (${String(resolvedChain ?? "")}) for fort_getTag40 (expected 4314 or 4134).`,
    };
  }
  if (reqChainNum !== null && paramChains.length === 1 && paramChains[0] !== reqChainNum) {
    return {
      ok: false,
      code: -32602,
      error: `Requested parameter chainId (${paramChains[0]}) does not match WalletConnect chain (${reqChainNum}).`,
    };
  }

  let label: string | undefined;
  if (p.label !== undefined && p.label !== null && p.label !== "") {
    if (typeof p.label !== "string") {
      return { ok: false, code: -32602, error: "fort_getTag40 label must be a string." };
    }
    const cleanLabel = p.label.replace(/[\x00-\x1f\x7f]/g, " ").replace(/\s+/g, " ").trim();
    if (cleanLabel.length > 120) {
      return { ok: false, code: -32602, error: "fort_getTag40 label exceeds 120-character limit." };
    }
    if (cleanLabel) label = cleanLabel;
  }

  return {
    ok: true,
    contract,
    chainId: resolvedChain,
    ...(label ? { label } : {}),
  };
}
