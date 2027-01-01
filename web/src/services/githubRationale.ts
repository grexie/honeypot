/**
 * Honeypot — Pre-Sign GitHub Governance & Liquidity Rationale Verification (`FIP-119` & `G1`)
 *
 * Fail-closed verification for disclosure-bearing calls on:
 * - `FortitudeLiquidityPool` (`issueAndWithdraw`, `issueToRecipient`)
 * - `FortitudeGrantsDAO` v0.9.5 scheduled bootstrap authority actions (`scheduleBootstrapAction`,
 *   `authorityAwardGrant`, `revokeGrant`, `setReputation`, `slashValidatorStanding`,
 *   `setPoolQuarterlyCap`, `setGovernanceParams`, `scheduleSetModerator`, `scheduleUnblacklist`,
 *   `scheduleTransferGrantAuthority`, `scheduleBridgePool4ToL1`, `recordSponsoredUsage`,
 *   `scheduleSetAliasRegistry`)
 *
 * Calls Honeypot's server-side `POST /api/github/rationale` proxy, which enforces commit-pinned
 * `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`, streams <= 256 KiB from
 * `raw.githubusercontent.com`, and returns NIST FIPS 202 `SHA3-256` + document excerpt with zero
 * browser CSP changes.
 */

export interface PublicDisclosureInfo {
  /** General issuance category/venue string (present on `FortitudeLiquidityPool` outflows). */
  venue?: string;
  /** `recipientName` (Liquidity Pool) or `targetName` (Grants DAO). */
  recipientName: string;
  /** Human-readable purpose/justification for the outflow or bootstrap action. */
  reason: string;
  /** Commit-pinned GitHub blob URL (`https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`). */
  rationaleUrl: string;
  /** Lowercase 64-hex NIST FIPS 202 SHA3-256 digest committed in calldata (no `0x` prefix). */
  rationaleHashHex: string;
  /** Set `true` if the disclosure calldata failed structural decoding (automatically fails closed). */
  malformed?: boolean;
}

export type RationaleVerificationStatus =
  | "loading"
  | "verified"
  | "mismatch"
  | "invalid"
  | "unavailable";

export interface RationaleVerificationResult {
  status: Exclude<RationaleVerificationStatus, "loading">;
  ok: boolean;
  rationaleUrl: string;
  expectedHashHex: string;
  computedHashHex?: string;
  bytesLen?: number;
  excerpt?: string;
  error?: string;
}

const ZERO_HASH_HEX = "0".repeat(64);

/**
 * Normalizes a 32-byte SHA3-256 hex digest and rejects zero / malformed values.
 */
export function normalizeNonZeroRationaleHashHex(raw: string): string | null {
  const clean = String(raw || "").trim().replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean) || clean === ZERO_HASH_HEX) {
    return null;
  }
  return clean;
}

/**
 * Strictly validates an immutable commit-pinned GitHub blob URL (matching on-chain FIP-119 / G1
 * and server-side `/api/github/rationale` rules):
 * `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`
 */
export function validateCommitPinnedGithubBlobUrl(
  rawUrl: string
): { ok: true; normalizedUrl: string } | { ok: false; error: string } {
  const u = String(rawUrl || "").trim();
  if (!u) {
    return { ok: false, error: "Rationale URL is empty." };
  }
  if (u.length > 640) {
    return { ok: false, error: "Rationale URL exceeds maximum length (640 characters)." };
  }
  for (let i = 0; i < u.length; i++) {
    const code = u.charCodeAt(i);
    if (
      code <= 0x20 ||
      code >= 0x7f ||
      u[i] === "\\" ||
      u[i] === "%" ||
      u[i] === "?" ||
      u[i] === "#" ||
      u[i] === "@"
    ) {
      return {
        ok: false,
        error: "Rationale URL contains disallowed control, whitespace, query, fragment, or encoded characters.",
      };
    }
  }
  const prefix = "https://github.com/";
  if (!u.startsWith(prefix)) {
    return {
      ok: false,
      error: "Rationale URL must start with https://github.com/.",
    };
  }
  const rest = u.slice(prefix.length);
  const parts = rest.split("/");
  if (parts.length < 5) {
    return {
      ok: false,
      error: "Expected https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>.",
    };
  }
  const [owner, repo, blobKw, commit, ...pathSegs] = parts;
  if (
    !owner ||
    owner.length > 39 ||
    owner.startsWith("-") ||
    owner.endsWith("-") ||
    !/^[A-Za-z0-9-]+$/.test(owner)
  ) {
    return { ok: false, error: "Invalid GitHub owner in rationale URL." };
  }
  if (!repo || repo.length > 100 || repo === "." || repo === ".." || !/^[A-Za-z0-9._-]+$/.test(repo)) {
    return { ok: false, error: "Invalid GitHub repository in rationale URL." };
  }
  if (blobKw !== "blob") {
    return { ok: false, error: "Rationale URL must use /blob/<40-lower-hex>/<path>." };
  }
  if (!/^[0-9a-f]{40}$/.test(commit)) {
    return {
      ok: false,
      error: "Rationale URL must be pinned to an exact 40-character lowercase hex commit SHA (branch names/tags are blocked).",
    };
  }
  const relPath = pathSegs.join("/");
  if (!relPath || relPath.length > 512) {
    return { ok: false, error: "Invalid rationale document path." };
  }
  for (const seg of pathSegs) {
    if (!seg || seg === "." || seg === ".." || !/^[A-Za-z0-9._-]+$/.test(seg)) {
      return { ok: false, error: "Invalid path segment in rationale URL." };
    }
  }
  return { ok: true, normalizedUrl: u };
}

/**
 * Verifies a decoded public disclosure's GitHub rationale document against its committed SHA3-256
 * hash via Honeypot's server-side `POST /api/github/rationale` proxy. Fails closed on ANY invalid
 * URL, zero/malformed hash, HTTP error, or SHA3-256 mismatch.
 */
export async function verifyGithubRationaleDisclosure(
  disclosure: PublicDisclosureInfo
): Promise<RationaleVerificationResult> {
  const rawUrl = String(disclosure.rationaleUrl || "").trim();
  const rawHashClean = String(disclosure.rationaleHashHex || "").trim().replace(/^0x/i, "").toLowerCase();

  if (disclosure.malformed) {
    return {
      status: "invalid",
      ok: false,
      rationaleUrl: rawUrl,
      expectedHashHex: rawHashClean,
      error: "Disclosure calldata is malformed or truncated — signing blocked.",
    };
  }

  const expectedHashHex = normalizeNonZeroRationaleHashHex(rawHashClean);
  if (!expectedHashHex) {
    return {
      status: "invalid",
      ok: false,
      rationaleUrl: rawUrl,
      expectedHashHex: rawHashClean,
      error: "Committed rationale SHA3-256 hash is zero or malformed — signing blocked.",
    };
  }

  const urlCheck = validateCommitPinnedGithubBlobUrl(rawUrl);
  if (!urlCheck.ok) {
    return {
      status: "invalid",
      ok: false,
      rationaleUrl: rawUrl,
      expectedHashHex,
      error: urlCheck.error,
    };
  }

  try {
    const res = await fetch("/api/github/rationale", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: urlCheck.normalizedUrl }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data || data.ok !== true || typeof data.sha3_256 !== "string") {
      const errMsg =
        typeof data?.error === "string" && data.error.trim()
          ? data.error.trim()
          : `Unable to fetch rationale document from GitHub (HTTP ${res.status}).`;
      return {
        status: "unavailable",
        ok: false,
        rationaleUrl: urlCheck.normalizedUrl,
        expectedHashHex,
        error: errMsg,
      };
    }

    const computedHashHex = String(data.sha3_256).trim().replace(/^0x/i, "").toLowerCase();
    const bytesLen = typeof data.bytes_len === "number" ? data.bytes_len : undefined;
    const excerpt = typeof data.excerpt === "string" ? data.excerpt : undefined;

    if (!/^[0-9a-f]{64}$/.test(computedHashHex)) {
      return {
        status: "unavailable",
        ok: false,
        rationaleUrl: urlCheck.normalizedUrl,
        expectedHashHex,
        error: "Server returned malformed SHA3-256 digest for rationale document.",
      };
    }

    if (computedHashHex !== expectedHashHex) {
      return {
        status: "mismatch",
        ok: false,
        rationaleUrl: urlCheck.normalizedUrl,
        expectedHashHex,
        computedHashHex,
        bytesLen,
        excerpt,
        error: `SHA3-256 hash mismatch! Calldata commits 0x${expectedHashHex.slice(0, 16)}… but GitHub document hashes to 0x${computedHashHex.slice(0, 16)}….`,
      };
    }

    return {
      status: "verified",
      ok: true,
      rationaleUrl: urlCheck.normalizedUrl,
      expectedHashHex,
      computedHashHex,
      bytesLen,
      excerpt,
    };
  } catch (err: any) {
    return {
      status: "unavailable",
      ok: false,
      rationaleUrl: urlCheck.normalizedUrl,
      expectedHashHex,
      error: err?.message || "Network error while verifying GitHub rationale document.",
    };
  }
}

/**
 * Mandatory fail-closed pre-sign guard invoked immediately before signing any disclosure-bearing
 * transaction (`FortitudeLiquidityPool` or `FortitudeGrantsDAO` v0.9.5 bootstrap action).
 * Throws if verification is missing, failed, mismatched, or bound to a different URL/hash.
 */
export function assertDisclosureVerifiedForSigning(
  disclosure: PublicDisclosureInfo | undefined,
  verification: RationaleVerificationResult | null | undefined
): void {
  if (!disclosure) return;
  if (disclosure.malformed) {
    throw new Error("Signing blocked: disclosure calldata is malformed or truncated.");
  }
  const expectedHash = normalizeNonZeroRationaleHashHex(disclosure.rationaleHashHex);
  if (!expectedHash) {
    throw new Error("Signing blocked: rationale SHA3-256 hash is zero or invalid.");
  }
  const urlCheck = validateCommitPinnedGithubBlobUrl(disclosure.rationaleUrl);
  if (!urlCheck.ok) {
    throw new Error(`Signing blocked: ${urlCheck.error}`);
  }
  if (!verification || !verification.ok || verification.status !== "verified") {
    throw new Error(
      `Signing blocked: GitHub rationale verification did not pass (${verification?.error || "verification pending or failed"}).`
    );
  }
  if (
    verification.rationaleUrl !== urlCheck.normalizedUrl ||
    verification.expectedHashHex !== expectedHash ||
    verification.computedHashHex !== expectedHash
  ) {
    throw new Error(
      "Signing blocked: verified rationale result does not match this transaction's committed URL/hash."
    );
  }
}
