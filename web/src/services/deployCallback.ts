/**
 * Honeypot — Fortscan Deploy Intent / Bundle Callback Secret Helper (`FORTSCAN-003`)
 *
 * Fortscan v0.8.7 authenticates `POST /api/v1/deploy-intents/{id}/complete` and
 * `POST /api/v1/deploy-bundles/{id}/progress` via a 256-bit `callback_secret` passed in
 * the URL hash fragment `#cb=<secret>` and returned via `X-Callback-Secret`.
 * Honeypot extracts `#cb=`, caches it in a module-level in-RAM Map BEFORE scrubbing the
 * URL bar via `history.replaceState` (so React 18 `<React.StrictMode>` double-renders
 * and remounts never lose the secret), and attaches it via `X-Callback-Secret`.
 */

const callbackSecretCache = new Map<string, string>();
const FALLBACK_CACHE_KEY = "__current__";

export function clearCallbackSecretCacheForTests(): void {
  callbackSecretCache.clear();
}

/**
 * Extracts `cb` from a URL hash fragment (e.g. `#cb=<secret>` or `#foo=1&cb=<secret>&bar=2`)
 * and returns both the validated secret and the scrubbed hash fragment.
 */
export function extractCallbackSecretFromHash(rawHash: string): {
  secret: string | null;
  cleanHash: string;
} {
  const hash = (rawHash || "").trim();
  if (!hash || !hash.startsWith("#")) {
    return { secret: null, cleanHash: hash };
  }
  const inner = hash.slice(1);
  if (!inner) return { secret: null, cleanHash: "" };

  const parts = inner.split("&");
  let secret: string | null = null;
  const kept: string[] = [];

  for (const part of parts) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : "";
    if (rawKey === "cb") {
      let decoded = rawVal;
      try {
        decoded = decodeURIComponent(rawVal);
      } catch {
        // Keep raw value if malformed percent-encoding
      }
      const trimmed = decoded.trim();
      if (trimmed.length >= 16 && trimmed.length <= 256 && /^[A-Za-z0-9._~-]+$/.test(trimmed)) {
        secret = trimmed;
      }
      // Always strip `cb=` from URL bar even if invalid
      continue;
    }
    kept.push(part);
  }

  return {
    secret,
    cleanHash: kept.length > 0 ? `#${kept.join("&")}` : "",
  };
}

/**
 * StrictMode-safe consumer: extracts `#cb=<secret>` from `location.hash`, persists it in
 * module-level RAM cache BEFORE scrubbing `#cb=` via `history.replaceState`, and returns
 * the cached secret on subsequent renders/mounts after the URL hash has been cleared.
 */
export function consumeCallbackSecretFromLocation(
  cacheKey?: string,
  loc?: { hash: string; pathname: string; search: string },
  hist?: { replaceState: (data: unknown, unused: string, url?: string | URL | null) => void }
): string | null {
  const normalizedKey = (cacheKey || "").trim() || FALLBACK_CACHE_KEY;
  const targetLoc = loc ?? (typeof window !== "undefined" ? window.location : undefined);
  const targetHist = hist ?? (typeof window !== "undefined" ? window.history : undefined);

  if (targetLoc && targetLoc.hash) {
    const extracted = extractCallbackSecretFromHash(targetLoc.hash);
    if (extracted.secret) {
      callbackSecretCache.set(normalizedKey, extracted.secret);
      if (normalizedKey === FALLBACK_CACHE_KEY) {
        callbackSecretCache.set(FALLBACK_CACHE_KEY, extracted.secret);
      }
    }
    if (extracted.cleanHash !== targetLoc.hash && targetHist) {
      try {
        targetHist.replaceState(
          null,
          "",
          `${targetLoc.pathname}${targetLoc.search}${extracted.cleanHash}`
        );
      } catch {
        // Ignore history restrictions in sandboxed environments
      }
    }
  }

  return callbackSecretCache.get(normalizedKey) ?? null;
}

/**
 * Builds headers for Fortscan deploy-intent `/complete` and deploy-bundle `/progress`
 * callbacks, attaching `X-Callback-Secret` whenever a `#cb=` secret was supplied.
 */
export function buildDeployCallbackHeaders(secret: string | null | undefined): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json",
  };
  const clean = typeof secret === "string" ? secret.trim() : "";
  if (clean) {
    headers["X-Callback-Secret"] = clean;
  }
  return headers;
}
