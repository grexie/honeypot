const REDACTED = "[redacted]";
const INSTALLED_SYM = Symbol.for("honeypot.consoleSanitizerInstalled");

const SENSITIVE_KEY_RE =
  /(secret|mnemonic|seed|private_?key|spend_?sk|viewing_?dk|passphrase|password|auth_?token|prf_?secret|claim_?secret|authorization|cookie|api_?key|sig(nature)?|verifier)/i;

const DIAGNOSTIC_ALLOW_KEYS = new Set([
  "code",
  "status",
  "statusCode",
  "method",
  "rpcMethod",
  "name",
  "operation",
  "action",
  "reason",
  "chainId",
  "network",
  "stage",
  "subsystem",
  "errorType",
]);

function scrubUrlInString(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    u.username = "";
    u.password = "";
    const redactedPath = u.pathname
      .split("/")
      .map((seg) => {
        if (!seg) return seg;
        if (
          /^0x[0-9a-f]{16,}$/i.test(seg) ||
          /^fort1[a-z0-9]{20,}$/i.test(seg) ||
          /^forts[123]:[A-Za-z0-9_-]+$/i.test(seg) ||
          /^[0-9a-f]{64}$/i.test(seg) ||
          /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
          /^(act|dep|bun|hp|ses)_[A-Za-z0-9_-]{8,}$/i.test(seg)
        ) {
          return REDACTED;
        }
        return seg;
      })
      .join("/");
    const kept = new URLSearchParams();
    u.searchParams.forEach((_v, k) => {
      if (/^(chain|network|tab|page|utm_)/i.test(k)) {
        kept.set(k, u.searchParams.get(k) || "");
      } else {
        kept.set(k, REDACTED);
      }
    });
    const qs = kept.toString();
    return `${u.origin}${redactedPath}${qs ? `?${qs}` : ""}`;
  } catch {
    return rawUrl;
  }
}

export function redactSensitiveText(raw: string): string {
  if (!raw) return raw;
  let out = raw;
  // Scrub full URLs (preserving origin + redacted path while stripping #hash, userinfo, and sensitive query params)
  out = out.replace(/https?:\/\/[^\s"'<>]+/gi, (m) => scrubUrlInString(m));
  out = out.replace(/wc:[^\s"'<>]+/gi, REDACTED);
  out = out.replace(/forts[123]:[A-Za-z0-9_-]{16,}/gi, REDACTED);
  out = out.replace(/\bfort1[a-z0-9]{20,}\b/gi, REDACTED);
  out = out.replace(/\b0x[0-9a-fA-F]{16,}\b/g, REDACTED);
  out = out.replace(/\bph[a-z]_[A-Za-z0-9_-]{16,}\b/g, REDACTED);
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, `Bearer ${REDACTED}`);
  out = out.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, REDACTED);
  out = out.replace(
    /((?:token|access_token|refresh_token|code|key|api_key|apikey|secret|signature|sig|auth|session|password|passphrase|mnemonic|seed|cb)=)[^\s&#"'`]+/gi,
    `$1${REDACTED}`
  );
  out = out.replace(
    /("(?:token|access_token|refresh_token|secret|password|passphrase|api_key|apikey|private_key|spend_sk|viewing_dk|seed|mnemonic|authorization|auth|claim_secret|claimSecretHex|owner_pk)"\s*:\s*")[^"]*"/gi,
    `$1${REDACTED}"`
  );
  out = out.replace(/\b[0-9a-fA-F]{64,}\b/g, REDACTED);
  out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, REDACTED);
  out = out.replace(/\b\d{3}-\d{2}-\d{4}\b/g, REDACTED);
  out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, REDACTED);
  out = out.replace(/(?:\+\d{1,3}[ -.]?)?(?:\(\d{3}\)|\d{3})[ -.]?\d{3}[ -.]?\d{4}\b/g, REDACTED);
  out = out.replace(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, REDACTED);
  out = out.replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, REDACTED);
  return out;
}

export function sanitizeConsoleArg(
  val: unknown,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0
): unknown {
  if (val == null || typeof val === "number" || typeof val === "boolean") {
    return val;
  }
  if (typeof val === "bigint") {
    return val.toString();
  }
  if (typeof val === "string") {
    return redactSensitiveText(val);
  }
  if (typeof val === "function" || typeof val === "symbol") {
    return `[${typeof val}]`;
  }
  if (depth >= 6) {
    return "[depth-limit]";
  }
  if (typeof val === "object") {
    if (seen.has(val)) {
      return "[Circular]";
    }
    seen.add(val);

    if (val instanceof Error) {
      const safeErr: Record<string, unknown> = {
        name: val.name || "Error",
        message: redactSensitiveText(val.message || ""),
      };
      if (typeof val.stack === "string") {
        safeErr.stack = redactSensitiveText(val.stack);
      }
      const extra = val as unknown as Record<string, unknown>;
      if ("code" in extra && extra.code !== undefined) {
        safeErr.code = sanitizeConsoleArg(extra.code, seen, depth + 1);
      }
      if ("status" in extra && extra.status !== undefined) {
        safeErr.status = sanitizeConsoleArg(extra.status, seen, depth + 1);
      }
      if ("cause" in extra && extra.cause !== undefined) {
        safeErr.cause = sanitizeConsoleArg(extra.cause, seen, depth + 1);
      }
      return safeErr;
    }

    if (val instanceof Uint8Array || ArrayBuffer.isView(val)) {
      return `[Binary(${(val as Uint8Array).byteLength}B)]`;
    }

    if (Array.isArray(val)) {
      return val.slice(0, 50).map((item) => sanitizeConsoleArg(item, seen, depth + 1));
    }

    const out: Record<string, unknown> = {};
    const entries = Object.entries(val as Record<string, unknown>).slice(0, 50);
    for (const [k, v] of entries) {
      if (!DIAGNOSTIC_ALLOW_KEYS.has(k) && SENSITIVE_KEY_RE.test(k)) {
        out[k] = REDACTED;
        continue;
      }
      out[k] = sanitizeConsoleArg(v, seen, depth + 1);
    }
    return out;
  }
  return REDACTED;
}

export function sanitizeConsoleArgs(args: unknown[]): unknown[] {
  return args.map((arg) => sanitizeConsoleArg(arg));
}

export function installConsoleSanitizer(targetConsole: Console = globalThis.console): boolean {
  if (!targetConsole) return false;
  const record = targetConsole as unknown as Record<symbol, boolean>;
  if (record[INSTALLED_SYM]) {
    return true;
  }
  record[INSTALLED_SYM] = true;

  for (const method of ["log", "info", "debug", "warn", "error"] as const) {
    const orig = targetConsole[method];
    if (typeof orig !== "function") continue;
    const boundOrig = orig.bind(targetConsole);
    targetConsole[method] = (...args: unknown[]) => {
      try {
        boundOrig(...sanitizeConsoleArgs(args));
      } catch {
        boundOrig("[honeypot:console] log sanitization fallback");
      }
    };
  }
  return true;
}
