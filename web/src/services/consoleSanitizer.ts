import { wordlist as BIP39_ENGLISH_WORDS } from "@scure/bip39/wordlists/english";

const REDACTED = "[redacted]";
const INSTALLED_SYM = Symbol.for("honeypot.consoleSanitizerInstalled");
const BIP39_WORD_SET = new Set<string>(BIP39_ENGLISH_WORDS);

const SENSITIVE_KEY_RE =
  /(secret|mnemonic|seed|private_?key|spend_?sk|viewing_?dk|passphrase|password|auth_?token|prf_?secret|claim_?secret|authorization|cookie|api_?key|sig(nature)?|verifier|balance|amount|value_?base_?units|total_?balance)/i;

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

function scrubBip39WordSequences(input: string): string {
  // Scrub any contiguous 12+ word BIP-39 mnemonic sequence (12/15/18/21/24+ words)
  // separated by whitespace, commas, or newlines without false-positiving on normal English logs.
  const tokenRe = /[A-Za-z]+|\s+|[^\sA-Za-z]+/g;
  const tokens = input.match(tokenRe);
  if (!tokens || tokens.length < 23) return input;

  const wordIndices: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (/^[A-Za-z]+$/.test(t)) {
      wordIndices.push(i);
    }
  }
  if (wordIndices.length < 12) return input;

  const redactRanges: Array<[number, number]> = [];
  let runStartTok = -1;
  let runEndTok = -1;
  let runCount = 0;
  let prevWordTokIdx = -1;

  const flushRun = () => {
    if (runCount >= 12 && runStartTok >= 0 && runEndTok >= runStartTok) {
      redactRanges.push([runStartTok, runEndTok]);
    }
    runStartTok = -1;
    runEndTok = -1;
    runCount = 0;
  };

  for (const tokIdx of wordIndices) {
    const word = tokens[tokIdx].toLowerCase();
    const isBip39 = BIP39_WORD_SET.has(word);
    if (!isBip39) {
      flushRun();
      prevWordTokIdx = tokIdx;
      continue;
    }
    if (runCount > 0) {
      // Ensure intervening tokens between consecutive words are only whitespace or simple separators (, / -)
      let contiguous = true;
      for (let k = prevWordTokIdx + 1; k < tokIdx; k++) {
        if (!/^[\s,;\-\u00a0]+$/.test(tokens[k])) {
          contiguous = false;
          break;
        }
      }
      if (!contiguous) {
        flushRun();
      }
    }
    if (runCount === 0) {
      runStartTok = tokIdx;
    }
    runEndTok = tokIdx;
    runCount++;
    prevWordTokIdx = tokIdx;
  }
  flushRun();

  if (redactRanges.length === 0) return input;

  let out = "";
  let cursor = 0;
  for (const [start, end] of redactRanges) {
    for (let i = cursor; i < start; i++) out += tokens[i];
    out += REDACTED;
    cursor = end + 1;
  }
  for (let i = cursor; i < tokens.length; i++) out += tokens[i];
  return out;
}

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
          /^0x[0-9a-f]{4,}(?:…|\.{2,3})[0-9a-f]{2,}$/i.test(seg) ||
          /^fort1[a-z0-9]{4,}(?:(?:…|\.{2,3})[a-z0-9]*)?$/i.test(seg) ||
          /^ft1[a-z0-9]{6,}(?:(?:…|\.{2,3})[a-z0-9]*)?$/i.test(seg) ||
          /^forts[123]:[A-Za-z0-9_.-]+(?:…|\.{2,3})?[A-Za-z0-9_-]*$/i.test(seg) ||
          /^[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}$/.test(seg) ||
          /^[0-9a-f]{64}$/i.test(seg) ||
          /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
          /^(gc|gma|sh_live|sh_test|act|dep|bun|hp|hcid|ses|emv)_[A-Za-z0-9_-]{4,}$/i.test(seg)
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
  // Scrub 12/24-word BIP-39 mnemonic-like sequences
  out = scrubBip39WordSequences(out);
  out = out.replace(/wc:[^\s"'<>]+/gi, REDACTED);
  // Full AND truncated shielded forts1:/forts2:/forts3: and Bech32m fort1... addresses
  out = out.replace(
    /forts[123]:(?:[A-Za-z0-9_-]{3,}(?:(?:…|\.{2,3})[A-Za-z0-9_-]*)?|…|\.{3})/gi,
    REDACTED
  );
  out = out.replace(
    /\bfort1(?:[a-z0-9]{3,}(?:(?:…|\.{2,3})[a-z0-9]*)?|…|\.{3})/gi,
    REDACTED
  );
  out = out.replace(
    /\bft1(?:[a-z0-9]{6,}(?:(?:…|\.{2,3})[a-z0-9]*)?|…|\.{3})/gi,
    REDACTED
  );
  // Full AND truncated 0x addresses / hashes
  out = out.replace(/\b0x[0-9a-fA-F]{16,}\b/g, REDACTED);
  out = out.replace(/\b0x[0-9a-fA-F]{4,}(?:…|\.{2,3})[0-9a-fA-F]{2,}\b/g, REDACTED);
  // Platform / API / MCP action, email-verify & deploy tokens
  out = out.replace(/\bph[a-z]_[A-Za-z0-9_-]{12,}\b/g, REDACTED);
  out = out.replace(/\b(?:gc|gma|sh_live|sh_test|act|dep|bun|emv)_[A-Za-z0-9_-]{4,}\b/gi, REDACTED);
  out = out.replace(/\/connect\/[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}\b/g, `/connect/${REDACTED}`);
  // FORT & token balances (e.g. "123.45 FORT", "1,000 USDC", "$1,234.56")
  out = out.replace(
    /\b\d[\d,]*(?:\.\d+)?\s*(?:t?FORT|WFORT|ETH|WETH|USDC|USDT|DAI|BNB|MATIC|POL|AVAX|WBTC|FRC20|FRC34)\b/gi,
    REDACTED
  );
  out = out.replace(/\$\d[\d,]*(?:\.\d{1,2})?\b/g, REDACTED);
  out = out.replace(
    /(\b(?:balance(?:_base_units)?|amount(?:_base_units)?|value_base_units|total_?balance)\s*[:=]\s*["']?)\d[\d.,]*(["']?)/gi,
    `$1${REDACTED}$2`
  );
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
  out = out.replace(
    /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g,
    REDACTED
  );
  out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, REDACTED);
  out = out.replace(/\b\d{3}-\d{2}-\d{4}\b/g, REDACTED);
  out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, REDACTED);
  out = out.replace(/(?:\+\d{1,3}[ -.]?)?(?:\(\d{3}\)|\d{3})[ -.]?\d{3}[ -.]?\d{4}\b/g, REDACTED);
  out = out.replace(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, REDACTED);
  out = out.replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, REDACTED);
  out = out.replace(/\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F:]{0,20}\b/g, REDACTED);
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
    return REDACTED;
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

const CONSOLE_VARARG_METHODS = [
  "log",
  "info",
  "debug",
  "warn",
  "error",
  "trace",
  "dir",
  "dirxml",
  "table",
  "group",
  "groupCollapsed",
  "time",
  "timeLog",
  "timeEnd",
  "count",
  "countReset",
  "profile",
  "profileEnd",
  "timeStamp",
] as const;

export function installConsoleSanitizer(targetConsole: Console = globalThis.console): boolean {
  if (!targetConsole) return false;
  const record = targetConsole as unknown as Record<string | symbol, unknown>;
  if (record[INSTALLED_SYM]) {
    return true;
  }
  record[INSTALLED_SYM] = true;

  for (const method of CONSOLE_VARARG_METHODS) {
    const orig = record[method];
    if (typeof orig !== "function") continue;
    const boundOrig = (orig as (...a: unknown[]) => void).bind(targetConsole);
    record[method] = (...args: unknown[]) => {
      try {
        boundOrig(...sanitizeConsoleArgs(args));
      } catch {
        boundOrig("[honeypot:console] log sanitization fallback");
      }
    };
  }

  // Wrap console.assert preserving boolean truthiness of condition while scrubbing all message args
  if (typeof record.assert === "function") {
    const boundAssert = (record.assert as (...a: unknown[]) => void).bind(targetConsole);
    record.assert = (condition?: unknown, ...data: unknown[]) => {
      try {
        boundAssert(Boolean(condition), ...sanitizeConsoleArgs(data));
      } catch {
        boundAssert(Boolean(condition), "[honeypot:console] log sanitization fallback");
      }
    };
  }

  return true;
}
