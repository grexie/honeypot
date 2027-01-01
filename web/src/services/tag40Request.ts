/**
 * Honeypot — Deep-Linked `tag40` Request Parsing, Validation, Persistence & Same-Origin Webhook Relay
 *
 * Supports deep links:
 *   https://honeypot.grexie.com/?action=request-tag40&contract=fort1...&chain=4314&label=...&webhook=https://...&state=<user_data>
 *   (also accepts `chain_id`, `webhook_url`, and `user_data` aliases).
 *
 * Security invariants:
 * - Strict client-side validation mirroring server-side `/api/tag40/deliver` SSRF rules.
 * - NEVER POSTs directly from the user's browser to third-party webhooks (prevents residential IP
 *   leakage and CORS failures); ALWAYS relays via same-origin `POST /api/tag40/deliver`.
 * - Persists pending requests across Passkey/passphrase unlock in `sessionStorage` and scrubs
 *   sensitive query parameters (`webhook`, `state`, `user_data`, `contract`) from the URL bar.
 */

import { isValidFortAddress } from "../crypto/fortitude";

export const PENDING_TAG40_REQUEST_STORAGE_KEY = "honeypot:pending_tag40_request:v1";
export const MAX_TAG40_LABEL_LEN = 120;
export const MAX_TAG40_WEBHOOK_URL_LEN = 2048;
export const MAX_TAG40_USER_DATA_BYTES = 4096;
const PENDING_TAG40_TTL_MS = 30 * 60 * 1000; // 30 minutes

export interface PendingTag40Request {
  contract: string;
  chainId: 4314 | 4134;
  label?: string;
  webhookUrl?: string;
  webhookHost?: string;
  isThirdPartyWebhook?: boolean;
  userData?: string;
  createdAt: number;
}

export interface ExtractedTag40Location {
  hadTag40Param: boolean;
  request: PendingTag40Request | null;
  error: string | null;
  cleanUrl: string;
}

const DISALLOWED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".home.arpa",
  ".arpa",
  ".lan",
  ".corp",
  ".intranet",
  ".nip.io",
  ".sslip.io",
  ".xip.io",
  ".localtest.me",
  ".lvh.me",
  ".vcap.me",
];

const DISALLOWED_EXACT_HOSTS = new Set([
  "localhost",
  "metadata",
  "instance-data",
  "honeypot.grexie.com",
  "honeypot.grexie.dev",
  "honeypot.solid.grexie.com",
]);

export function isThirdPartyWebhookHost(hostLower: string): boolean {
  const h = hostLower.trim().toLowerCase();
  return h !== "grexie.com" && !h.endsWith(".grexie.com");
}

/**
 * Strictly validates an optional `https://` webhook URL on the client before rendering consent UI.
 * Mirrors server-side SSRF protections in `src/tag40.rs`.
 */
export function validateTag40WebhookUrlClient(
  raw: string
): { ok: true; url: string; host: string; isThirdParty: boolean } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: "Empty webhook URL." };
  }
  if (trimmed.length > MAX_TAG40_WEBHOOK_URL_LEN) {
    return { ok: false, error: `Webhook URL exceeds ${MAX_TAG40_WEBHOOK_URL_LEN}-character limit.` };
  }
  if (/[\x00-\x20\x7f\\#]/.test(trimmed)) {
    return { ok: false, error: "Webhook URL contains invalid characters or URL fragments." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid webhook URL format." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Webhook URL must strictly use https://." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Webhook URL must not include embedded credentials." };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, error: "Webhook URL must use standard HTTPS port 443." };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host.length > 253 ||
    host.includes("[") ||
    host.includes("]") ||
    host.includes(":") ||
    !host.includes(".") ||
    host.startsWith(".") ||
    host.endsWith(".") ||
    host.includes("..")
  ) {
    return { ok: false, error: "Webhook URL must target a valid public HTTPS domain name." };
  }
  if (
    DISALLOWED_EXACT_HOSTS.has(host) ||
    DISALLOWED_HOST_SUFFIXES.some((sfx) => host.endsWith(sfx))
  ) {
    return { ok: false, error: "Webhook URL targets a disallowed local, internal, or loopback host." };
  }
  const labels = host.split(".");
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return { ok: false, error: "Webhook URL contains an invalid DNS hostname label." };
    }
  }
  const tld = labels[labels.length - 1];
  const validTld = /^[a-z]{2,}$/.test(tld) || (tld.startsWith("xn--") && tld.length > 4);
  if (!validTld) {
    return { ok: false, error: "Webhook URL must not use raw IPv4/IPv6/numeric IP literals." };
  }
  return {
    ok: true,
    url: trimmed,
    host,
    isThirdParty: isThirdPartyWebhookHost(host),
  };
}

export function sanitizeTag40Label(raw: string): { ok: true; value: string } | { ok: false; error: string } {
  const cleaned = raw.replace(/[\x00-\x1f\x7f]/g, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length > MAX_TAG40_LABEL_LEN) {
    return {
      ok: false,
      error: `Request label exceeds ${MAX_TAG40_LABEL_LEN}-character limit.`,
    };
  }
  return { ok: true, value: cleaned };
}

export function validateTag40UserData(
  raw: string
): { ok: true; value: string } | { ok: false; error: string } {
  if (raw.includes("\0")) {
    return { ok: false, error: "user_data / state must not contain NUL bytes." };
  }
  const byteLen = new TextEncoder().encode(raw).length;
  if (byteLen > MAX_TAG40_USER_DATA_BYTES) {
    return {
      ok: false,
      error: `user_data / state exceeds ${MAX_TAG40_USER_DATA_BYTES}-byte limit (${byteLen} bytes).`,
    };
  }
  return { ok: true, value: raw };
}

const TAG40_QUERY_KEYS = [
  "action",
  "contract",
  "contract_address",
  "chain",
  "chain_id",
  "label",
  "webhook",
  "webhook_url",
  "state",
  "user_data",
];

/**
 * Extracts and validates `/?action=request-tag40&contract=fort1...&chain=4314&label=...&webhook=https://...&state=...`
 * from `window.location`, returning a scrubbed `cleanUrl` so webhook URLs and user state are removed from the address bar.
 */
export function extractTag40RequestFromLocation(loc: {
  pathname: string;
  search: string;
  hash: string;
}): ExtractedTag40Location {
  const sp = new URLSearchParams(loc.search.startsWith("?") ? loc.search.slice(1) : loc.search);
  const action = (sp.get("action") ?? "").trim().toLowerCase();
  if (action !== "request-tag40") {
    return {
      hadTag40Param: false,
      request: null,
      error: null,
      cleanUrl: `${loc.pathname || "/"}${loc.search}${loc.hash}`,
    };
  }

  const rawContract = (sp.get("contract") ?? sp.get("contract_address") ?? "").trim().toLowerCase();
  const c1 = sp.get("contract")?.trim().toLowerCase() ?? "";
  const c2 = sp.get("contract_address")?.trim().toLowerCase() ?? "";
  const rawChain = sp.get("chain")?.trim() ?? "";
  const rawChainId = sp.get("chain_id")?.trim() ?? "";
  const rawLabel = sp.get("label");
  const rawWh1 = sp.get("webhook")?.trim() ?? "";
  const rawWh2 = sp.get("webhook_url")?.trim() ?? "";
  const rawState = sp.get("state");
  const rawUserData = sp.get("user_data");

  for (const k of TAG40_QUERY_KEYS) {
    sp.delete(k);
  }
  const qs = sp.toString();
  const cleanUrl = `${loc.pathname || "/"}${qs ? `?${qs}` : ""}${loc.hash || ""}`;

  if (c1 && c2 && c1 !== c2) {
    return {
      hadTag40Param: true,
      request: null,
      error: "Conflicting contract and contract_address query parameters.",
      cleanUrl,
    };
  }
  if (!rawContract || !isValidFortAddress(rawContract)) {
    return {
      hadTag40Param: true,
      request: null,
      error: "Invalid or missing contract address (expected a valid Bech32m fort1... address).",
      cleanUrl,
    };
  }

  if (rawChain && rawChainId && rawChain !== rawChainId) {
    return {
      hadTag40Param: true,
      request: null,
      error: "Conflicting chain and chain_id query parameters.",
      cleanUrl,
    };
  }
  const chainStr = rawChain || rawChainId;
  if (chainStr !== "4314" && chainStr !== "4134") {
    return {
      hadTag40Param: true,
      request: null,
      error: "Invalid or missing chain parameter (expected 4314 for Maranaia Testnet or 4134 for Mainnet).",
      cleanUrl,
    };
  }
  const chainId: 4314 | 4134 = chainStr === "4134" ? 4134 : 4314;

  let label: string | undefined;
  if (rawLabel !== null && rawLabel !== "") {
    const checkedLabel = sanitizeTag40Label(rawLabel);
    if (!checkedLabel.ok) {
      return { hadTag40Param: true, request: null, error: checkedLabel.error, cleanUrl };
    }
    if (checkedLabel.value) label = checkedLabel.value;
  }

  if (rawWh1 && rawWh2 && rawWh1 !== rawWh2) {
    return {
      hadTag40Param: true,
      request: null,
      error: "Conflicting webhook and webhook_url query parameters.",
      cleanUrl,
    };
  }
  const rawWebhook = rawWh1 || rawWh2;
  let webhookUrl: string | undefined;
  let webhookHost: string | undefined;
  let isThirdPartyWebhook: boolean | undefined;
  if (rawWebhook) {
    const checkedWh = validateTag40WebhookUrlClient(rawWebhook);
    if (!checkedWh.ok) {
      return { hadTag40Param: true, request: null, error: checkedWh.error, cleanUrl };
    }
    webhookUrl = checkedWh.url;
    webhookHost = checkedWh.host;
    isThirdPartyWebhook = checkedWh.isThirdParty;
  }

  if (rawState !== null && rawUserData !== null && rawState !== rawUserData) {
    return {
      hadTag40Param: true,
      request: null,
      error: "Conflicting state and user_data query parameters.",
      cleanUrl,
    };
  }
  const rawUd = rawUserData ?? rawState;
  let userData: string | undefined;
  if (rawUd !== null) {
    const checkedUd = validateTag40UserData(rawUd);
    if (!checkedUd.ok) {
      return { hadTag40Param: true, request: null, error: checkedUd.error, cleanUrl };
    }
    userData = checkedUd.value;
  }

  return {
    hadTag40Param: true,
    request: {
      contract: rawContract,
      chainId,
      ...(label ? { label } : {}),
      ...(webhookUrl ? { webhookUrl, webhookHost, isThirdPartyWebhook } : {}),
      ...(userData !== undefined ? { userData } : {}),
      createdAt: Date.now(),
    },
    error: null,
    cleanUrl,
  };
}

export function savePendingTag40Request(req: PendingTag40Request): void {
  try {
    if (typeof sessionStorage === "undefined") return;
    sessionStorage.setItem(PENDING_TAG40_REQUEST_STORAGE_KEY, JSON.stringify(req));
  } catch {
    // ignore storage errors
  }
}

export function loadPendingTag40Request(nowMs = Date.now()): PendingTag40Request | null {
  try {
    if (typeof sessionStorage === "undefined") return null;
    const raw = sessionStorage.getItem(PENDING_TAG40_REQUEST_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingTag40Request>;
    if (
      !parsed ||
      typeof parsed.contract !== "string" ||
      !isValidFortAddress(parsed.contract) ||
      (parsed.chainId !== 4314 && parsed.chainId !== 4134) ||
      typeof parsed.createdAt !== "number" ||
      nowMs - parsed.createdAt > PENDING_TAG40_TTL_MS
    ) {
      sessionStorage.removeItem(PENDING_TAG40_REQUEST_STORAGE_KEY);
      return null;
    }
    if (parsed.webhookUrl) {
      const checkedWh = validateTag40WebhookUrlClient(parsed.webhookUrl);
      if (!checkedWh.ok) {
        sessionStorage.removeItem(PENDING_TAG40_REQUEST_STORAGE_KEY);
        return null;
      }
      parsed.webhookHost = checkedWh.host;
      parsed.isThirdPartyWebhook = checkedWh.isThirdParty;
    }
    if (parsed.userData !== undefined) {
      const checkedUd = validateTag40UserData(String(parsed.userData));
      if (!checkedUd.ok) {
        sessionStorage.removeItem(PENDING_TAG40_REQUEST_STORAGE_KEY);
        return null;
      }
    }
    return parsed as PendingTag40Request;
  } catch {
    return null;
  }
}

export function clearPendingTag40Request(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(PENDING_TAG40_REQUEST_STORAGE_KEY);
    }
  } catch {
    // ignore
  }
}

export interface Tag40WebhookDeliveryResult {
  ok: boolean;
  status?: number;
  error?: string;
}

/**
 * Relays an approved `tag40` to the destination webhook strictly via Honeypot's same-origin
 * server endpoint (`POST /api/tag40/deliver`). NEVER invokes `fetch(webhookUrl)` directly from the browser.
 */
export async function deliverTag40ViaServer(
  args: {
    webhookUrl: string;
    chainId: number;
    contract: string;
    tag40: string;
    tag40Hex: string;
    userData?: string;
  },
  fetchFn: typeof fetch = fetch
): Promise<Tag40WebhookDeliveryResult> {
  const checkedWh = validateTag40WebhookUrlClient(args.webhookUrl);
  if (!checkedWh.ok) {
    return { ok: false, error: checkedWh.error };
  }
  try {
    const res = await fetchFn("/api/tag40/deliver", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        webhook_url: checkedWh.url,
        chain_id: args.chainId,
        contract: args.contract.trim().toLowerCase(),
        tag40: args.tag40.trim().toLowerCase(),
        tag40_hex: args.tag40Hex.trim().toLowerCase(),
        ...(args.userData !== undefined ? { user_data: args.userData } : {}),
      }),
    });
    const json = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      status?: number;
      error?: string;
    };
    if (res.ok && json.ok) {
      return { ok: true, status: json.status ?? 200 };
    }
    return {
      ok: false,
      status: json.status ?? res.status,
      error: json.error || `Webhook delivery failed (HTTP ${res.status}).`,
    };
  } catch (err: any) {
    return {
      ok: false,
      error: err?.message || "Failed to contact Honeypot webhook relay.",
    };
  }
}
