import posthog from "posthog-js";
import type {
  CapturedNetworkRequest,
  CaptureResult,
  PostHogConfig,
} from "posthog-js";
import { redactSensitiveText } from "./consoleSanitizer";

export { redactSensitiveText };

const REDACTED = "[redacted]";

export const REPLAY_BLOCK_SELECTOR =
  '.ph-no-capture, [data-ph-no-capture], [data-pii], input[type="file"], canvas[data-qr], [data-qr]';
export const REPLAY_MASK_TEXT_SELECTOR = ".ph-mask, [data-pii-text]";

const ALLOWED_QUERY_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "ref",
  "network",
  "tab",
  "page",
]);

const SENSITIVE_ROUTE_PREFIXES = new Set([
  "action",
  "approve",
  "sign",
  "send",
  "oauth",
  "deploy",
  "wc",
  "oracle-bridge",
  "wallet",
]);

const URL_PROPERTY_KEYS = new Set([
  "$current_url",
  "$referrer",
  "$initial_referrer",
  "$prev_pageview_url",
  "url",
  "referrer",
]);

const PATH_PROPERTY_KEYS = new Set([
  "$pathname",
  "$session_entry_pathname",
  "$prev_pageview_pathname",
  "$current_url_path",
  "pathname",
]);

const PRESERVED_SYSTEM_KEYS = new Set([
  "$lib",
  "$lib_version",
  "$browser",
  "$browser_version",
  "$os",
  "$os_version",
  "$raw_user_agent",
  "$session_id",
  "$window_id",
  "$device_id",
  "distinct_id",
  "$insert_id",
  "$host",
  "$session_entry_host",
]);

export interface PosthogRuntimeConfig {
  token: string;
  host: string;
  uiHost?: string;
}

export interface GrexieSupportReplayResult {
  supported: boolean;
  active: boolean;
  sessionId: string | null;
  replayUrl: string | null;
}

export interface GrexieSupportReplayBridge {
  readonly optInSessionReplay: () => GrexieSupportReplayResult;
  readonly optOutSessionReplay: () => void;
  readonly isSessionReplayActive: () => boolean;
  readonly getSessionId: () => string | null;
  readonly getReplayUrl: () => string | null;
}

declare global {
  interface Window {
    __grexieSupportReplay?: GrexieSupportReplayBridge;
  }
}

function readMetaContent(doc: Pick<Document, "querySelector"> | undefined, name: string): string {
  if (!doc) return "";
  try {
    const el = doc.querySelector(`meta[name="${name}"]`);
    return el?.getAttribute("content")?.trim() ?? "";
  } catch {
    return "";
  }
}

function isValidAnalyticsOriginUrl(raw: string): boolean {
  if (!raw || raw.length > 256) return false;
  try {
    const u = new URL(raw);
    if (u.username || u.password || u.search || u.hash) return false;
    if (u.protocol === "https:") return true;
    return (
      u.protocol === "http:" &&
      (u.hostname === "localhost" || u.hostname === "127.0.0.1")
    );
  } catch {
    return false;
  }
}

export function resolvePosthogConfig(
  envOverride?: Record<string, unknown>,
  docOverride?: Pick<Document, "querySelector"> | null
): PosthogRuntimeConfig | null {
  const doc =
    docOverride === undefined
      ? typeof document !== "undefined"
        ? document
        : undefined
      : (docOverride ?? undefined);

  const metaEnv =
    envOverride ??
    ((typeof import.meta !== "undefined" ? (import.meta as any).env : undefined) as
      | Record<string, unknown>
      | undefined) ??
    {};

  const token =
    readMetaContent(doc, "posthog-token") ||
    String(metaEnv.VITE_POSTHOG_PROJECT_TOKEN ?? "").trim();
  const host =
    readMetaContent(doc, "posthog-host") ||
    String(metaEnv.VITE_POSTHOG_HOST ?? "").trim();
  const uiHost =
    readMetaContent(doc, "posthog-ui-host") ||
    String(metaEnv.VITE_POSTHOG_UI_HOST ?? "").trim();

  if (!token || !host) {
    if (metaEnv.DEV && (token || host)) {
      console.warn(
        "[analytics] PostHog disabled: both project token and host are required."
      );
    }
    return null;
  }

  if (!isValidAnalyticsOriginUrl(host)) {
    if (metaEnv.DEV) {
      console.warn("[analytics] PostHog disabled: invalid host URL.");
    }
    return null;
  }

  const normalizedHost = host.replace(/\/+$/, "");
  const normalizedUiHost =
    uiHost && isValidAnalyticsOriginUrl(uiHost) ? uiHost.replace(/\/+$/, "") : undefined;

  return {
    token,
    host: normalizedHost,
    ...(normalizedUiHost ? { uiHost: normalizedUiHost } : {}),
  };
}

function sanitizePathname(rawPath: string): string {
  const parts = rawPath.split("/");
  const out: string[] = [];
  let normalizeDynamicTail = false;

  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) {
      if (i === 0) out.push("");
      continue;
    }

    if (normalizeDynamicTail) {
      out.push(REDACTED);
      continue;
    }

    const lower = seg.toLowerCase();
    if (SENSITIVE_ROUTE_PREFIXES.has(lower)) {
      out.push(lower);
      normalizeDynamicTail = true;
      continue;
    }

    if (
      /^0x[0-9a-f]{16,}$/i.test(seg) ||
      /^fort1[a-z0-9]{20,}$/i.test(seg) ||
      /^forts[123]:[A-Za-z0-9_-]+$/i.test(seg) ||
      /^[0-9a-f]{64}$/i.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
      /^(act|dep|bun|hp|ses)_[A-Za-z0-9_-]{8,}$/i.test(seg) ||
      seg.length > 48
    ) {
      out.push(REDACTED);
      continue;
    }

    out.push(scrubAnalyticsString(seg));
  }

  const joined = out.join("/");
  return joined.startsWith("/") ? joined : `/${joined}`;
}

export function sanitizeAnalyticsUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";

  if (trimmed.startsWith("/")) {
    const noHash = trimmed.split("#")[0] ?? "/";
    const [pathPart, queryPart = ""] = noHash.split("?");
    const cleanPath = sanitizePathname(pathPart || "/");
    if (!queryPart) return cleanPath;
    const kept = new URLSearchParams();
    const rawParams = new URLSearchParams(queryPart);
    rawParams.forEach((v, k) => {
      if (ALLOWED_QUERY_PARAMS.has(k.toLowerCase())) {
        kept.set(k.toLowerCase(), scrubAnalyticsString(v));
      }
    });
    const qs = kept.toString();
    return qs ? `${cleanPath}?${qs}` : cleanPath;
  }

  try {
    const u = new URL(trimmed);
    u.hash = "";
    u.username = "";
    u.password = "";
    const cleanPath = sanitizePathname(u.pathname || "/");
    const kept = new URLSearchParams();
    u.searchParams.forEach((v, k) => {
      if (ALLOWED_QUERY_PARAMS.has(k.toLowerCase())) {
        kept.set(k.toLowerCase(), scrubAnalyticsString(v));
      }
    });
    const qs = kept.toString();
    return `${u.origin}${cleanPath}${qs ? `?${qs}` : ""}`;
  } catch {
    return scrubAnalyticsString(trimmed.split("#")[0] ?? "");
  }
}

export function scrubAnalyticsString(raw: string): string {
  if (!raw) return raw;
  let out = raw;
  // Preserve origin + allowed query params on clean URLs while stripping #hash fragments
  out = out.replace(/(https?:\/\/[^\s#?]+)(#[^\s]*)/gi, (_, base) => sanitizeAnalyticsUrl(base));
  return redactSensitiveText(out);
}

export function sanitizeReplayAttribute(name: string, value: string): string {
  const lower = String(name || "").toLowerCase();
  if (lower === "href" || lower === "src" || lower === "action" || lower === "formaction") {
    if (value.trim().toLowerCase().startsWith("data:")) {
      return "data:[redacted]";
    }
    return sanitizeAnalyticsUrl(value);
  }
  if (
    lower === "value" ||
    lower === "title" ||
    lower === "alt" ||
    lower === "placeholder" ||
    lower === "aria-label" ||
    lower.startsWith("data-")
  ) {
    return lower === "data-pii" || lower === "data-qr" || lower === "data-ph-no-capture"
      ? value
      : REDACTED;
  }
  return redactSensitiveText(value);
}

export function sanitizeCapturedNetworkRequest(
  data: CapturedNetworkRequest | null | undefined
): CapturedNetworkRequest | null {
  if (!data) return null;
  const cleanedName =
    typeof data.name === "string" ? sanitizeAnalyticsUrl(data.name) : data.name;
  return {
    ...data,
    name: cleanedName,
    requestHeaders: undefined,
    responseHeaders: undefined,
    requestBody: null,
    responseBody: null,
  };
}

function sanitizeValue(val: unknown, key?: string, depth = 0): unknown {
  if (depth > 6) return REDACTED;
  if (val == null || typeof val === "number" || typeof val === "boolean") {
    return val;
  }
  if (typeof val === "string") {
    if (key && URL_PROPERTY_KEYS.has(key)) {
      return sanitizeAnalyticsUrl(val);
    }
    if (key && PATH_PROPERTY_KEYS.has(key)) {
      return sanitizePathname(val.split("#")[0]?.split("?")[0] || "/");
    }
    if (/^https?:\/\//i.test(val.trim())) {
      return sanitizeAnalyticsUrl(val);
    }
    return scrubAnalyticsString(val);
  }
  if (Array.isArray(val)) {
    if (key === "$elements") {
      return val.map((el) => {
        if (!el || typeof el !== "object") return sanitizeValue(el, undefined, depth + 1);
        const rec = el as Record<string, unknown>;
        const safeEl: Record<string, unknown> = {};
        if (typeof rec.tag_name === "string") safeEl.tag_name = rec.tag_name;
        if (typeof rec.nth_child === "number") safeEl.nth_child = rec.nth_child;
        if (typeof rec.nth_of_type === "number") safeEl.nth_of_type = rec.nth_of_type;
        if (Array.isArray(rec.classes)) {
          safeEl.classes = rec.classes
            .filter((c): c is string => typeof c === "string")
            .map((c) => scrubAnalyticsString(c));
        }
        return safeEl;
      });
    }
    return val.map((item) => sanitizeValue(item, undefined, depth + 1));
  }
  if (typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (k === "$elements_chain" || k === "$el_text" || k.startsWith("attr__")) {
        continue;
      }
      if (
        k.toLowerCase().includes("secret") ||
        k.toLowerCase().includes("mnemonic") ||
        k.toLowerCase().includes("private_key") ||
        k.toLowerCase().includes("password") ||
        k.toLowerCase().includes("passphrase") ||
        k.toLowerCase().includes("auth_token") ||
        k.toLowerCase().includes("bearer")
      ) {
        out[k] = REDACTED;
        continue;
      }
      out[k] = sanitizeValue(v, k, depth + 1);
    }
    return out;
  }
  return undefined;
}

let activeProjectToken: string | null = null;

export function sanitizeAnalyticsEvent(
  event: CaptureResult | null | undefined,
  configuredToken?: string
): CaptureResult | null {
  if (!event) return null;
  const expectedToken = configuredToken ?? activeProjectToken;
  const rawProps = event.properties as Record<string, any> | undefined;
  const sanitizedProps = rawProps
    ? (sanitizeValue(rawProps) as Record<string, any>)
    : undefined;
  if (rawProps && sanitizedProps) {
    if (
      typeof rawProps.token === "string" &&
      (expectedToken
        ? rawProps.token === expectedToken
        : /^phc_[A-Za-z0-9_-]{12,}$/.test(rawProps.token))
    ) {
      sanitizedProps.token = rawProps.token;
    }
    for (const sysKey of PRESERVED_SYSTEM_KEYS) {
      if (typeof rawProps[sysKey] === "string") {
        sanitizedProps[sysKey] = rawProps[sysKey];
      }
    }
  }
  const sanitizedSet = event.$set
    ? (sanitizeValue(event.$set) as Record<string, any>)
    : undefined;
  const sanitizedSetOnce = event.$set_once
    ? (sanitizeValue(event.$set_once) as Record<string, any>)
    : undefined;

  return {
    ...event,
    ...(sanitizedProps ? { properties: sanitizedProps } : {}),
    ...(sanitizedSet ? { $set: sanitizedSet } : {}),
    ...(sanitizedSetOnce ? { $set_once: sanitizedSetOnce } : {}),
  };
}

export function buildPosthogInitOptions(cfg: PosthogRuntimeConfig): Partial<PostHogConfig> {
  activeProjectToken = cfg.token;
  return {
    api_host: cfg.host,
    ...(cfg.uiHost ? { ui_host: cfg.uiHost } : {}),
    defaults: "2026-08-30",
    disable_session_recording: true,
    disable_surveys: true,
    capture_performance: { web_vitals: true },
    person_profiles: "identified_only",
    mask_all_text: true,
    mask_all_element_attributes: true,
    mask_personal_data_properties: true,
    session_recording: {
      maskAllInputs: true,
      blockSelector: REPLAY_BLOCK_SELECTOR,
      maskTextSelector: REPLAY_MASK_TEXT_SELECTOR,
      recordHeaders: false,
      recordBody: false,
      recordCrossOriginIframes: false,
      maskCapturedNetworkRequestFn: sanitizeCapturedNetworkRequest,
      maskTextFn: (text: string) => redactSensitiveText(text),
      maskAttributeFn: (name: string, value: string) => sanitizeReplayAttribute(name, value),
    },
    before_send: sanitizeAnalyticsEvent,
  };
}

let analyticsInitialized = false;

export interface ReplayBridgeClient {
  set_config?: (cfg: Record<string, unknown>) => void;
  startSessionRecording?: (override?: {
    sampling?: boolean;
    linked_flag?: boolean;
    url_trigger?: true;
    event_trigger?: true;
  }) => void;
  stopSessionRecording?: () => void;
  sessionRecordingStarted?: () => boolean;
  get_session_id?: () => string;
  get_session_replay_url?: (options?: { withTimestamp?: boolean }) => string;
}

export function createSupportReplayBridge(
  isSupported: () => boolean,
  client: ReplayBridgeClient = posthog as unknown as ReplayBridgeClient
): GrexieSupportReplayBridge {
  return Object.freeze({
    optInSessionReplay(): GrexieSupportReplayResult {
      if (!isSupported()) {
        return {
          supported: false,
          active: false,
          sessionId: null,
          replayUrl: null,
        };
      }
      try {
        client.set_config?.({ enable_recording_console_log: true });
        client.startSessionRecording?.({
          sampling: true,
          linked_flag: true,
          url_trigger: true,
          event_trigger: true,
        });
        const active = Boolean(client.sessionRecordingStarted?.());
        const sessionId = client.get_session_id?.() ?? null;
        const rawReplayUrl = client.get_session_replay_url?.() ?? null;
        let replayUrl: string | null = rawReplayUrl;
        if (rawReplayUrl) {
          try {
            const u = new URL(rawReplayUrl);
            u.hash = "";
            replayUrl = u.toString();
          } catch {
            replayUrl = null;
          }
        }
        return { supported: true, active, sessionId, replayUrl };
      } catch (err) {
        console.error("[honeypot:analytics] optInSessionReplay failed", {
          reason: err instanceof Error ? err.message : "unknown_error",
        });
        return {
          supported: true,
          active: false,
          sessionId: null,
          replayUrl: null,
        };
      }
    },
    optOutSessionReplay(): void {
      if (!isSupported()) return;
      try {
        client.set_config?.({ enable_recording_console_log: false });
        client.stopSessionRecording?.();
      } catch (err) {
        console.error("[honeypot:analytics] optOutSessionReplay failed", {
          reason: err instanceof Error ? err.message : "unknown_error",
        });
      }
    },
    isSessionReplayActive(): boolean {
      if (!isSupported()) return false;
      try {
        return Boolean(client.sessionRecordingStarted?.());
      } catch {
        return false;
      }
    },
    getSessionId(): string | null {
      if (!isSupported()) return null;
      try {
        return client.get_session_id?.() ?? null;
      } catch {
        return null;
      }
    },
    getReplayUrl(): string | null {
      if (!isSupported()) return null;
      try {
        const raw = client.get_session_replay_url?.({ withTimestamp: true }) ?? null;
        if (raw && /^https:\/\//i.test(raw)) {
          const u = new URL(raw);
          u.hash = "";
          return u.toString();
        }
        const sid = client.get_session_id?.() ?? null;
        return sid ? `posthog-session:${sid}` : null;
      } catch {
        return null;
      }
    },
  });
}

export function installSupportReplayBridge(
  targetWindow: Pick<Window, "__grexieSupportReplay"> = typeof window !== "undefined"
    ? window
    : ({} as Window),
  isSupported: () => boolean = () => analyticsInitialized,
  client: ReplayBridgeClient = posthog as unknown as ReplayBridgeClient
): GrexieSupportReplayBridge {
  const bridge = createSupportReplayBridge(isSupported, client);
  try {
    Object.defineProperty(targetWindow, "__grexieSupportReplay", {
      value: bridge,
      writable: false,
      configurable: true,
      enumerable: false,
    });
  } catch {
    (targetWindow as any).__grexieSupportReplay = bridge;
  }
  return bridge;
}

export function initPosthogAnalytics(): boolean {
  if (typeof window !== "undefined" && window.location?.pathname?.startsWith("/oracle-bridge")) {
    const win = window as unknown as {
      grexieSupportConfig?: { visible?: boolean };
      GrexieSupport?: { hide?: () => void };
    };
    win.grexieSupportConfig = Object.assign({}, win.grexieSupportConfig, { visible: false });
    win.GrexieSupport?.hide?.();
  }
  if (typeof window !== "undefined" && !window.__grexieSupportReplay) {
    installSupportReplayBridge(window, () => analyticsInitialized, posthog as unknown as ReplayBridgeClient);
  }
  if (analyticsInitialized) return true;
  if (typeof window === "undefined" || typeof document === "undefined") return false;

  const cfg = resolvePosthogConfig();
  if (!cfg) return false;

  posthog.init(cfg.token, buildPosthogInitOptions(cfg));
  analyticsInitialized = true;
  return true;
}
