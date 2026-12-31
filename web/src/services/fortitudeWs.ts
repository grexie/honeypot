/**
 * Honeypot — Self-Healing Fortitude RPC WebSocket Head Tracker
 *
 * Connects directly to `wss://<fortitude-rpc-host>/ws` (allowlisted in `DEFAULT_CSP`)
 * to stream live `BlockEvent` frames (`{ event: "head"|"block", chain_id, height,
 * finalized_height, state_root, note_root, nullifier_root, tx_count }`).
 *
 * Zero idle HTTP polling: invokes `onStateRootsChanged` ONLY when `note_root` or
 * `nullifier_root` actually changes from the previously observed baseline!
 */

import type { WebSocketLike } from "./walletConnect";

export interface FortitudeHeadEvent {
  event: string;
  chain_id: number;
  height: number;
  finalized_height: number;
  timestamp_ms?: number;
  state_root: string;
  accounts_root?: string;
  note_root: string;
  nullifier_root: string;
  tx_count: number;
}

export interface SelfHealingFortitudeWsOptions {
  rpcUrl: string;
  expectedChainId?: number;
  watchdogMs?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterFn?: (max: number) => number;
  webSocketFactory?: (url: string) => WebSocketLike;
  eventTargetWindow?: EventTarget | null;
  eventTargetDocument?: (EventTarget & { visibilityState?: string }) | null;
  onHead?: (event: FortitudeHeadEvent) => void;
  onStateRootsChanged?: (event: FortitudeHeadEvent) => void;
}

const WS_CONNECTING = 0;
const WS_OPEN = 1;

const ALLOWED_FORTITUDE_WS_HOSTS = new Set<string>([
  "rpc.testnet-maranaia.fortitude.grexie.com",
  "rpc.mainnet.fortitude.grexie.com",
]);

/**
 * Validates a Fortitude RPC URL against Honeypot's allowlisted Fortitude hosts and
 * returns the corresponding `wss://<host>/ws` endpoint (fail closed -> `null`).
 */
export function resolveFortitudeWsUrl(rpcUrl: string): string | null {
  try {
    const trimmed = rpcUrl.trim();
    if (!trimmed) return null;
    const url = new URL(trimmed);
    if (url.protocol !== "https:") return null;
    if (url.username || url.password) return null;
    if (url.port && url.port !== "443") return null;
    const hostLower = url.hostname.toLowerCase();
    if (!ALLOWED_FORTITUDE_WS_HOSTS.has(hostLower)) return null;
    return `wss://${hostLower}/ws`;
  } catch {
    return null;
  }
}

function parseBlockEvent(raw: unknown): FortitudeHeadEvent | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (
    typeof o.event !== "string" ||
    typeof o.chain_id !== "number" ||
    !Number.isFinite(o.chain_id) ||
    typeof o.height !== "number" ||
    !Number.isFinite(o.height) ||
    typeof o.note_root !== "string" ||
    typeof o.nullifier_root !== "string"
  ) {
    return null;
  }
  return {
    event: o.event,
    chain_id: o.chain_id,
    height: o.height,
    finalized_height: typeof o.finalized_height === "number" ? o.finalized_height : 0,
    timestamp_ms: typeof o.timestamp_ms === "number" ? o.timestamp_ms : undefined,
    state_root: typeof o.state_root === "string" ? o.state_root : "",
    accounts_root: typeof o.accounts_root === "string" ? o.accounts_root : undefined,
    note_root: o.note_root,
    nullifier_root: o.nullifier_root,
    tx_count: typeof o.tx_count === "number" ? o.tx_count : 0,
  };
}

export class SelfHealingFortitudeWs {
  private readonly wsUrl: string | null;
  private readonly expectedChainId?: number;
  private readonly watchdogMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly jitterFn: (max: number) => number;
  private readonly wsFactory: (url: string) => WebSocketLike;
  private readonly winTarget: EventTarget | null;
  private readonly docTarget: (EventTarget & { visibilityState?: string }) | null;
  private readonly onHead?: (event: FortitudeHeadEvent) => void;
  private readonly onStateRootsChanged?: (event: FortitudeHeadEvent) => void;

  private ws: WebSocketLike | null = null;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdogTimer: ReturnType<typeof setTimeout> | null = null;
  private started = false;
  private closed = false;
  private envListenersAttached = false;

  private lastNoteRoot: string | null = null;
  private lastNullifierRoot: string | null = null;

  private readonly handleOnline = (): void => {
    if (this.closed || !this.started) return;
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      this.reconnectAttempt = 0;
      this.forceReconnect();
    } else {
      // Shorten watchdog after network flap to rapidly heal half-open sockets.
      this.armWatchdog(Math.min(this.watchdogMs, 10_000));
    }
  };

  private readonly handleVisibilityChange = (): void => {
    if (this.closed || !this.started) return;
    if (this.docTarget?.visibilityState && this.docTarget.visibilityState !== "visible") return;
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      this.reconnectAttempt = 0;
      this.forceReconnect();
    } else {
      this.armWatchdog(Math.min(this.watchdogMs, 10_000));
    }
  };

  constructor(options: SelfHealingFortitudeWsOptions) {
    this.wsUrl = resolveFortitudeWsUrl(options.rpcUrl);
    this.expectedChainId = options.expectedChainId;
    this.watchdogMs = options.watchdogMs ?? 40_000;
    this.baseBackoffMs = options.baseBackoffMs ?? 500;
    this.maxBackoffMs = options.maxBackoffMs ?? 20_000;
    this.jitterFn = options.jitterFn ?? ((max: number) => Math.random() * max);
    this.wsFactory =
      options.webSocketFactory ?? ((url: string) => new WebSocket(url) as unknown as WebSocketLike);
    this.winTarget =
      options.eventTargetWindow !== undefined
        ? options.eventTargetWindow
        : typeof window !== "undefined"
          ? window
          : null;
    this.docTarget =
      options.eventTargetDocument !== undefined
        ? options.eventTargetDocument
        : typeof document !== "undefined"
          ? document
          : null;
    this.onHead = options.onHead;
    this.onStateRootsChanged = options.onStateRootsChanged;
  }

  get isOpen(): boolean {
    return Boolean(this.ws && this.ws.readyState === WS_OPEN);
  }

  get url(): string | null {
    return this.wsUrl;
  }

  start(): void {
    if (this.closed || !this.wsUrl) return;
    this.started = true;
    this.attachEnvListeners();
    if (
      this.ws &&
      (this.ws.readyState === WS_OPEN || this.ws.readyState === WS_CONNECTING)
    ) {
      return;
    }
    this.openSocket();
  }

  close(): void {
    this.closed = true;
    this.started = false;
    this.detachEnvListeners();
    this.clearTimers();
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      try {
        sock.close(1000, "closed");
      } catch {}
    }
  }

  private attachEnvListeners(): void {
    if (this.envListenersAttached) return;
    this.envListenersAttached = true;
    try {
      this.winTarget?.addEventListener("online", this.handleOnline);
    } catch {}
    try {
      this.docTarget?.addEventListener("visibilitychange", this.handleVisibilityChange);
    } catch {}
  }

  private detachEnvListeners(): void {
    if (!this.envListenersAttached) return;
    this.envListenersAttached = false;
    try {
      this.winTarget?.removeEventListener("online", this.handleOnline);
    } catch {}
    try {
      this.docTarget?.removeEventListener("visibilitychange", this.handleVisibilityChange);
    } catch {}
  }

  private clearTimers(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.watchdogTimer !== null) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  private armWatchdog(ms = this.watchdogMs): void {
    if (this.watchdogTimer !== null) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
    if (this.closed || !this.started) return;
    this.watchdogTimer = setTimeout(() => {
      this.watchdogTimer = null;
      this.forceReconnect();
    }, ms);
  }

  private forceReconnect(): void {
    if (this.closed) return;
    this.clearTimers();
    const old = this.ws;
    this.ws = null;
    if (old) {
      try {
        old.close(4000, "watchdog-reconnect");
      } catch {}
    }
    if (this.started) {
      this.openSocket();
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || !this.started || this.reconnectTimer !== null) return;
    const exp = Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, this.reconnectAttempt));
    const jitter = this.jitterFn(Math.max(1, Math.floor(exp * 0.25)));
    const delay = Math.min(this.maxBackoffMs, Math.max(1, Math.round(exp * 0.85 + jitter)));
    this.reconnectAttempt = Math.min(this.reconnectAttempt + 1, 10);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.openSocket();
    }, delay);
  }

  private openSocket(): void {
    if (this.closed || !this.wsUrl) return;
    let sock: WebSocketLike;
    try {
      sock = this.wsFactory(this.wsUrl);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = sock;

    sock.onopen = () => {
      if (this.ws !== sock || this.closed) return;
      this.reconnectAttempt = 0;
      this.armWatchdog();
    };

    sock.onmessage = (ev) => {
      if (this.ws !== sock || this.closed) return;
      this.armWatchdog();
      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      const head = parseBlockEvent(parsedJson);
      if (!head) return;
      if (this.expectedChainId !== undefined && head.chain_id !== this.expectedChainId) {
        return;
      }

      try {
        this.onHead?.(head);
      } catch {}

      if (this.lastNoteRoot === null && this.lastNullifierRoot === null) {
        // Initial baseline head snapshot on first connect — do NOT trigger redundant refresh.
        this.lastNoteRoot = head.note_root;
        this.lastNullifierRoot = head.nullifier_root;
        return;
      }

      if (
        head.note_root !== this.lastNoteRoot ||
        head.nullifier_root !== this.lastNullifierRoot
      ) {
        this.lastNoteRoot = head.note_root;
        this.lastNullifierRoot = head.nullifier_root;
        try {
          this.onStateRootsChanged?.(head);
        } catch {}
      }
    };

    sock.onerror = () => {
      // Wait for onclose to schedule backoff reconnect.
    };

    sock.onclose = () => {
      if (this.ws !== sock) return;
      this.ws = null;
      if (this.watchdogTimer !== null) {
        clearTimeout(this.watchdogTimer);
        this.watchdogTimer = null;
      }
      if (!this.closed && this.started) {
        this.scheduleReconnect();
      }
    };
  }
}
