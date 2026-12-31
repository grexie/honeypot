/**
 * Honeypot — Self-Healing Fortitude RPC WebSocket Head Tracker & Delta Sync Pacer
 *
 * Connects directly to `wss://<fortitude-rpc-host>/ws` (allowlisted in `DEFAULT_CSP`)
 * to stream live `BlockEvent` frames (`{ event: "head"|"block", chain_id, height,
 * finalized_height, state_root, note_root, nullifier_root, tx_count }`).
 *
 * Liveness:
 * - Maranaia's empty-block interval is 60s and `fort-node`'s 25s pings are RFC 6455 control
 *   frames invisible to browser JS `onmessage`. Rather than killing healthy sockets on silence,
 *   we send an active JSON-RPC heartbeat (`fort_blockNumber`) every `30_000ms` (and on
 *   `online`/`visibilitychange` when open), arming a `10_000ms` watchdog ONLY while a probe
 *   is in flight and clearing it on ANY inbound frame (`BlockEvent` or JSON-RPC result).
 *
 * Zero idle HTTP polling: invokes `onStateRootsChanged` ONLY when `note_root` or
 * `nullifier_root` actually changes from the previously observed baseline.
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

export interface FortitudeStateRootChanges {
  noteRootChanged: boolean;
  nullifierRootChanged: boolean;
}

export interface SelfHealingFortitudeWsOptions {
  rpcUrl: string;
  expectedChainId?: number;
  heartbeatMs?: number;
  watchdogMs?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterFn?: (max: number) => number;
  webSocketFactory?: (url: string) => WebSocketLike;
  eventTargetWindow?: EventTarget | null;
  eventTargetDocument?: (EventTarget & { visibilityState?: string }) | null;
  onHead?: (event: FortitudeHeadEvent) => void;
  onStateRootsChanged?: (
    event: FortitudeHeadEvent,
    changes: FortitudeStateRootChanges
  ) => void;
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
  private readonly heartbeatMs: number;
  private readonly watchdogMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly jitterFn: (max: number) => number;
  private readonly wsFactory: (url: string) => WebSocketLike;
  private readonly winTarget: EventTarget | null;
  private readonly docTarget: (EventTarget & { visibilityState?: string }) | null;
  private readonly onHead?: (event: FortitudeHeadEvent) => void;
  private readonly onStateRootsChanged?: (
    event: FortitudeHeadEvent,
    changes: FortitudeStateRootChanges
  ) => void;

  private ws: WebSocketLike | null = null;
  private reconnectAttempt = 0;
  private heartbeatReqId = 1;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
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
      // Active JSON-RPC probe verifies the socket survived the network flap without killing healthy sockets.
      this.sendHeartbeatWithWatchdog();
    }
  };

  private readonly handleVisibilityChange = (): void => {
    if (this.closed || !this.started) return;
    if (this.docTarget?.visibilityState && this.docTarget.visibilityState !== "visible") return;
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      this.reconnectAttempt = 0;
      this.forceReconnect();
    } else {
      // Active JSON-RPC probe verifies Safari didn't kill TCP while backgrounded.
      this.sendHeartbeatWithWatchdog();
    }
  };

  constructor(options: SelfHealingFortitudeWsOptions) {
    this.wsUrl = resolveFortitudeWsUrl(options.rpcUrl);
    this.expectedChainId = options.expectedChainId;
    this.heartbeatMs = options.heartbeatMs ?? 30_000;
    this.watchdogMs = options.watchdogMs ?? 10_000;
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
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.watchdogTimer !== null) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  private clearWatchdog(): void {
    if (this.watchdogTimer !== null) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  /**
   * Sends a lightweight JSON-RPC `fort_blockNumber` heartbeat (which `fort-node` answers in ~5ms
   * without leaving legacy `BlockEvent` streaming) and arms the response watchdog ONLY while the
   * probe is in flight.
   */
  private sendHeartbeatWithWatchdog(): void {
    if (this.closed || !this.started || !this.ws || this.ws.readyState !== WS_OPEN) return;
    const id = this.heartbeatReqId++;
    try {
      this.ws.send(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "fort_blockNumber",
          params: [],
        })
      );
    } catch {
      this.forceReconnect();
      return;
    }
    if (this.watchdogTimer === null) {
      this.watchdogTimer = setTimeout(() => {
        this.watchdogTimer = null;
        this.forceReconnect();
      }, this.watchdogMs);
    }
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
      this.clearWatchdog();
      if (this.heartbeatTimer !== null) clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = setInterval(() => {
        this.sendHeartbeatWithWatchdog();
      }, this.heartbeatMs);
    };

    sock.onmessage = (ev) => {
      if (this.ws !== sock || this.closed) return;
      // ANY inbound frame (BlockEvent OR JSON-RPC fort_blockNumber result) proves liveness.
      this.clearWatchdog();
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

      const noteRootChanged = head.note_root !== this.lastNoteRoot;
      const nullifierRootChanged = head.nullifier_root !== this.lastNullifierRoot;
      if (noteRootChanged || nullifierRootChanged) {
        this.lastNoteRoot = head.note_root;
        this.lastNullifierRoot = head.nullifier_root;
        try {
          this.onStateRootsChanged?.(head, { noteRootChanged, nullifierRootChanged });
        } catch {}
      }
    };

    sock.onerror = () => {
      // Wait for onclose to schedule backoff reconnect.
    };

    sock.onclose = () => {
      if (this.ws !== sock) return;
      this.ws = null;
      if (this.heartbeatTimer !== null) {
        clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = null;
      }
      this.clearWatchdog();
      if (!this.closed && this.started) {
        this.scheduleReconnect();
      }
    };
  }
}

export interface FortitudeDeltaSignal {
  noteRootChanged: boolean;
  nullifierRootChanged: boolean;
  tipHeight: number;
}

export interface FortitudeWsDeltaPacerOptions {
  initialDebounceMs?: number;
  minIntervalMs?: number;
  eventTargetDocument?: (EventTarget & { visibilityState?: string }) | null;
  onSync: (signal: FortitudeDeltaSignal) => Promise<void>;
}

/**
 * Single-flight burst pacer for WebSocket-driven Fortitude delta syncs:
 * - Never allows two overlapping sync runs (`inFlight` lock).
 * - Coalesces continuous block bursts to at most one sync every `minIntervalMs` (default `4_000ms`),
 *   running at most ONE trailing catch-up pass after the active run completes.
 * - Pauses completely while `document.visibilityState === "hidden"` and runs ONE coalesced pass
 *   immediately when the tab returns to `"visible"`.
 */
export class FortitudeWsDeltaPacer {
  private readonly initialDebounceMs: number;
  private readonly minIntervalMs: number;
  private readonly docTarget: (EventTarget & { visibilityState?: string }) | null;
  private readonly onSync: (signal: FortitudeDeltaSignal) => Promise<void>;

  private pendingNoteRootChanged = false;
  private pendingNullifierRootChanged = false;
  private pendingTipHeight = 0;
  private inFlight = false;
  private lastRunFinishedAt = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private disposed = false;

  private readonly handleVisibilityChange = (): void => {
    if (this.disposed) return;
    if (this.docTarget?.visibilityState && this.docTarget.visibilityState !== "visible") return;
    if (this.pendingNoteRootChanged || this.pendingNullifierRootChanged) {
      // Flush ONE coalesced catch-up pass immediately on tab return.
      this.lastRunFinishedAt = 0;
      this.schedule(0);
    }
  };

  constructor(options: FortitudeWsDeltaPacerOptions) {
    this.initialDebounceMs = options.initialDebounceMs ?? 400;
    this.minIntervalMs = options.minIntervalMs ?? 4_000;
    this.docTarget =
      options.eventTargetDocument !== undefined
        ? options.eventTargetDocument
        : typeof document !== "undefined"
          ? document
          : null;
    this.onSync = options.onSync;
    try {
      this.docTarget?.addEventListener("visibilitychange", this.handleVisibilityChange);
    } catch {}
  }

  notify(signal: FortitudeDeltaSignal): void {
    if (this.disposed) return;
    if (!signal.noteRootChanged && !signal.nullifierRootChanged) return;
    if (signal.noteRootChanged) this.pendingNoteRootChanged = true;
    if (signal.nullifierRootChanged) this.pendingNullifierRootChanged = true;
    if (signal.tipHeight > this.pendingTipHeight) {
      this.pendingTipHeight = signal.tipHeight;
    }
    this.schedule();
  }

  dispose(): void {
    this.disposed = true;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    try {
      this.docTarget?.removeEventListener("visibilitychange", this.handleVisibilityChange);
    } catch {}
  }

  private isHidden(): boolean {
    return this.docTarget?.visibilityState === "hidden";
  }

  private schedule(overrideWaitMs?: number): void {
    if (this.disposed || this.inFlight || this.isHidden()) return;
    if (!this.pendingNoteRootChanged && !this.pendingNullifierRootChanged) return;
    if (this.timer !== null) return;

    const waitMs =
      overrideWaitMs !== undefined
        ? overrideWaitMs
        : this.lastRunFinishedAt === 0
          ? this.initialDebounceMs
          : Math.max(0, this.minIntervalMs - (Date.now() - this.lastRunFinishedAt));

    this.timer = setTimeout(() => {
      this.timer = null;
      void this.runOnce();
    }, waitMs);
  }

  private async runOnce(): Promise<void> {
    if (this.disposed || this.inFlight || this.isHidden()) return;
    if (!this.pendingNoteRootChanged && !this.pendingNullifierRootChanged) return;

    const batch: FortitudeDeltaSignal = {
      noteRootChanged: this.pendingNoteRootChanged,
      nullifierRootChanged: this.pendingNullifierRootChanged,
      tipHeight: this.pendingTipHeight,
    };
    this.pendingNoteRootChanged = false;
    this.pendingNullifierRootChanged = false;
    this.inFlight = true;
    try {
      await this.onSync(batch);
    } catch {
      // Non-fatal: transient RPC errors will heal on the next block or visibility return.
    } finally {
      this.inFlight = false;
      this.lastRunFinishedAt = Date.now();
      if (!this.disposed && (this.pendingNoteRootChanged || this.pendingNullifierRootChanged)) {
        this.schedule();
      }
    }
  }
}
