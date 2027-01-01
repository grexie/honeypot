/**
 * Honeypot — End-to-End Encrypted WalletConnect Cross-Tab & Cloud Relay Service
 *
 * Transport:
 * - Primary real-time channel: Authenticated, topic-scoped, self-healing Solid Hosted Lambda
 *   WebSocket (`wss://<host>/ws/wc`) + browser `BroadcastChannel` for instant <5ms same-origin
 *   tab wakeup. Zero idle HTTP polling (`/api/wc/poll` is never called by Honeypot!).
 * - Guaranteed durable delivery channel: `solid:db` encrypted mailbox persisted on WS `publish`
 *   (with one-shot HTTP `POST /api/wc/publish` fallback only while disconnected), automatically
 *   replayed on every WS connect/reconnect via authenticated `subscribe` with `afterSk` cursors.
 *
 * Cryptography:
 * - Every message is E2E encrypted using Hybrid X25519 + ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM
 *   (`wcCrypto.ts`).
 * - Relay server ONLY sees opaque `topic` hashes and AES-GCM ciphertexts, and enforces
 *   topic-scoped HKDF `auth` before subscribing or pushing frames.
 */

import {
  buildWcUri,
  deriveHybridSessionKeyAsDapp,
  deriveHybridSessionKeyAsWallet,
  deriveRelayAuthHex,
  deriveTopicFromKeyHex,
  e2eDecrypt,
  e2eEncrypt,
  generateCsprngId,
  generateMlKem1024Keypair,
  generateSymKeyHex,
  generateX25519Keypair,
  parseWcUri,
  type WcE2eKeySep,
  type WcE2eSuite,
} from "../crypto/wcCrypto";
import { fromBase64Url, toBase64Url } from "../crypto/passkey";

export interface WcPeerMeta {
  name: string;
  description: string;
  url: string;
  icon?: string;
}

export interface WcContractTagEntry {
  tag40: string;
  tag40_hex: string;
  raw_tag_hex: string;
  chain_id: number;
}

export interface WcFortitudeMeta {
  shieldedDisplayId?: string;
  shieldedRecipientHash?: string;
  publicKeyHex?: string;
  /** Primary contract-scoped `ft1...` Base36 `tag40` map (`contract -> ft1...`). */
  contractTags?: Record<string, string>;
  /** Full per-contract `tag40` records (`{ tag40, tag40_hex, raw_tag_hex, chain_id }`). */
  contractTagDetails?: Record<string, WcContractTagEntry>;
  /** Alias for `contractTagDetails`. */
  contractTag40s?: Record<string, WcContractTagEntry>;
  /** Backward-compatible 64-hex raw `tag32` map (`contract -> raw_tag_hex`). */
  contractRawTags?: Record<string, string>;
}

export interface WcSessionProposal {
  id: string;
  pairingTopic: string;
  pairingSymKey: string;
  proposerPublicKey: string;
  /** Required 1,568-byte ML-KEM-1024 encapsulation key hex for hybrid PQ E2E handshake (`PQ-008`, `WALLET-016`). */
  proposerMlKemEk: string;
  e2eKeySep?: WcE2eKeySep;
  proposer: WcPeerMeta;
  requiredChains: string[]; // e.g. ["eip155:1", "eip155:8453", "fortitude:4314"]
  methods: string[];
  contractTagTargets?: string[]; // optional Fortitude contract addresses for per-contract tag32 derivation
  ts: number;
}

export interface WcActiveSession {
  sessionTopic: string;
  sessionKeyHex: string;
  /** Domain-separated relay auth secret derived independently from AES-GCM key (`WALLET-005` / `hkdf-v4`). */
  sessionAuthHex?: string;
  safetyCode: string;
  e2eSuite?: WcE2eSuite;
  e2eKeySep?: WcE2eKeySep;
  peer: WcPeerMeta;
  chains: string[];
  methods: string[];
  accounts: string[]; // CAIP-10 e.g. "eip155:1:0x...", "fortitude:4314:fort1..."
  connectedAt: number;
}

export interface WcPendingRequest {
  id: string;
  sessionTopic: string;
  peer: WcPeerMeta;
  safetyCode: string;
  chainId: string; // CAIP-2 e.g. "eip155:1" or "fortitude:4077"
  method: string;
  params: unknown[];
  ts: number;
}

export interface RelayEnvelope {
  id: string;
  topic: string;
  sender: string;
  ciphertext: string;
  ts: number;
  sk?: string;
}

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: any) => void) | null;
  onmessage: ((ev: { data: any }) => void) | null;
  onerror: ((ev: any) => void) | null;
  onclose: ((ev: any) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export interface SelfHealingRelaySocketOptions {
  relayOrigin?: string;
  heartbeatMs?: number;
  watchdogMs?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  publishAckTimeoutMs?: number;
  keepAliveWhenEmpty?: boolean;
  jitterFn?: (max: number) => number;
  webSocketFactory?: (url: string) => WebSocketLike;
  fetchFn?: typeof fetch;
  eventTargetWindow?: EventTarget | null;
  eventTargetDocument?: (EventTarget & { visibilityState?: string }) | null;
}

const WS_CONNECTING = 0;
const WS_OPEN = 1;
const MAX_TOPICS_PER_SUBSCRIBE_FRAME = 16;
const MAX_BACKLOG_RESYNC_ROUNDS = 8;

class RelayPublishRejectedError extends Error {
  constructor(
    message: string,
    public readonly status: number
  ) {
    super(message);
    this.name = "RelayPublishRejectedError";
  }
}

class RelayTransportUnavailableError extends Error {
  constructor(message = "WebSocket transport unavailable") {
    super(message);
    this.name = "RelayTransportUnavailableError";
  }
}

function resolveRelayWsUrl(relayOrigin: string): string | null {
  try {
    const base =
      relayOrigin ||
      (typeof window !== "undefined" && window.location?.origin ? window.location.origin : "");
    if (!base) return null;
    const url = new URL(base);
    if (url.protocol === "https:") {
      url.protocol = "wss:";
    } else if (
      url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]")
    ) {
      url.protocol = "ws:";
    } else {
      return null;
    }
    url.pathname = "/ws/wc";
    url.search = "";
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

interface PendingPublishWaiter {
  resolve: () => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Authenticated, topic-scoped, self-healing WalletConnect relay WebSocket client.
 *
 * - Exponential backoff with jitter (`400ms` -> `15_000ms`), resetting on `open`.
 * - Immediate self-heal on `window` `"online"` and `document` `"visibilitychange"` (`"visible"`).
 * - App-level heartbeat (`{"type":"ping","ts":...}` every `25_000ms`) with a `10_000ms`
 *   liveness watchdog that force-closes and reconnects silently dead Safari/NAT sockets.
 * - Tracks `Map<topic, { auth, afterSk? }>` and re-subscribes ALL topics on every `open` /
 *   reconnect so missed envelopes are replayed automatically in the `subscribed` response frame.
 * - Publishes & acks directly over WS when open, with one-shot HTTP fallback ONLY if offline.
 */
export class SelfHealingRelaySocket {
  private readonly relayOrigin: string;
  private readonly wsUrl: string | null;
  private readonly heartbeatMs: number;
  private readonly watchdogMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly publishAckTimeoutMs: number;
  private readonly keepAliveWhenEmpty: boolean;
  private readonly jitterFn: (max: number) => number;
  private readonly wsFactory: (url: string) => WebSocketLike;
  private readonly fetchFn: typeof fetch;
  private readonly winTarget: EventTarget | null;
  private readonly docTarget: (EventTarget & { visibilityState?: string }) | null;

  private ws: WebSocketLike | null = null;
  private topics = new Map<string, { auth: string; afterSk?: string }>();
  private topicListeners = new Map<string, Set<(env: RelayEnvelope) => void>>();
  private pendingPublishes = new Map<string, PendingPublishWaiter>();
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private watchdogTimer: ReturnType<typeof setTimeout> | null = null;
  private started = false;
  private closed = false;
  private envListenersAttached = false;
  private resyncRoundsThisConn = 0;

  public onMessage?: (env: RelayEnvelope) => void;
  public onBacklogTruncated?: (info: { topics: string[]; resyncing: boolean; reason?: string }) => void;

  private readonly handleOnline = (): void => {
    if (this.closed || !this.started) return;
    if (this.topics.size === 0 && !this.keepAliveWhenEmpty) return;
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.sendPingWithWatchdog(Math.min(this.watchdogMs, 8_000));
    } else {
      this.reconnectAttempt = 0;
      this.forceReconnect();
    }
  };

  private readonly handleVisibilityChange = (): void => {
    if (this.closed || !this.started) return;
    if (this.docTarget?.visibilityState && this.docTarget.visibilityState !== "visible") return;
    if (this.topics.size === 0 && !this.keepAliveWhenEmpty) return;
    if (this.ws && this.ws.readyState === WS_OPEN) {
      // Probe immediately to heal silently dead Safari background sockets (8s budget for cold Wasm wakeup).
      this.sendPingWithWatchdog(Math.min(this.watchdogMs, 8_000));
    } else {
      this.reconnectAttempt = 0;
      this.forceReconnect();
    }
  };

  constructor(options?: SelfHealingRelaySocketOptions) {
    this.relayOrigin = (
      options?.relayOrigin ??
      (typeof window !== "undefined" && window.location?.origin ? window.location.origin : "")
    ).replace(/\/+$/, "");
    this.wsUrl = resolveRelayWsUrl(this.relayOrigin);
    this.heartbeatMs = options?.heartbeatMs ?? 25_000;
    this.watchdogMs = options?.watchdogMs ?? 10_000;
    this.baseBackoffMs = options?.baseBackoffMs ?? 400;
    this.maxBackoffMs = options?.maxBackoffMs ?? 15_000;
    this.publishAckTimeoutMs = options?.publishAckTimeoutMs ?? 4_000;
    this.keepAliveWhenEmpty = options?.keepAliveWhenEmpty ?? false;
    this.jitterFn = options?.jitterFn ?? ((max: number) => Math.random() * max);
    this.wsFactory =
      options?.webSocketFactory ?? ((url: string) => new WebSocket(url) as unknown as WebSocketLike);
    this.fetchFn = options?.fetchFn ?? ((...args) => fetch(...args));
    this.winTarget =
      options?.eventTargetWindow !== undefined
        ? options.eventTargetWindow
        : typeof window !== "undefined"
          ? window
          : null;
    this.docTarget =
      options?.eventTargetDocument !== undefined
        ? options.eventTargetDocument
        : typeof document !== "undefined"
          ? document
          : null;
  }

  get isOpen(): boolean {
    return Boolean(this.ws && this.ws.readyState === WS_OPEN);
  }

  get subscribedTopics(): string[] {
    return Array.from(this.topics.keys());
  }

  getCursor(topic: string): string | undefined {
    return this.topics.get(topic)?.afterSk;
  }

  setCursor(topic: string, sk: string): void {
    const entry = this.topics.get(topic);
    if (!entry || !sk) return;
    if (!entry.afterSk || sk > entry.afterSk) {
      entry.afterSk = sk;
    }
  }

  addTopicListener(topic: string, listener: (env: RelayEnvelope) => void): () => void {
    let set = this.topicListeners.get(topic);
    if (!set) {
      set = new Set();
      this.topicListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      const cur = this.topicListeners.get(topic);
      if (!cur) return;
      cur.delete(listener);
      if (cur.size === 0) this.topicListeners.delete(topic);
    };
  }

  start(): void {
    if (this.closed) return;
    this.started = true;
    this.attachEnvListeners();
    if (this.topics.size > 0 || this.keepAliveWhenEmpty) {
      this.ensureConnected();
    }
  }

  subscribe(topic: string, auth: string, afterSk?: string): void {
    if (this.closed) return;
    const prev = this.topics.get(topic);
    const effectiveAfterSk =
      afterSk && (!prev?.afterSk || afterSk > prev.afterSk) ? afterSk : prev?.afterSk;
    this.topics.set(topic, { auth, afterSk: effectiveAfterSk });
    this.started = true;
    this.attachEnvListeners();
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.sendJson({
        type: "subscribe",
        topics: [
          effectiveAfterSk
            ? { topic, auth, afterSk: effectiveAfterSk }
            : { topic, auth },
        ],
      });
    } else {
      this.ensureConnected();
    }
  }

  unsubscribe(topic: string): void {
    if (!this.topics.delete(topic)) return;
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.sendJson({ type: "unsubscribe", topics: [topic] });
    }
  }

  disconnectIfIdle(): void {
    if (this.topics.size > 0 || this.keepAliveWhenEmpty) return;
    this.clearTimers();
    const sock = this.ws;
    this.ws = null;
    this.failPendingPublishes(new RelayTransportUnavailableError("Socket closed while idle"));
    if (sock) {
      try {
        sock.close(1000, "idle");
      } catch {}
    }
  }

  close(): void {
    this.closed = true;
    this.started = false;
    this.detachEnvListeners();
    this.clearTimers();
    this.topics.clear();
    this.topicListeners.clear();
    this.failPendingPublishes(new RelayTransportUnavailableError("Socket closed"));
    const sock = this.ws;
    this.ws = null;
    if (sock) {
      try {
        sock.close(1000, "closed");
      } catch {}
    }
  }

  async publish(env: RelayEnvelope, auth: string): Promise<void> {
    if (this.ws && this.ws.readyState === WS_OPEN) {
      try {
        await this.publishOverWs(env, auth);
        return;
      } catch (err) {
        if (err instanceof RelayPublishRejectedError) {
          throw new Error(`WalletConnect relay publish failed: ${err.message} (HTTP ${err.status})`);
        }
        // Transport dropped or timed out mid-flight -> fall back once to HTTP POST /api/wc/publish
      }
    }
    await this.publishOverHttp(env, auth);
  }

  async ack(topic: string, auth: string, sks: string[]): Promise<void> {
    if (sks.length === 0) return;
    if (this.ws && this.ws.readyState === WS_OPEN) {
      if (this.sendJson({ type: "ack", topic, auth, sks })) {
        return;
      }
    }
    try {
      await this.fetchFn(`${this.relayOrigin}/api/wc/ack`, {
        method: "POST",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ topic, auth, sks }),
      });
    } catch {}
  }

  private publishOverWs(env: RelayEnvelope, auth: string): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingPublishes.delete(env.id);
        reject(new RelayTransportUnavailableError("WebSocket publish ack timed out"));
      }, this.publishAckTimeoutMs);
      this.pendingPublishes.set(env.id, { resolve, reject, timer });
      const sent = this.sendJson({
        type: "publish",
        id: env.id,
        topic: env.topic,
        sender: env.sender,
        ciphertext: env.ciphertext,
        ts: env.ts,
        auth,
      });
      if (!sent) {
        clearTimeout(timer);
        this.pendingPublishes.delete(env.id);
        reject(new RelayTransportUnavailableError("WebSocket send failed"));
      }
    });
  }

  private async publishOverHttp(env: RelayEnvelope, auth: string): Promise<void> {
    const pubRes = await this.fetchFn(`${this.relayOrigin}/api/wc/publish`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...env, auth }),
    });
    if (!pubRes.ok) {
      let errText = `HTTP ${pubRes.status}`;
      try {
        const errJson = (await pubRes.json()) as { error?: string };
        if (errJson?.error) errText = `${errJson.error} (HTTP ${pubRes.status})`;
      } catch {}
      throw new Error(`WalletConnect relay publish failed: ${errText}`);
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

  private failPendingPublishes(err: Error): void {
    for (const [, waiter] of this.pendingPublishes.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
    this.pendingPublishes.clear();
  }

  private sendJson(obj: unknown): boolean {
    if (!this.ws || this.ws.readyState !== WS_OPEN) return false;
    try {
      this.ws.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  private sendPingWithWatchdog(timeoutMs?: number): void {
    if (this.closed || !this.ws || this.ws.readyState !== WS_OPEN) return;
    const sent = this.sendJson({ type: "ping", ts: Date.now() });
    if (!sent) {
      this.forceReconnect();
      return;
    }
    if (this.watchdogTimer === null) {
      const waitMs = timeoutMs ?? this.watchdogMs;
      this.watchdogTimer = setTimeout(() => {
        this.watchdogTimer = null;
        this.forceReconnect();
      }, waitMs);
    }
  }

  private ensureConnected(): void {
    if (this.closed || !this.wsUrl) return;
    if (
      this.ws &&
      (this.ws.readyState === WS_OPEN || this.ws.readyState === WS_CONNECTING)
    ) {
      return;
    }
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.openSocket();
  }

  private forceReconnect(): void {
    if (this.closed) return;
    this.clearTimers();
    const old = this.ws;
    this.ws = null;
    this.failPendingPublishes(new RelayTransportUnavailableError("WebSocket reconnecting"));
    if (old) {
      try {
        old.close(4000, "reconnect");
      } catch {}
    }
    if (this.started && (this.topics.size > 0 || this.keepAliveWhenEmpty)) {
      this.openSocket();
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || !this.started) return;
    if (this.topics.size === 0 && !this.keepAliveWhenEmpty) return;
    if (this.reconnectTimer !== null) return;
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
    if (this.topics.size === 0 && !this.keepAliveWhenEmpty) return;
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
      this.resyncRoundsThisConn = 0;
      this.clearWatchdog();
      if (this.heartbeatTimer !== null) clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = setInterval(() => {
        this.sendPingWithWatchdog();
      }, this.heartbeatMs);

      if (this.topics.size > 0) {
        this.sendChunkedSubscribe(Array.from(this.topics.keys()));
      }
    };

    sock.onmessage = (ev) => {
      if (this.ws !== sock || this.closed) return;
      this.clearWatchdog();
      let msg: any;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "subscribed") {
        const cursorsBefore = new Map<string, string | undefined>();
        for (const [t, entry] of this.topics.entries()) {
          cursorsBefore.set(t, entry.afterSk);
        }
        if (Array.isArray(msg.messages)) {
          for (const env of msg.messages) {
            if (env && typeof env === "object") {
              const relayEnv = env as RelayEnvelope;
              if (typeof relayEnv.topic === "string" && typeof relayEnv.sk === "string" && relayEnv.sk) {
                this.setCursor(relayEnv.topic, relayEnv.sk);
              }
              this.dispatchEnvelope(relayEnv);
            }
          }
        }
        // WALLET-004: Explicit truncated / resync-required handling so >384 KiB backlogs are never silently dropped.
        if (msg.truncated === true || msg.resyncRequired === true) {
          const targetTopics: string[] = Array.isArray(msg.truncatedTopics) && msg.truncatedTopics.length > 0
            ? msg.truncatedTopics.filter((t: unknown): t is string => typeof t === "string" && this.topics.has(t))
            : Array.isArray(msg.topics)
              ? msg.topics.filter((t: unknown): t is string => typeof t === "string" && this.topics.has(t))
              : Array.from(this.topics.keys());
          const progressedTopics = targetTopics.filter(
            (t) => this.topics.get(t)?.afterSk !== cursorsBefore.get(t)
          );
          const canResync =
            progressedTopics.length > 0 &&
            this.resyncRoundsThisConn < MAX_BACKLOG_RESYNC_ROUNDS &&
            this.ws === sock &&
            sock.readyState === WS_OPEN;
          try {
            this.onBacklogTruncated?.({
              topics: targetTopics,
              resyncing: canResync,
              reason: typeof msg.error === "string" ? msg.error : undefined,
            });
          } catch {}
          if (canResync) {
            this.resyncRoundsThisConn++;
            this.sendChunkedSubscribe(progressedTopics);
          }
        }
        return;
      }
      if (msg.type === "message") {
        if (msg.message && typeof msg.message === "object") {
          const relayEnv = msg.message as RelayEnvelope;
          if (typeof relayEnv.topic === "string" && typeof relayEnv.sk === "string" && relayEnv.sk) {
            this.setCursor(relayEnv.topic, relayEnv.sk);
          }
          this.dispatchEnvelope(relayEnv);
        }
        return;
      }
      if (msg.type === "published" && typeof msg.id === "string") {
        const waiter = this.pendingPublishes.get(msg.id);
        if (waiter) {
          clearTimeout(waiter.timer);
          this.pendingPublishes.delete(msg.id);
          waiter.resolve();
        }
        return;
      }
      if (msg.type === "error" && (msg.code === "BACKLOG_TRUNCATED" || msg.resyncRequired === true)) {
        const affected: string[] = Array.isArray(msg.truncatedTopics)
          ? msg.truncatedTopics.filter((t: unknown): t is string => typeof t === "string" && this.topics.has(t))
          : Array.from(this.topics.keys());
        try {
          this.onBacklogTruncated?.({
            topics: affected,
            resyncing: false,
            reason: typeof msg.error === "string" ? msg.error : "backlog truncated; resync required",
          });
        } catch {}
        return;
      }
      if (msg.type === "error" && msg.action === "publish" && typeof msg.id === "string") {
        const waiter = this.pendingPublishes.get(msg.id);
        if (waiter) {
          clearTimeout(waiter.timer);
          this.pendingPublishes.delete(msg.id);
          waiter.reject(
            new RelayPublishRejectedError(
              typeof msg.error === "string" ? msg.error : "relay publish rejected",
              typeof msg.status === "number" ? msg.status : 400
            )
          );
        }
      }
    };

    sock.onerror = () => {
      // Let onclose drive backoff/reconnect cleanly without double scheduling.
    };

    sock.onclose = () => {
      if (this.ws !== sock) return;
      this.ws = null;
      if (this.heartbeatTimer !== null) {
        clearInterval(this.heartbeatTimer);
        this.heartbeatTimer = null;
      }
      this.clearWatchdog();
      this.failPendingPublishes(new RelayTransportUnavailableError("WebSocket closed"));
      if (!this.closed && this.started && (this.topics.size > 0 || this.keepAliveWhenEmpty)) {
        this.scheduleReconnect();
      }
    };
  }

  private sendChunkedSubscribe(topicList: string[]): void {
    const entries: Array<{ topic: string; auth: string; afterSk?: string }> = [];
    for (const topic of topicList) {
      const entry = this.topics.get(topic);
      if (!entry) continue;
      entries.push(
        entry.afterSk
          ? { topic, auth: entry.auth, afterSk: entry.afterSk }
          : { topic, auth: entry.auth }
      );
    }
    for (let i = 0; i < entries.length; i += MAX_TOPICS_PER_SUBSCRIBE_FRAME) {
      this.sendJson({
        type: "subscribe",
        topics: entries.slice(i, i + MAX_TOPICS_PER_SUBSCRIBE_FRAME),
      });
    }
  }

  private dispatchEnvelope(env: RelayEnvelope): void {
    const topicSet = this.topicListeners.get(env.topic);
    if (topicSet) {
      for (const fn of Array.from(topicSet)) {
        try {
          fn(env);
        } catch {}
      }
    }
    try {
      this.onMessage?.(env);
    } catch {}
  }
}

const LEGACY_SESSIONS_STORAGE_KEY = "honeypot:wc_sessions:v1";
const SESSIONS_STORAGE_KEY = "honeypot:wc_sessions:v2";
const WC_KEYSTORE_DB = "honeypot-wc-keystore";
const WC_KEYSTORE_STORE = "keys";
const WC_SESSION_SEAL_KEY_ID = "wc-session-seal-v2";
const WC_SESSIONS_AAD = new TextEncoder().encode("honeypot:wc_sessions:v2");
const SEEN_IDS_STORAGE_KEY = "honeypot:wc_seen_ids:v1";
const WC_MAX_SKEW_MS = 5 * 60 * 1000;
const WC_REPLAY_TTL_MS = WC_MAX_SKEW_MS * 2;

let cachedWcSealKey: Promise<CryptoKey> | null = null;

async function getWcSessionSealKey(): Promise<CryptoKey> {
  if (cachedWcSealKey) return cachedWcSealKey;
  cachedWcSealKey = (async () => {
    // Prefer a non-extractable AES-256-GCM CryptoKey stored in IndexedDB so sessionStorage
    // never holds plaintext `sessionKeyHex` or raw wrapping key bytes (`WALLET-005`).
    if (typeof indexedDB !== "undefined") {
      try {
        const db = await new Promise<IDBDatabase>((resolve, reject) => {
          const req = indexedDB.open(WC_KEYSTORE_DB, 1);
          req.onupgradeneeded = () => {
            if (!req.result.objectStoreNames.contains(WC_KEYSTORE_STORE)) {
              req.result.createObjectStore(WC_KEYSTORE_STORE);
            }
          };
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        const existing = await new Promise<CryptoKey | undefined>((resolve) => {
          const tx = db.transaction(WC_KEYSTORE_STORE, "readonly");
          const getReq = tx.objectStore(WC_KEYSTORE_STORE).get(WC_SESSION_SEAL_KEY_ID);
          getReq.onsuccess = () => resolve(getReq.result as CryptoKey | undefined);
          getReq.onerror = () => resolve(undefined);
        });
        if (existing) {
          db.close();
          return existing;
        }
        const created = await crypto.subtle.generateKey(
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
        await new Promise<void>((resolve) => {
          const tx = db.transaction(WC_KEYSTORE_STORE, "readwrite");
          tx.objectStore(WC_KEYSTORE_STORE).put(created, WC_SESSION_SEAL_KEY_ID);
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
        });
        db.close();
        return created;
      } catch {
        // Fallback to in-memory non-extractable key below
      }
    }
    return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
  })();
  return cachedWcSealKey;
}

export const DEFAULT_WC_METHODS = [
  "eth_sendTransaction",
  "personal_sign",
  "eth_signTypedData_v4",
  "eth_signTypedData",
  "wallet_switchEthereumChain",
  "fort_signTransaction",
  "fort_signMessage",
  "fort_signScopedPermit",
  "fort_proveAndCallL2",
  "fort_getClaimCommitment",
  "fort_getShieldedBalance",
  "fort_getTag40",
  "fort_getContractTag",
];

function isFreshTimestamp(ts: unknown): boolean {
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(Date.now() - ts) <= WC_MAX_SKEW_MS;
}

function wcAad(topic: string, sender: string): string {
  return `${topic}:${sender}`;
}

export async function loadSavedWcSessions(): Promise<WcActiveSession[]> {
  try {
    try {
      localStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
      localStorage.removeItem(SESSIONS_STORAGE_KEY);
      sessionStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    } catch {}
    if (typeof sessionStorage === "undefined") return [];
    const raw = sessionStorage.getItem(SESSIONS_STORAGE_KEY);
    if (!raw) return [];
    const env = JSON.parse(raw) as { v?: number; iv?: string; ct?: string };
    if (env?.v !== 2 || typeof env.iv !== "string" || typeof env.ct !== "string") {
      sessionStorage.removeItem(SESSIONS_STORAGE_KEY);
      return [];
    }
    const key = await getWcSessionSealKey();
    const iv = fromBase64Url(env.iv);
    const ct = fromBase64Url(env.ct);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: WC_SESSIONS_AAD as BufferSource },
      key,
      ct as BufferSource
    );
    const parsed = JSON.parse(new TextDecoder().decode(pt)) as WcActiveSession[];
    return parsed.map((s) => ({
      ...s,
      methods: Array.isArray(s.methods) ? s.methods : [],
    }));
  } catch {
    return [];
  }
}

export async function saveWcSessions(sessions: WcActiveSession[]): Promise<void> {
  try {
    localStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    localStorage.removeItem(SESSIONS_STORAGE_KEY);
    sessionStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
  } catch {}
  try {
    if (typeof sessionStorage === "undefined") return;
    if (sessions.length === 0) {
      sessionStorage.removeItem(SESSIONS_STORAGE_KEY);
      return;
    }
    const key = await getWcSessionSealKey();
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const pt = new TextEncoder().encode(JSON.stringify(sessions));
    try {
      const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: WC_SESSIONS_AAD as BufferSource },
        key,
        pt as BufferSource
      );
      sessionStorage.setItem(
        SESSIONS_STORAGE_KEY,
        JSON.stringify({ v: 2, iv: toBase64Url(iv), ct: toBase64Url(new Uint8Array(ct)) })
      );
    } finally {
      pt.fill(0);
    }
  } catch {}
}

export function clearWcSessions(): void {
  try {
    sessionStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    sessionStorage.removeItem(SESSIONS_STORAGE_KEY);
    sessionStorage.removeItem(SEEN_IDS_STORAGE_KEY);
  } catch {}
  try {
    localStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    localStorage.removeItem(SESSIONS_STORAGE_KEY);
  } catch {}
}

function loadSeenReplayIds(): Map<string, number> {
  const out = new Map<string, number>();
  const now = Date.now();
  try {
    if (typeof sessionStorage === "undefined") return out;
    const raw = sessionStorage.getItem(SEEN_IDS_STORAGE_KEY);
    if (!raw) return out;
    const entries = JSON.parse(raw) as Array<[string, number]>;
    if (!Array.isArray(entries)) return out;
    for (const [k, exp] of entries) {
      if (typeof k === "string" && typeof exp === "number" && exp > now) {
        out.set(k, exp);
      }
    }
  } catch {}
  return out;
}

function saveSeenReplayIds(map: Map<string, number>): void {
  const now = Date.now();
  const pruned: Array<[string, number]> = [];
  for (const [k, exp] of map.entries()) {
    if (exp > now) pruned.push([k, exp]);
    else map.delete(k);
  }
  const bounded = pruned.slice(-512);
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.setItem(SEEN_IDS_STORAGE_KEY, JSON.stringify(bounded));
    }
  } catch {}
}

async function publishEncrypted(
  topic: string,
  keyHex: string,
  senderId: string,
  payload: unknown,
  relay: SelfHealingRelaySocket,
  bc?: BroadcastChannel | null,
  authOverrideHex?: string
): Promise<void> {
  const id = generateCsprngId("msg", 12);
  const ts = Date.now();
  const boundPayload =
    payload && typeof payload === "object" && !Array.isArray(payload)
      ? { ...(payload as Record<string, unknown>), envId: id }
      : payload;
  const ciphertext = await e2eEncrypt(keyHex, boundPayload, wcAad(topic, senderId));
  const auth = authOverrideHex ?? (await deriveRelayAuthHex(keyHex));
  const env: RelayEnvelope = { id, topic, sender: senderId, ciphertext, ts };

  // 1. Instant cross-tab broadcast (same origin)
  try {
    bc?.postMessage(env);
  } catch {}

  // 2. Durable solid:db persistence + real-time topic-scoped WS push (with offline HTTP fallback)
  await relay.publish(env, auth);
}

const MAX_SEEN_REPLAY_IDS = 2048;

/**
 * Wallet-side E2E WalletConnect Engine (runs inside the Honeypot Wallet tab).
 * Uses `SelfHealingRelaySocket` exclusively — zero HTTP polling!
 */
export class HoneypotWcWalletEngine {
  private readonly selfId = generateCsprngId("wallet", 12);
  private sessions = new Map<string, WcActiveSession>();
  private sessionAuths = new Map<string, string>();
  private seenReplayIds = loadSeenReplayIds();
  private bcTopicListeners = new Map<string, Set<(env: RelayEnvelope) => void>>();
  private readonly relay: SelfHealingRelaySocket;
  private bc: BroadcastChannel | null = null;
  private stopped = false;

  public onProposal?: (proposal: WcSessionProposal) => void;
  public onRequest?: (req: WcPendingRequest) => void;
  public onSessionsChanged?: (sessions: WcActiveSession[]) => void;

  private isReplayOrRemember(key: string): boolean {
    const now = Date.now();
    const exp = this.seenReplayIds.get(key);
    if (exp !== undefined && exp > now) {
      return true;
    }
    if (this.seenReplayIds.size >= MAX_SEEN_REPLAY_IDS) {
      for (const [k, e] of this.seenReplayIds.entries()) {
        if (e <= now) this.seenReplayIds.delete(k);
      }
      while (this.seenReplayIds.size >= MAX_SEEN_REPLAY_IDS) {
        const oldest = this.seenReplayIds.keys().next().value;
        if (oldest === undefined) break;
        this.seenReplayIds.delete(oldest);
      }
    }
    this.seenReplayIds.set(key, now + WC_REPLAY_TTL_MS);
    saveSeenReplayIds(this.seenReplayIds);
    return false;
  }

  constructor(options?: { relayOrigin?: string; relaySocket?: SelfHealingRelaySocket }) {
    try {
      localStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
      sessionStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    } catch {}
    this.relay =
      options?.relaySocket ?? new SelfHealingRelaySocket({ relayOrigin: options?.relayOrigin });
    this.relay.onMessage = (env) => {
      void this.handleRelaySessionEnvelope(env);
    };
  }

  start(): void {
    this.stopped = false;
    this.relay.start();
    void loadSavedWcSessions().then(async (saved) => {
      if (this.stopped || saved.length === 0) return;
      for (const s of saved) {
        if (!this.sessions.has(s.sessionTopic)) {
          this.sessions.set(s.sessionTopic, s);
          const auth = await this.getSessionAuth(s);
          if (!this.stopped) {
            this.relay.subscribe(s.sessionTopic, auth);
          }
        }
      }
      if (!this.stopped) {
        this.onSessionsChanged?.(this.getSessions());
      }
    });
    if (typeof BroadcastChannel !== "undefined") {
      this.bc = new BroadcastChannel("honeypot:wc:e2e:v2");
      this.bc.onmessage = (ev) => {
        if (!ev.data || typeof ev.data !== "object") return;
        const env = ev.data as RelayEnvelope;
        const listeners = this.bcTopicListeners.get(env.topic);
        if (listeners) {
          for (const fn of Array.from(listeners)) {
            try {
              fn(env);
            } catch {}
          }
        }
        void this.handleEnvelope(env);
      };
    }
  }

  stop(): void {
    this.stopped = true;
    this.bcTopicListeners.clear();
    this.relay.close();
    try {
      this.bc?.close();
    } catch {}
    this.bc = null;
  }

  getSessions(): WcActiveSession[] {
    return Array.from(this.sessions.values());
  }

  getSession(topic: string): WcActiveSession | undefined {
    return this.sessions.get(topic);
  }

  private async getSessionAuth(session: WcActiveSession): Promise<string> {
    if (session.sessionAuthHex) {
      this.sessionAuths.set(session.sessionTopic, session.sessionAuthHex);
      return session.sessionAuthHex;
    }
    const cached = this.sessionAuths.get(session.sessionTopic);
    if (cached) return cached;
    const auth = await deriveRelayAuthHex(session.sessionKeyHex);
    this.sessionAuths.set(session.sessionTopic, auth);
    return auth;
  }

  private addBcTopicListener(topic: string, listener: (env: RelayEnvelope) => void): () => void {
    let set = this.bcTopicListeners.get(topic);
    if (!set) {
      set = new Set();
      this.bcTopicListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      const cur = this.bcTopicListeners.get(topic);
      if (!cur) return;
      cur.delete(listener);
      if (cur.size === 0) this.bcTopicListeners.delete(topic);
    };
  }

  /**
   * Pairs with a dApp from a `wc:...` URI (either passed via `#wc=`/`?wc=` when opened in a new tab,
   * or pasted/scanned by the user in the WalletConnect modal).
   * Event-driven over `SelfHealingRelaySocket` + `BroadcastChannel` (zero polling).
   */
  async pairFromUri(rawUri: string, timeoutMs = 15_000): Promise<WcSessionProposal> {
    const parsed = parseWcUri(rawUri);
    const pairingAuth = await deriveRelayAuthHex(parsed.symKey);

    let settled = false;
    const cleanups: Array<() => void> = [];
    let timer: ReturnType<typeof setTimeout> | null = null;

    const proposalPromise = new Promise<WcSessionProposal>((resolve, reject) => {
      const finishResolve = (proposal: WcSessionProposal) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        this.onProposal?.(proposal);
        resolve(proposal);
      };
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        reject(err);
      };

      const onPairingEnvelope = async (m: RelayEnvelope) => {
        if (settled || !m || m.topic !== parsed.topic) return;
        if (m.sender === this.selfId) {
          if (m.sk) this.relay.setCursor(parsed.topic, m.sk);
          return;
        }
        try {
          const dec = await e2eDecrypt<any>(parsed.symKey, m.ciphertext, wcAad(parsed.topic, m.sender));
          if (!isFreshTimestamp(dec?.ts)) return;
          if (dec?.envId !== undefined && dec.envId !== m.id) return;
          if (dec?.type === "wc_session_propose" && dec?.proposerPublicKey) {
            const hasAuthPropId = typeof dec.id === "string" && dec.id.trim().length > 0;
            const propId = hasAuthPropId ? dec.id.trim() : m.id;
            const replayKey = hasAuthPropId
              ? `prop:${parsed.topic}:${propId}`
              : `ct:${parsed.topic}:${m.ciphertext}`;
            if (this.isReplayOrRemember(replayKey)) return;
            if (m.sk) {
              this.relay.setCursor(parsed.topic, m.sk);
              void this.relay.ack(parsed.topic, pairingAuth, [m.sk]);
            }
            const rawProp = dec.proposer && typeof dec.proposer === "object" ? dec.proposer : null;
            const proposer: WcPeerMeta = {
              name:
                typeof rawProp?.name === "string" && rawProp.name.trim()
                  ? rawProp.name.trim()
                  : "Unverified dApp",
              description:
                typeof rawProp?.description === "string" ? rawProp.description : "",
              url: typeof rawProp?.url === "string" ? rawProp.url.trim() : "",
              icon: typeof rawProp?.icon === "string" ? rawProp.icon : undefined,
            };
            const contractTagTargets: string[] | undefined = Array.isArray(dec.contractTagTargets)
              ? Array.from(
                  new Set<string>(
                    dec.contractTagTargets
                      .filter(
                        (t: unknown): t is string =>
                          typeof t === "string" && /^fort1[a-z0-9]{58}$/.test(t.trim())
                      )
                      .map((t: string) => t.trim())
                  )
                ).slice(0, 12)
              : undefined;
            const rawKemEk =
              typeof dec.proposerMlKemEk === "string"
                ? dec.proposerMlKemEk.trim().replace(/^0x/i, "").toLowerCase()
                : "";
            if (rawKemEk.length !== 1568 * 2 || !/^[0-9a-f]+$/.test(rawKemEk)) {
              finishReject(
                new Error(
                  "Security block (PQ-008): dApp session proposal must include a valid 1,568-byte ML-KEM-1024 encapsulation key (no classical X25519-only fallback)."
                )
              );
              return;
            }
            const proposerMlKemEk = rawKemEk;
            const e2eKeySep: WcE2eKeySep =
              dec.e2eKeySep === "hkdf-v4" ? "hkdf-v4" : "legacy-pq-v3";
            const proposal: WcSessionProposal = {
              id: propId,
              pairingTopic: parsed.topic,
              pairingSymKey: parsed.symKey,
              proposerPublicKey: dec.proposerPublicKey,
              proposerMlKemEk,
              e2eKeySep,
              proposer,
              requiredChains: Array.isArray(dec.requiredChains)
                ? dec.requiredChains
                : [],
              methods: Array.isArray(dec.methods) ? dec.methods : [],
              ...(contractTagTargets?.length ? { contractTagTargets } : {}),
              ts: dec.ts ?? m.ts,
            };
            finishResolve(proposal);
          }
        } catch (err) {
          if (err instanceof Error && err.message.includes("PQ-008")) {
            finishReject(err);
          }
        }
      };

      cleanups.push(
        this.relay.addTopicListener(parsed.topic, (env) => {
          void onPairingEnvelope(env);
        }),
        this.addBcTopicListener(parsed.topic, (env) => {
          void onPairingEnvelope(env);
        })
      );

      timer = setTimeout(() => {
        finishReject(
          new Error("Timed out waiting for dApp session proposal on this WalletConnect URI.")
        );
      }, timeoutMs);
    });

    // Subscribe FIRST so any already-published proposal arrives in the `subscribed` reply frame.
    this.relay.subscribe(parsed.topic, pairingAuth);

    try {
      // Notify dApp that the Wallet tab is awake & listening on the pairing topic
      await publishEncrypted(
        parsed.topic,
        parsed.symKey,
        this.selfId,
        { type: "wc_wallet_ready", ts: Date.now() },
        this.relay,
        this.bc
      );
      return await proposalPromise;
    } finally {
      settled = true;
      if (timer !== null) clearTimeout(timer);
      for (const fn of cleanups) fn();
      this.relay.unsubscribe(parsed.topic);
    }
  }

  /** Approves a dApp session proposal using Hybrid X25519 + ML-KEM-1024 with transcript binding (`PQ-008`, `WALLET-016`). */
  async approveProposal(
    proposal: WcSessionProposal,
    accounts: string[],
    approvedChains?: string[],
    approvedMethods?: string[],
    fortitudeMeta?: WcFortitudeMeta
  ): Promise<WcActiveSession> {
    if (!proposal.proposerMlKemEk || proposal.proposerMlKemEk.length !== 1568 * 2) {
      console.error("[honeypot:wc] approveProposal failed", {
        code: "PQ_008_MISSING_KEM",
        status: 0,
        reason: "missing valid ML-KEM-1024 proposerMlKemEk",
      });
      throw new Error("Security block (PQ-008): missing valid ML-KEM-1024 proposerMlKemEk.");
    }
    const walletKp = generateX25519Keypair();
    const keySep: WcE2eKeySep = proposal.e2eKeySep ?? "legacy-pq-v3";
    const hybrid = await deriveHybridSessionKeyAsWallet(
      walletKp.privateKeyHex,
      proposal.proposerPublicKey,
      proposal.proposerMlKemEk,
      { pairingTopic: proposal.pairingTopic, proposalId: proposal.id, keySep }
    );
    const sessionKeyHex = hybrid.sessionKeyHex;
    const sessionTopic = hybrid.sessionTopic;
    const sessionAuthHex = hybrid.sessionAuthHex;
    const safetyCode = hybrid.safetyCode;
    const mlKemCiphertext = hybrid.mlKemCiphertextHex;
    const e2eSuite: WcE2eSuite = hybrid.e2eSuite;
    const e2eKeySep: WcE2eKeySep = hybrid.e2eKeySep;

    const chainsFromAccounts = Array.from(
      new Set(
        accounts
          .map((a) => {
            const parts = a.split(":");
            return parts.length >= 2 ? `${parts[0]}:${parts[1]}` : "";
          })
          .filter(Boolean)
      )
    );
    const chains =
      approvedChains && approvedChains.length > 0
        ? approvedChains.filter((c) => proposal.requiredChains.includes(c))
        : proposal.requiredChains.filter((c) => chainsFromAccounts.includes(c));
    const methods =
      approvedMethods && approvedMethods.length > 0
        ? approvedMethods.filter((m) => DEFAULT_WC_METHODS.includes(m))
        : proposal.methods.filter((m) => DEFAULT_WC_METHODS.includes(m));

    const session: WcActiveSession = {
      sessionTopic,
      sessionKeyHex,
      sessionAuthHex,
      safetyCode,
      e2eSuite,
      e2eKeySep,
      peer: proposal.proposer,
      chains,
      methods,
      accounts,
      connectedAt: Date.now(),
    };

    this.sessions.set(sessionTopic, session);
    const sessionAuth = await this.getSessionAuth(session);
    this.relay.subscribe(sessionTopic, sessionAuth);
    void saveWcSessions(this.getSessions());
    this.onSessionsChanged?.(this.getSessions());

    const origin =
      typeof window !== "undefined" && window.location?.origin
        ? window.location.origin
        : "https://honeypot.grexie.com";

    // Send encrypted session settlement back to dApp on pairing topic
    await publishEncrypted(
      proposal.pairingTopic,
      proposal.pairingSymKey,
      this.selfId,
      {
        type: "wc_session_settle",
        proposalId: proposal.id,
        responderPublicKey: walletKp.publicKeyHex,
        mlKemCiphertext,
        e2eSuite,
        ...(e2eKeySep === "hkdf-v4" ? { e2eKeySep: "hkdf-v4" } : {}),
        accounts,
        chains,
        methods,
        ...(fortitudeMeta ? { fortitudeMeta } : {}),
        walletMeta: {
          name: "Honeypot",
          description: "Honeypot - A pot to store your honey",
          url: origin,
          icon: `${origin}/logo.png`,
        },
        ts: Date.now(),
      },
      this.relay,
      this.bc
    );

    return session;
  }

  async rejectProposal(proposal: WcSessionProposal, reason = "User rejected connection"): Promise<void> {
    await publishEncrypted(
      proposal.pairingTopic,
      proposal.pairingSymKey,
      this.selfId,
      {
        type: "wc_session_reject",
        proposalId: proposal.id,
        reason,
        ts: Date.now(),
      },
      this.relay,
      this.bc
    );
    this.relay.disconnectIfIdle();
  }

  async respondToRequest(
    req: WcPendingRequest,
    response: { result?: unknown; error?: { code: number; message: string } }
  ): Promise<void> {
    const session = this.sessions.get(req.sessionTopic);
    if (!session) throw new Error("WalletConnect session no longer active");
    const sessionAuth = await this.getSessionAuth(session);
    await publishEncrypted(
      session.sessionTopic,
      session.sessionKeyHex,
      this.selfId,
      {
        type: "wc_session_response",
        id: req.id,
        ...response,
        ts: Date.now(),
      },
      this.relay,
      this.bc,
      sessionAuth
    );
  }

  async disconnectSession(sessionTopic: string): Promise<void> {
    const session = this.sessions.get(sessionTopic);
    if (session) {
      const sessionAuth = await this.getSessionAuth(session);
      await publishEncrypted(
        session.sessionTopic,
        session.sessionKeyHex,
        this.selfId,
        { type: "wc_session_delete", reason: "Disconnected by user", ts: Date.now() },
        this.relay,
        this.bc,
        sessionAuth
      ).catch(() => {});
    }
    this.sessions.delete(sessionTopic);
    this.sessionAuths.delete(sessionTopic);
    this.relay.unsubscribe(sessionTopic);
    this.relay.disconnectIfIdle();
    void saveWcSessions(this.getSessions());
    this.onSessionsChanged?.(this.getSessions());
  }

  private async handleRelaySessionEnvelope(env: RelayEnvelope): Promise<void> {
    if (!env || !env.topic) return;
    const session = this.sessions.get(env.topic);
    if (!session) return;
    if (env.sender === this.selfId) {
      if (env.sk) this.relay.setCursor(env.topic, env.sk);
      return;
    }
    const decryptedOk = await this.handleEnvelope(env);
    if (decryptedOk && env.sk) {
      this.relay.setCursor(env.topic, env.sk);
      const auth = await this.getSessionAuth(session);
      void this.relay.ack(env.topic, auth, [env.sk]);
    }
  }

  private async handleEnvelope(env: RelayEnvelope): Promise<boolean> {
    if (!env?.id || env.sender === this.selfId) return false;
    const session = this.sessions.get(env.topic);
    if (!session) return false;

    try {
      const dec = await e2eDecrypt<any>(
        session.sessionKeyHex,
        env.ciphertext,
        wcAad(env.topic, env.sender)
      );
      // Verify bound envelope ID when present (Honeypot-to-Honeypot) ([HP-04]).
      if (dec?.envId !== undefined && dec.envId !== env.id) {
        return false;
      }
      // AEAD authentication succeeded — return true so relay cursor advances & acks
      // even for duplicate (already seen via BroadcastChannel) or stale messages.
      if (!isFreshTimestamp(dec?.ts)) return true;
      // Deduplicate on authenticated inner `dec.id` (cryptographically protected by AES-GCM)
      // persisted in sessionStorage with TTL so a malicious relay cannot replay by mutating `env.id` ([HP-04]).
      const authReplayKey =
        typeof dec?.id === "string" && dec.id.trim().length > 0
          ? `req:${env.topic}:${String(dec.type ?? "")}:${dec.id.trim()}`
          : `ct:${env.topic}:${env.ciphertext}`;
      if (this.isReplayOrRemember(authReplayKey)) return true;
      if (this.isReplayOrRemember(`env:${env.topic}:${env.id}`)) return true;
      if (dec?.type === "wc_session_request") {
        // Fail closed on missing authenticated id, method, or chainId ([HP-04]).
        if (
          typeof dec.id !== "string" ||
          !dec.id.trim() ||
          typeof dec.method !== "string" ||
          !dec.method.trim() ||
          typeof dec.chainId !== "string" ||
          !dec.chainId.trim()
        ) {
          return true;
        }
        // Focus attention inside the Wallet tab
        try {
          if (typeof window !== "undefined") window.focus();
        } catch {}
        this.onRequest?.({
          id: dec.id.trim(),
          sessionTopic: session.sessionTopic,
          peer: session.peer,
          safetyCode: session.safetyCode,
          chainId: dec.chainId.trim(),
          method: dec.method.trim(),
          params: Array.isArray(dec.params) ? dec.params : [],
          ts: dec.ts,
        });
      } else if (dec?.type === "wc_session_delete") {
        this.sessions.delete(session.sessionTopic);
        this.sessionAuths.delete(session.sessionTopic);
        this.relay.unsubscribe(session.sessionTopic);
        this.relay.disconnectIfIdle();
        void saveWcSessions(this.getSessions());
        this.onSessionsChanged?.(this.getSessions());
      }
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * dApp-side E2E WalletConnect Client (used by `/dapp` & external dApps).
 * Opens Honeypot in its own tab (`window.open`) and routes all RPC signing/tx requests
 * E2E-encrypted over `SelfHealingRelaySocket` + `BroadcastChannel` (zero HTTP polling).
 */
export class HoneypotWcDappClient {
  private readonly selfId = generateCsprngId("dapp", 12);
  private readonly relayOrigin: string;
  private readonly walletOrigin: string;
  private readonly relay: SelfHealingRelaySocket;
  private bc: BroadcastChannel | null = null;
  private bcTopicListeners = new Map<string, Set<(env: RelayEnvelope) => void>>();
  private walletWindow: Window | null = null;
  private sessionAuth: string | null = null;
  public session: WcActiveSession | null = null;

  constructor(
    private readonly dappMeta: WcPeerMeta,
    options?: {
      relayOrigin?: string;
      walletOrigin?: string;
      relaySocket?: SelfHealingRelaySocket;
    }
  ) {
    const defaultOrigin =
      typeof window !== "undefined" && window.location?.origin ? window.location.origin : "";
    this.relayOrigin = (options?.relayOrigin ?? defaultOrigin).replace(/\/+$/, "");
    this.walletOrigin = (options?.walletOrigin ?? defaultOrigin).replace(/\/+$/, "");
    this.relay =
      options?.relaySocket ?? new SelfHealingRelaySocket({ relayOrigin: this.relayOrigin });
    if (typeof BroadcastChannel !== "undefined") {
      this.bc = new BroadcastChannel("honeypot:wc:e2e:v2");
      this.bc.onmessage = (ev) => {
        if (!ev.data || typeof ev.data !== "object") return;
        const env = ev.data as RelayEnvelope;
        const set = this.bcTopicListeners.get(env.topic);
        if (set) {
          for (const fn of Array.from(set)) {
            try {
              fn(env);
            } catch {}
          }
        }
      };
    }
  }

  private addBcTopicListener(topic: string, listener: (env: RelayEnvelope) => void): () => void {
    let set = this.bcTopicListeners.get(topic);
    if (!set) {
      set = new Set();
      this.bcTopicListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      const cur = this.bcTopicListeners.get(topic);
      if (!cur) return;
      cur.delete(listener);
      if (cur.size === 0) this.bcTopicListeners.delete(topic);
    };
  }

  async connectAndOpenWalletTab(
    requiredChains: string[] = ["eip155:1", "eip155:8453", "eip155:11155111", "fortitude:4314"],
    onUri?: (uri: string, walletUrl: string) => void,
    timeoutMs = 120_000
  ): Promise<WcActiveSession> {
    const symKey = generateSymKeyHex();
    const pairingTopic = deriveTopicFromKeyHex(symKey);
    const pairingAuth = await deriveRelayAuthHex(symKey);
    const uri = buildWcUri(symKey);
    const proposerKp = generateX25519Keypair();
    const proposerKem = generateMlKem1024Keypair();
    const proposalId = generateCsprngId("prop", 12);

    let settled = false;
    const cleanups: Array<() => void> = [];
    let timer: ReturnType<typeof setTimeout> | null = null;

    const settlePromise = new Promise<WcActiveSession>((resolve, reject) => {
      const finishResolve = (sess: WcActiveSession) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        resolve(sess);
      };
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        reject(err);
      };

      const onPairingMessage = async (m: RelayEnvelope) => {
        if (settled || !m || m.topic !== pairingTopic) return;
        if (m.sender === this.selfId) {
          if (m.sk) this.relay.setCursor(pairingTopic, m.sk);
          return;
        }
        try {
          const dec = await e2eDecrypt<any>(symKey, m.ciphertext, wcAad(pairingTopic, m.sender));
          if (!isFreshTimestamp(dec?.ts)) return;
          if (dec?.type === "wc_session_reject" && dec?.proposalId === proposalId) {
            if (m.sk) {
              this.relay.setCursor(pairingTopic, m.sk);
              void this.relay.ack(pairingTopic, pairingAuth, [m.sk]);
            }
            finishReject(new Error(dec.reason || "Connection rejected in Honeypot Wallet"));
            return;
          }
          if (dec?.type === "wc_session_settle") {
            if (dec?.proposalId !== proposalId) {
              return;
            }
            if (typeof dec.mlKemCiphertext !== "string" || !dec.mlKemCiphertext.trim()) {
              finishReject(
                new Error(
                  "Security block (PQ-008): wc_session_settle missing mandatory ML-KEM-1024 mlKemCiphertext."
                )
              );
              return;
            }
            if (typeof dec?.responderPublicKey !== "string" || !dec.responderPublicKey.trim()) {
              finishReject(new Error("wc_session_settle missing responderPublicKey."));
              return;
            }
            if (m.sk) {
              this.relay.setCursor(pairingTopic, m.sk);
              void this.relay.ack(pairingTopic, pairingAuth, [m.sk]);
            }
            const settleKeySep: WcE2eKeySep =
              dec.e2eKeySep === "hkdf-v4" ? "hkdf-v4" : "legacy-pq-v3";
            const derived = await deriveHybridSessionKeyAsDapp(
              proposerKp.privateKeyHex,
              dec.responderPublicKey,
              proposerKem.secretKeyHex,
              dec.mlKemCiphertext,
              proposerKem.publicKeyHex,
              { pairingTopic, proposalId, keySep: settleKeySep }
            );
            const activeSession: WcActiveSession = {
              sessionTopic: derived.sessionTopic,
              sessionKeyHex: derived.sessionKeyHex,
              sessionAuthHex: derived.sessionAuthHex,
              safetyCode: derived.safetyCode,
              e2eSuite: derived.e2eSuite,
              e2eKeySep: derived.e2eKeySep,
              peer: dec.walletMeta ?? {
                name: "Honeypot",
                description: "Honeypot Wallet",
                url: this.walletOrigin,
              },
              chains: dec.chains ?? requiredChains,
              methods: dec.methods ?? [...DEFAULT_WC_METHODS],
              accounts: dec.accounts ?? [],
              connectedAt: Date.now(),
            };
            this.session = activeSession;
            this.sessionAuth = derived.sessionAuthHex;
            this.relay.subscribe(activeSession.sessionTopic, this.sessionAuth);
            finishResolve(activeSession);
          }
        } catch (err) {
          if (
            err instanceof Error &&
            (err.message.includes("rejected") || err.message.includes("PQ-008"))
          ) {
            finishReject(err);
          }
        }
      };

      cleanups.push(
        this.relay.addTopicListener(pairingTopic, (env) => {
          void onPairingMessage(env);
        }),
        this.addBcTopicListener(pairingTopic, (env) => {
          void onPairingMessage(env);
        })
      );

      timer = setTimeout(() => {
        finishReject(new Error("Timed out waiting for approval in the Honeypot Wallet tab."));
      }, timeoutMs);
    });

    // Subscribe to pairingTopic BEFORE publishing so settle/reject pushes arrive immediately.
    this.relay.subscribe(pairingTopic, pairingAuth);

    try {
      // Publish encrypted session proposal with Hybrid X25519 + ML-KEM-1024 keys (`PQ-008`, `WALLET-016`)
      await publishEncrypted(
        pairingTopic,
        symKey,
        this.selfId,
        {
          type: "wc_session_propose",
          id: proposalId,
          proposerPublicKey: proposerKp.publicKeyHex,
          proposerMlKemEk: proposerKem.publicKeyHex,
          e2eKeySep: "hkdf-v4",
          proposer: this.dappMeta,
          requiredChains,
          methods: [...DEFAULT_WC_METHODS],
          ts: Date.now(),
        },
        this.relay,
        this.bc
      );

      const walletUrl = `${this.walletOrigin}/#wc=${encodeURIComponent(uri)}`;
      onUri?.(uri, walletUrl);

      // Open Honeypot Wallet in its own dedicated tab
      if (typeof window !== "undefined") {
        this.walletWindow = window.open(walletUrl, "honeypot-wallet-tab");
      }

      return await settlePromise;
    } finally {
      settled = true;
      if (timer !== null) clearTimeout(timer);
      for (const fn of cleanups) fn();
      this.relay.unsubscribe(pairingTopic);
    }
  }

  async request<T = any>(
    chainId: string,
    method: string,
    params: unknown[],
    timeoutMs = 120_000
  ): Promise<T> {
    if (!this.session) throw new Error("Not connected to Honeypot Wallet");
    const session = this.session;
    const sessionAuth =
      this.sessionAuth ??
      session.sessionAuthHex ??
      (this.sessionAuth = await deriveRelayAuthHex(session.sessionKeyHex));
    const reqId = generateCsprngId("req", 12);

    let settled = false;
    const cleanups: Array<() => void> = [];
    let timer: ReturnType<typeof setTimeout> | null = null;

    const responsePromise = new Promise<T>((resolve, reject) => {
      const finishResolve = (val: T) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        resolve(val);
      };
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        reject(err);
      };

      const onSessionMessage = async (m: RelayEnvelope) => {
        if (settled || !m || m.topic !== session.sessionTopic) return;
        if (m.sender === this.selfId) {
          if (m.sk) this.relay.setCursor(session.sessionTopic, m.sk);
          return;
        }
        try {
          const dec = await e2eDecrypt<any>(
            session.sessionKeyHex,
            m.ciphertext,
            wcAad(session.sessionTopic, m.sender)
          );
          if (!isFreshTimestamp(dec?.ts)) return;
          if (dec?.type === "wc_session_response" && dec?.id === reqId) {
            if (m.sk) {
              this.relay.setCursor(session.sessionTopic, m.sk);
              void this.relay.ack(session.sessionTopic, sessionAuth, [m.sk]);
            }
            if (dec.error) {
              finishReject(new Error(dec.error.message || "Request rejected"));
            } else {
              finishResolve(dec.result as T);
            }
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) {
            finishReject(err);
          }
        }
      };

      cleanups.push(
        this.relay.addTopicListener(session.sessionTopic, (env) => {
          void onSessionMessage(env);
        }),
        this.addBcTopicListener(session.sessionTopic, (env) => {
          void onSessionMessage(env);
        })
      );

      timer = setTimeout(() => {
        finishReject(new Error("Timed out waiting for confirmation in the Honeypot Wallet tab."));
      }, timeoutMs);
    });

    // Ensure sessionTopic is subscribed before sending the request.
    if (!this.relay.subscribedTopics.includes(session.sessionTopic)) {
      this.relay.subscribe(session.sessionTopic, sessionAuth);
    }

    try {
      await publishEncrypted(
        session.sessionTopic,
        session.sessionKeyHex,
        this.selfId,
        {
          type: "wc_session_request",
          id: reqId,
          chainId,
          method,
          params,
          ts: Date.now(),
        },
        this.relay,
        this.bc,
        sessionAuth
      );

      // Bring Wallet tab to front for user confirmation
      try {
        this.walletWindow?.focus();
      } catch {}

      return await responsePromise;
    } finally {
      settled = true;
      if (timer !== null) clearTimeout(timer);
      for (const fn of cleanups) fn();
    }
  }

  destroy(): void {
    this.bcTopicListeners.clear();
    this.relay.close();
    try {
      this.bc?.close();
    } catch {}
    this.bc = null;
  }
}
