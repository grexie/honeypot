/**
 * Honeypot — End-to-End Encrypted WalletConnect Cross-Tab & Cloud Relay Service
 *
 * Transport:
 * - Primary real-time channel: Solid Hosted Lambda WebSocket (`wss://<host>/ws/wc`) + browser
 *   `BroadcastChannel` for instant <5ms same-origin tab wakeup.
 * - Guaranteed durable delivery channel: `solid:db` encrypted mailbox (`/api/wc/publish`,
 *   `/api/wc/poll`, `/api/wc/ack`) so cross-origin dApp tabs, mobile devices, and cold-started
 *   wallet tabs NEVER miss a session proposal or transaction signing request!
 *
 * Cryptography:
 * - Every message is E2E encrypted using X25519 ECDH + HKDF-SHA256 + AES-256-GCM (`wcCrypto.ts`).
 * - Relay server ONLY sees opaque `topic` hashes and AES-GCM ciphertexts.
 */

import {
  buildWcUri,
  deriveRelayAuthHex,
  deriveSessionKeyHex,
  deriveTopicFromKeyHex,
  e2eDecrypt,
  e2eEncrypt,
  generateCsprngId,
  generateSymKeyHex,
  generateX25519Keypair,
  parseWcUri,
} from "../crypto/wcCrypto";

export interface WcPeerMeta {
  name: string;
  description: string;
  url: string;
  icon?: string;
}

export interface WcSessionProposal {
  id: string;
  pairingTopic: string;
  pairingSymKey: string;
  proposerPublicKey: string;
  proposer: WcPeerMeta;
  requiredChains: string[]; // e.g. ["eip155:1", "eip155:8453", "fortitude:4077"]
  methods: string[];
  ts: number;
}

export interface WcActiveSession {
  sessionTopic: string;
  sessionKeyHex: string;
  safetyCode: string;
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

interface RelayEnvelope {
  id: string;
  topic: string;
  sender: string;
  ciphertext: string;
  ts: number;
  sk?: string;
}

const SESSIONS_STORAGE_KEY = "honeypot:wc_sessions:v1";
const WC_MAX_SKEW_MS = 5 * 60 * 1000;

export const DEFAULT_WC_METHODS = [
  "eth_sendTransaction",
  "personal_sign",
  "eth_signTypedData_v4",
  "eth_signTypedData",
  "wallet_switchEthereumChain",
  "fort_signTransaction",
  "fort_signMessage",
];

function isFreshTimestamp(ts: unknown): boolean {
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(Date.now() - ts) <= WC_MAX_SKEW_MS;
}

function wcAad(topic: string, sender: string): string {
  return `${topic}:${sender}`;
}

export function loadSavedWcSessions(): WcActiveSession[] {
  try {
    // Scrub any legacy plaintext localStorage sessions
    try {
      localStorage.removeItem(SESSIONS_STORAGE_KEY);
    } catch {}
    const raw = sessionStorage.getItem(SESSIONS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as WcActiveSession[];
    return parsed.map((s) => ({
      ...s,
      methods: Array.isArray(s.methods) ? s.methods : [],
    }));
  } catch {
    return [];
  }
}

export function saveWcSessions(sessions: WcActiveSession[]): void {
  try {
    localStorage.removeItem(SESSIONS_STORAGE_KEY);
  } catch {}
  try {
    sessionStorage.setItem(SESSIONS_STORAGE_KEY, JSON.stringify(sessions));
  } catch {}
}

export function clearWcSessions(): void {
  try {
    sessionStorage.removeItem(SESSIONS_STORAGE_KEY);
  } catch {}
  try {
    localStorage.removeItem(SESSIONS_STORAGE_KEY);
  } catch {}
}

async function publishEncrypted(
  topic: string,
  keyHex: string,
  senderId: string,
  payload: unknown,
  ws?: WebSocket | null,
  bc?: BroadcastChannel | null,
  relayOrigin = ""
): Promise<void> {
  const id = generateCsprngId("msg", 12);
  const ts = Date.now();
  const ciphertext = await e2eEncrypt(keyHex, payload, wcAad(topic, senderId));
  const auth = await deriveRelayAuthHex(keyHex);
  const env: RelayEnvelope = { id, topic, sender: senderId, ciphertext, ts };

  // 1. Instant cross-tab broadcast (same origin)
  try {
    bc?.postMessage(env);
  } catch {}

  // 2. Instant Lambda WebSocket notification
  try {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(env));
    }
  } catch {}

  // 3. Durable solid:db encrypted mailbox (guarantees delivery across tabs/devices/replicas)
  await fetch(`${relayOrigin}/api/wc/publish`, {
    method: "POST",
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...env, auth }),
  });
}

async function pollTopic(
  topic: string,
  keyHex: string,
  afterSk?: string,
  relayOrigin = ""
): Promise<RelayEnvelope[]> {
  const auth = await deriveRelayAuthHex(keyHex);
  const all: RelayEnvelope[] = [];
  let cursor = afterSk;
  for (let page = 0; page < 25; page++) {
    const res = await fetch(`${relayOrigin}/api/wc/poll`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ topic, auth, afterSk: cursor, limit: 40 }),
    });
    if (!res.ok) break;
    const data = await res.json();
    const msgs = Array.isArray(data?.messages) ? (data.messages as RelayEnvelope[]) : [];
    all.push(...msgs);
    const nextSk = typeof data?.nextSk === "string" && data.nextSk.length > 0 ? data.nextSk : undefined;
    if (!nextSk || nextSk === cursor) break;
    cursor = nextSk;
  }
  return all;
}

async function ackTopic(
  topic: string,
  keyHex: string,
  sks: string[],
  relayOrigin = ""
): Promise<void> {
  if (sks.length === 0) return;
  try {
    const auth = await deriveRelayAuthHex(keyHex);
    await fetch(`${relayOrigin}/api/wc/ack`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ topic, auth, sks }),
    });
  } catch {}
}

/**
 * Wallet-side E2E WalletConnect Engine (runs inside the Honeypot Wallet tab).
 */
export class HoneypotWcWalletEngine {
  private readonly selfId = generateCsprngId("wallet", 12);
  private sessions = new Map<string, WcActiveSession>();
  private seenIds = new Set<string>();
  private cursors = new Map<string, string>();
  private ws: WebSocket | null = null;
  private bc: BroadcastChannel | null = null;
  private pollTimer: number | null = null;

  public onProposal?: (proposal: WcSessionProposal) => void;
  public onRequest?: (req: WcPendingRequest) => void;
  public onSessionsChanged?: (sessions: WcActiveSession[]) => void;

  constructor() {
    for (const s of loadSavedWcSessions()) {
      this.sessions.set(s.sessionTopic, s);
    }
  }

  start(): void {
    if (typeof BroadcastChannel !== "undefined") {
      this.bc = new BroadcastChannel("honeypot:wc:e2e:v2");
      this.bc.onmessage = (ev) => {
        if (ev.data) void this.handleEnvelope(ev.data as RelayEnvelope);
      };
    }
    this.connectWs();
    this.pollTimer = window.setInterval(() => {
      void this.pollAllSessions();
    }, 1800);
  }

  stop(): void {
    if (this.pollTimer) window.clearInterval(this.pollTimer);
    try {
      this.ws?.close();
    } catch {}
    try {
      this.bc?.close();
    } catch {}
  }

  private connectWs(): void {
    try {
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const ws = new WebSocket(`${proto}//${window.location.host}/ws/wc`);
      ws.onmessage = (ev) => {
        try {
          const env = JSON.parse(String(ev.data)) as RelayEnvelope;
          void this.handleEnvelope(env);
        } catch {}
      };
      ws.onclose = () => {
        this.ws = null;
      };
      this.ws = ws;
    } catch {}
  }

  getSessions(): WcActiveSession[] {
    return Array.from(this.sessions.values());
  }

  getSession(topic: string): WcActiveSession | undefined {
    return this.sessions.get(topic);
  }

  /**
   * Pairs with a dApp from a `wc:...` URI (either passed via `#wc=`/`?wc=` when opened in a new tab,
   * or pasted/scanned by the user in the WalletConnect modal).
   */
  async pairFromUri(rawUri: string): Promise<WcSessionProposal> {
    const parsed = parseWcUri(rawUri);
    // Notify dApp that the Wallet tab is awake & listening on the pairing topic
    await publishEncrypted(
      parsed.topic,
      parsed.symKey,
      this.selfId,
      { type: "wc_wallet_ready", ts: Date.now() },
      this.ws,
      this.bc
    );

    // Poll pairing topic for dApp's encrypted session_propose (up to 15s)
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      const msgs = await pollTopic(parsed.topic, parsed.symKey);
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<any>(parsed.symKey, m.ciphertext, wcAad(parsed.topic, m.sender));
          if (!isFreshTimestamp(dec?.ts)) continue;
          if (dec?.type === "wc_session_propose" && dec?.proposerPublicKey) {
            if (m.sk) void ackTopic(parsed.topic, parsed.symKey, [m.sk]);
            const proposal: WcSessionProposal = {
              id: dec.id ?? m.id,
              pairingTopic: parsed.topic,
              pairingSymKey: parsed.symKey,
              proposerPublicKey: dec.proposerPublicKey,
              proposer: dec.proposer ?? {
                name: "Connected dApp",
                description: "WalletConnect E2E dApp",
                url: "https://honeypot.grexie.com/dapp",
              },
              requiredChains: Array.isArray(dec.requiredChains)
                ? dec.requiredChains
                : ["eip155:1", "eip155:8453", "fortitude:4314"],
              methods: Array.isArray(dec.methods) ? dec.methods : [...DEFAULT_WC_METHODS],
              ts: dec.ts ?? m.ts,
            };
            this.onProposal?.(proposal);
            return proposal;
          }
        } catch {}
      }
      await new Promise((r) => setTimeout(r, 450));
    }
    throw new Error("Timed out waiting for dApp session proposal on this WalletConnect URI.");
  }

  /** Approves a dApp session proposal, completing the X25519 ECDH E2E handshake. */
  async approveProposal(
    proposal: WcSessionProposal,
    accounts: string[],
    approvedChains?: string[],
    approvedMethods?: string[]
  ): Promise<WcActiveSession> {
    const walletKp = generateX25519Keypair();
    const { sessionKeyHex, sessionTopic, safetyCode } = await deriveSessionKeyHex(
      walletKp.privateKeyHex,
      proposal.proposerPublicKey
    );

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
      safetyCode,
      peer: proposal.proposer,
      chains,
      methods,
      accounts,
      connectedAt: Date.now(),
    };

    this.sessions.set(sessionTopic, session);
    saveWcSessions(this.getSessions());
    this.onSessionsChanged?.(this.getSessions());

    // Send encrypted session settlement back to dApp on pairing topic with wallet X25519 pubkey
    await publishEncrypted(
      proposal.pairingTopic,
      proposal.pairingSymKey,
      this.selfId,
      {
        type: "wc_session_settle",
        proposalId: proposal.id,
        responderPublicKey: walletKp.publicKeyHex,
        accounts,
        chains,
        methods,
        walletMeta: {
          name: "Honeypot",
          description: "Honeypot - A pot to store your honey",
          url: window.location.origin,
          icon: `${window.location.origin}/logo.png`,
        },
        ts: Date.now(),
      },
      this.ws,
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
      this.ws,
      this.bc
    );
  }

  async respondToRequest(
    req: WcPendingRequest,
    response: { result?: unknown; error?: { code: number; message: string } }
  ): Promise<void> {
    const session = this.sessions.get(req.sessionTopic);
    if (!session) throw new Error("WalletConnect session no longer active");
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
      this.ws,
      this.bc
    );
  }

  async disconnectSession(sessionTopic: string): Promise<void> {
    const session = this.sessions.get(sessionTopic);
    if (session) {
      await publishEncrypted(
        session.sessionTopic,
        session.sessionKeyHex,
        this.selfId,
        { type: "wc_session_delete", reason: "Disconnected by user", ts: Date.now() },
        this.ws,
        this.bc
      ).catch(() => {});
    }
    this.sessions.delete(sessionTopic);
    saveWcSessions(this.getSessions());
    this.onSessionsChanged?.(this.getSessions());
  }

  private async pollAllSessions(): Promise<void> {
    for (const session of this.sessions.values()) {
      const msgs = await pollTopic(
        session.sessionTopic,
        session.sessionKeyHex,
        this.cursors.get(session.sessionTopic)
      );
      const ackSks: string[] = [];
      for (const m of msgs) {
        if (m.sender === this.selfId) {
          if (m.sk) this.cursors.set(session.sessionTopic, m.sk);
          continue;
        }
        const decryptedOk = await this.handleEnvelope(m);
        if (decryptedOk && m.sk) {
          this.cursors.set(session.sessionTopic, m.sk);
          ackSks.push(m.sk);
        }
      }
      if (ackSks.length > 0) void ackTopic(session.sessionTopic, session.sessionKeyHex, ackSks);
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
      // AEAD authentication succeeded — return true so relay cursor advances & acks
      // even for duplicate (already seen via BroadcastChannel) or stale messages.
      if (this.seenIds.has(env.id)) return true;
      if (!isFreshTimestamp(dec?.ts)) return true;
      this.seenIds.add(env.id);
      if (dec?.type === "wc_session_request") {
        // Focus attention inside the Wallet tab
        try {
          window.focus();
        } catch {}
        this.onRequest?.({
          id: dec.id ?? env.id,
          sessionTopic: session.sessionTopic,
          peer: session.peer,
          safetyCode: session.safetyCode,
          chainId: dec.chainId ?? session.chains[0] ?? "eip155:1",
          method: dec.method,
          params: Array.isArray(dec.params) ? dec.params : [],
          ts: dec.ts ?? env.ts,
        });
      } else if (dec?.type === "wc_session_delete") {
        this.sessions.delete(session.sessionTopic);
        saveWcSessions(this.getSessions());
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
 * E2E-encrypted to the Wallet tab for user confirmation.
 */
export class HoneypotWcDappClient {
  private readonly selfId = generateCsprngId("dapp", 12);
  private readonly relayOrigin: string;
  private readonly walletOrigin: string;
  private ws: WebSocket | null = null;
  private bc: BroadcastChannel | null = null;
  private walletWindow: Window | null = null;
  public session: WcActiveSession | null = null;

  constructor(
    private readonly dappMeta: WcPeerMeta,
    options?: { relayOrigin?: string; walletOrigin?: string }
  ) {
    this.relayOrigin = (options?.relayOrigin ?? window.location.origin).replace(/\/+$/, "");
    this.walletOrigin = (options?.walletOrigin ?? window.location.origin).replace(/\/+$/, "");
    if (typeof BroadcastChannel !== "undefined") {
      this.bc = new BroadcastChannel("honeypot:wc:e2e:v2");
    }
    try {
      const wsUrl = new URL(this.relayOrigin);
      wsUrl.protocol = wsUrl.protocol === "https:" ? "wss:" : "ws:";
      wsUrl.pathname = "/ws/wc";
      wsUrl.search = "";
      wsUrl.hash = "";
      this.ws = new WebSocket(wsUrl.toString());
    } catch {}
  }

  async connectAndOpenWalletTab(
    requiredChains: string[] = ["eip155:1", "eip155:8453", "eip155:11155111", "fortitude:4314"],
    onUri?: (uri: string, walletUrl: string) => void
  ): Promise<WcActiveSession> {
    const symKey = generateSymKeyHex();
    const pairingTopic = deriveTopicFromKeyHex(symKey);
    const uri = buildWcUri(symKey);
    const proposerKp = generateX25519Keypair();
    const proposalId = generateCsprngId("prop", 12);

    // Publish encrypted session proposal to solid:db mailbox first so the Wallet tab picks it up immediately
    await publishEncrypted(
      pairingTopic,
      symKey,
      this.selfId,
      {
        type: "wc_session_propose",
        id: proposalId,
        proposerPublicKey: proposerKp.publicKeyHex,
        proposer: this.dappMeta,
        requiredChains,
        methods: [...DEFAULT_WC_METHODS],
        ts: Date.now(),
      },
      this.ws,
      this.bc,
      this.relayOrigin
    );

    const walletUrl = `${this.walletOrigin}/#wc=${encodeURIComponent(uri)}`;
    onUri?.(uri, walletUrl);

    // Open Honeypot Wallet in its own dedicated tab
    this.walletWindow = window.open(walletUrl, "honeypot-wallet-tab");

    // Wait for encrypted wc_session_settle (X25519 ECDH response from Wallet tab)
    const deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      const msgs = await pollTopic(pairingTopic, symKey, undefined, this.relayOrigin);
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<any>(symKey, m.ciphertext, wcAad(pairingTopic, m.sender));
          if (!isFreshTimestamp(dec?.ts)) continue;
          if (dec?.type === "wc_session_reject" && dec?.proposalId === proposalId) {
            throw new Error(dec.reason || "Connection rejected in Honeypot Wallet");
          }
          if (dec?.type === "wc_session_settle" && dec?.responderPublicKey) {
            if (m.sk) void ackTopic(pairingTopic, symKey, [m.sk], this.relayOrigin);
            const { sessionKeyHex, sessionTopic, safetyCode } = await deriveSessionKeyHex(
              proposerKp.privateKeyHex,
              dec.responderPublicKey
            );
            this.session = {
              sessionTopic,
              sessionKeyHex,
              safetyCode,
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
            return this.session;
          }
        } catch (err) {
          if (err instanceof Error && err.message.includes("rejected")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("Timed out waiting for approval in the Honeypot Wallet tab.");
  }

  async request<T = any>(chainId: string, method: string, params: unknown[]): Promise<T> {
    if (!this.session) throw new Error("Not connected to Honeypot Wallet");
    const reqId = generateCsprngId("req", 12);

    await publishEncrypted(
      this.session.sessionTopic,
      this.session.sessionKeyHex,
      this.selfId,
      {
        type: "wc_session_request",
        id: reqId,
        chainId,
        method,
        params,
        ts: Date.now(),
      },
      this.ws,
      this.bc,
      this.relayOrigin
    );

    // Bring Wallet tab to front for user confirmation
    try {
      this.walletWindow?.focus();
    } catch {}

    const deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      const msgs = await pollTopic(
        this.session.sessionTopic,
        this.session.sessionKeyHex,
        undefined,
        this.relayOrigin
      );
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<any>(
            this.session.sessionKeyHex,
            m.ciphertext,
            wcAad(this.session.sessionTopic, m.sender)
          );
          if (!isFreshTimestamp(dec?.ts)) continue;
          if (dec?.type === "wc_session_response" && dec?.id === reqId) {
            if (m.sk) void ackTopic(this.session.sessionTopic, this.session.sessionKeyHex, [m.sk], this.relayOrigin);
            if (dec.error) throw new Error(dec.error.message || "Request rejected");
            return dec.result as T;
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 450));
    }
    throw new Error("Timed out waiting for confirmation in the Honeypot Wallet tab.");
  }

  destroy(): void {
    try {
      this.ws?.close();
    } catch {}
    try {
      this.bc?.close();
    } catch {}
  }
}
