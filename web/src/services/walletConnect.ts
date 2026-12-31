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
  type WcE2eSuite,
} from "../crypto/wcCrypto";
import { fromBase64Url, toBase64Url } from "../crypto/passkey";

export interface WcPeerMeta {
  name: string;
  description: string;
  url: string;
  icon?: string;
}

export interface WcFortitudeMeta {
  shieldedDisplayId?: string;
  shieldedRecipientHash?: string;
  publicKeyHex?: string;
  contractTags?: Record<string, string>;
}

export interface WcSessionProposal {
  id: string;
  pairingTopic: string;
  pairingSymKey: string;
  proposerPublicKey: string;
  /** Required 1,568-byte ML-KEM-1024 encapsulation key hex for hybrid PQ E2E handshake (`PQ-008`, `WALLET-016`). */
  proposerMlKemEk: string;
  proposer: WcPeerMeta;
  requiredChains: string[]; // e.g. ["eip155:1", "eip155:8453", "fortitude:4314"]
  methods: string[];
  contractTagTargets?: string[]; // optional Fortitude contract addresses for per-contract tag32 derivation
  ts: number;
}

export interface WcActiveSession {
  sessionTopic: string;
  sessionKeyHex: string;
  safetyCode: string;
  e2eSuite?: WcE2eSuite;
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
    sessionStorage.setItem(SEEN_IDS_STORAGE_KEY, JSON.stringify(bounded));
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
  const boundPayload =
    payload && typeof payload === "object" && !Array.isArray(payload)
      ? { ...(payload as Record<string, unknown>), envId: id }
      : payload;
  const ciphertext = await e2eEncrypt(keyHex, boundPayload, wcAad(topic, senderId));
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
  const pubRes = await fetch(`${relayOrigin}/api/wc/publish`, {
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

const MAX_SEEN_REPLAY_IDS = 2048;

/**
 * Wallet-side E2E WalletConnect Engine (runs inside the Honeypot Wallet tab).
 */
export class HoneypotWcWalletEngine {
  private readonly selfId = generateCsprngId("wallet", 12);
  private sessions = new Map<string, WcActiveSession>();
  private seenReplayIds = loadSeenReplayIds();
  private cursors = new Map<string, string>();
  private ws: WebSocket | null = null;
  private bc: BroadcastChannel | null = null;
  private pollTimer: number | null = null;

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

  constructor() {
    try {
      localStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
      sessionStorage.removeItem(LEGACY_SESSIONS_STORAGE_KEY);
    } catch {}
  }

  start(): void {
    void loadSavedWcSessions().then((saved) => {
      if (saved.length > 0) {
        for (const s of saved) {
          if (!this.sessions.has(s.sessionTopic)) {
            this.sessions.set(s.sessionTopic, s);
          }
        }
        this.onSessionsChanged?.(this.getSessions());
      }
    });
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
          if (dec?.envId !== undefined && dec.envId !== m.id) continue;
          if (dec?.type === "wc_session_propose" && dec?.proposerPublicKey) {
            const hasAuthPropId = typeof dec.id === "string" && dec.id.trim().length > 0;
            const propId = hasAuthPropId ? dec.id.trim() : m.id;
            const replayKey = hasAuthPropId
              ? `prop:${parsed.topic}:${propId}`
              : `ct:${parsed.topic}:${m.ciphertext}`;
            if (this.isReplayOrRemember(replayKey)) continue;
            if (m.sk) void ackTopic(parsed.topic, parsed.symKey, [m.sk]);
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
              throw new Error(
                "Security block (PQ-008): dApp session proposal must include a valid 1,568-byte ML-KEM-1024 encapsulation key (no classical X25519-only fallback)."
              );
            }
            const proposerMlKemEk = rawKemEk;
            const proposal: WcSessionProposal = {
              id: propId,
              pairingTopic: parsed.topic,
              pairingSymKey: parsed.symKey,
              proposerPublicKey: dec.proposerPublicKey,
              proposerMlKemEk,
              proposer,
              requiredChains: Array.isArray(dec.requiredChains)
                ? dec.requiredChains
                : [],
              methods: Array.isArray(dec.methods) ? dec.methods : [],
              ...(contractTagTargets?.length ? { contractTagTargets } : {}),
              ts: dec.ts ?? m.ts,
            };
            this.onProposal?.(proposal);
            return proposal;
          }
        } catch (err) {
          if (err instanceof Error && err.message.includes("PQ-008")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 450));
    }
    throw new Error("Timed out waiting for dApp session proposal on this WalletConnect URI.");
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
    const hybrid = await deriveHybridSessionKeyAsWallet(
      walletKp.privateKeyHex,
      proposal.proposerPublicKey,
      proposal.proposerMlKemEk,
      { pairingTopic: proposal.pairingTopic, proposalId: proposal.id }
    );
    const sessionKeyHex = hybrid.sessionKeyHex;
    const sessionTopic = hybrid.sessionTopic;
    const safetyCode = hybrid.safetyCode;
    const mlKemCiphertext = hybrid.mlKemCiphertextHex;
    const e2eSuite: WcE2eSuite = hybrid.e2eSuite;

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
      e2eSuite,
      peer: proposal.proposer,
      chains,
      methods,
      accounts,
      connectedAt: Date.now(),
    };

    this.sessions.set(sessionTopic, session);
    void saveWcSessions(this.getSessions());
    this.onSessionsChanged?.(this.getSessions());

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
        accounts,
        chains,
        methods,
        ...(fortitudeMeta ? { fortitudeMeta } : {}),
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
    void saveWcSessions(this.getSessions());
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
          window.focus();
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
    const proposerKem = generateMlKem1024Keypair();
    const proposalId = generateCsprngId("prop", 12);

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

    // Wait for encrypted wc_session_settle (fail closed on missing mlKemCiphertext or mismatched proposalId — `PQ-008`)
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
          if (dec?.type === "wc_session_settle") {
            if (dec?.proposalId !== proposalId) {
              continue;
            }
            if (typeof dec.mlKemCiphertext !== "string" || !dec.mlKemCiphertext.trim()) {
              throw new Error(
                "Security block (PQ-008): wc_session_settle missing mandatory ML-KEM-1024 mlKemCiphertext."
              );
            }
            if (typeof dec?.responderPublicKey !== "string" || !dec.responderPublicKey.trim()) {
              throw new Error("wc_session_settle missing responderPublicKey.");
            }
            if (m.sk) void ackTopic(pairingTopic, symKey, [m.sk], this.relayOrigin);
            const derived = await deriveHybridSessionKeyAsDapp(
              proposerKp.privateKeyHex,
              dec.responderPublicKey,
              proposerKem.secretKeyHex,
              dec.mlKemCiphertext,
              proposerKem.publicKeyHex,
              { pairingTopic, proposalId }
            );
            this.session = {
              sessionTopic: derived.sessionTopic,
              sessionKeyHex: derived.sessionKeyHex,
              safetyCode: derived.safetyCode,
              e2eSuite: derived.e2eSuite,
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
          if (
            err instanceof Error &&
            (err.message.includes("rejected") || err.message.includes("PQ-008"))
          ) {
            throw err;
          }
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
