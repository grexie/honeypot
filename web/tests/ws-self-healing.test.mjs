import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const libFort = await import("libfortitude");
await libFort.initFortZk(fs.readFileSync(path.resolve(__dirname, "../public/fort_zk.wasm")));
const { ml_kem1024 } = await import("@noble/post-quantum/ml-kem");
const { sha3_256, shake256 } = await import("@noble/hashes/sha3");

const wcMod = await import(pathToFileURL(path.join(compiledDir, "services/walletConnect.js")).href);
const fortWsMod = await import(pathToFileURL(path.join(compiledDir, "services/fortitudeWs.js")).href);
const rpcMod = await import(pathToFileURL(path.join(compiledDir, "services/rpc.js")).href);
const noteSyncMod = await import(pathToFileURL(path.join(compiledDir, "services/noteSyncCache.js")).href);
const networksMod = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const fortCryptoMod = await import(pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href);

const { SelfHealingRelaySocket, HoneypotWcWalletEngine, HoneypotWcDappClient } = wcMod;
const { SelfHealingFortitudeWs, FortitudeWsDeltaPacer, resolveFortitudeWsUrl } = fortWsMod;
const {
  syncPublicSpentNullifiers,
  syncFortitudeWsDelta,
  fetchSpotUsdPrices,
  clearSpotUsdPriceCacheForTests,
} = rpcMod;
const { DEFAULT_NETWORKS } = networksMod;
const { deriveFortitudeFromMaster32, scanFortOwnedNotes } = fortCryptoMod;

function sealTestNote(account, valueBigInt, blindingSeed, leafIndex = 0) {
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(account.viewingEk);
  const te = new TextEncoder();
  const algByte = Uint8Array.of(2);
  const assetIdBytes = new Uint8Array(32);
  const blindingBytes = libFort.zkPoseidon2HashBytes(te.encode(blindingSeed));
  const pt = new Uint8Array(144);
  let v = valueBigInt;
  for (let i = 0; i < 16; i++) {
    pt[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  pt.set(assetIdBytes, 16);
  pt.set(blindingBytes, 48);
  const spendPk = libFort.zkDeriveSpendPk(account.spendKey);
  const stealthPkHash = libFort.zkDeriveStealthPkHash(spendPk, sharedSecret, blindingBytes);
  const commitment = libFort.zkNoteCommitment(valueBigInt, stealthPkHash, assetIdBytes, blindingBytes);
  const etag = sha3_256(Buffer.concat([te.encode("fort:etag:v3:"), algByte, sharedSecret, kemCt])).subarray(0, 4);
  const ks = shake256(Buffer.concat([te.encode("fort:enc:v3:"), algByte, sharedSecret, kemCt]), { dkLen: 144 });
  const ct = new Uint8Array(144);
  for (let i = 0; i < 144; i++) ct[i] = pt[i] ^ ks[i];
  const mac = sha3_256(Buffer.concat([te.encode("fort:mac:v3:"), algByte, sharedSecret, kemCt, ct]));
  const noteRecord = {
    leaf_index: leafIndex,
    commitment: libFort.bytesToHex(commitment),
    encrypted_note: {
      kem_alg: 2,
      kem_ciphertext: Array.from(kemCt),
      ephemeral_tag: Array.from(etag),
      ciphertext: Array.from(ct),
      mac: Array.from(mac),
    },
  };
  const [owned] = scanFortOwnedNotes(account, [noteRecord], 4314);
  return { noteRecord, nullifierHex: owned.nullifier_hex.replace(/^0x/i, "").toLowerCase() };
}

class MockWebSocket {
  readyState = 0; // CONNECTING
  onopen = null;
  onmessage = null;
  onerror = null;
  onclose = null;
  sent = [];
  closeCalls = [];

  constructor(url) {
    this.url = url;
  }

  send(data) {
    if (this.readyState !== 1) throw new Error("socket not open");
    this.sent.push(JSON.parse(data));
  }

  close(code = 1000, reason = "") {
    this.closeCalls.push({ code, reason });
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }

  triggerOpen() {
    this.readyState = 1;
    this.onopen?.({});
  }

  triggerMessage(obj) {
    this.onmessage?.({ data: typeof obj === "string" ? obj : JSON.stringify(obj) });
  }

  triggerClose(code = 1006) {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function withMockGlobalFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    return await fn();
  } finally {
    globalThis.fetch = orig;
  }
}

function jsonResp(body, status = 200) {
  const text = JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => text,
    json: async () => body,
  };
}

test("SelfHealingRelaySocket subscribes on open, delivers backlog + live push, reconnects with afterSk, and never calls /api/wc/poll", async () => {
  const sockets = [];
  const fetchCalls = [];
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: "visible" });

  const relay = new SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 60_000,
    watchdogMs: 500,
    baseBackoffMs: 25,
    maxBackoffMs: 100,
    jitterFn: () => 0,
    eventTargetWindow: win,
    eventTargetDocument: doc,
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
    fetchFn: async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      assert.ok(!String(url).includes("/api/wc/poll"), "must NEVER call /api/wc/poll");
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  try {
    const received = [];
    relay.onMessage = (env) => {
      received.push(env);
      if (env.sk) relay.setCursor(env.topic, env.sk);
    };

    const topic = "a".repeat(64);
    const auth = "b".repeat(64);
    relay.subscribe(topic, auth);

    assert.equal(sockets.length, 1);
    assert.equal(sockets[0].url, "wss://honeypot.grexie.com/ws/wc");

    sockets[0].triggerOpen();
    assert.equal(sockets[0].sent.length, 1);
    assert.deepEqual(sockets[0].sent[0], {
      type: "subscribe",
      topics: [{ topic, auth }],
    });

    // Server replies with backlog message in `subscribed`
    sockets[0].triggerMessage({
      type: "subscribed",
      topics: [topic],
      messages: [
        { id: "m1", topic, sender: "peer", ciphertext: "CT1", ts: Date.now(), sk: "0001#m1" },
      ],
    });
    assert.equal(received.length, 1);
    assert.equal(relay.getCursor(topic), "0001#m1");

    // Live pushed message
    sockets[0].triggerMessage({
      type: "message",
      message: { id: "m2", topic, sender: "peer", ciphertext: "CT2", ts: Date.now(), sk: "0002#m2" },
    });
    assert.equal(received.length, 2);
    assert.equal(relay.getCursor(topic), "0002#m2");

    // Drop socket -> self-heals via backoff and re-subscribes with afterSk = "0002#m2"!
    sockets[0].triggerClose(1006);
    await sleep(60);
    assert.equal(sockets.length, 2);
    sockets[1].triggerOpen();
    assert.deepEqual(sockets[1].sent[0], {
      type: "subscribe",
      topics: [{ topic, auth, afterSk: "0002#m2" }],
    });

    // Publish while connected uses WS (zero HTTP calls)
    const pubPromise = relay.publish(
      { id: "pub_ws_1", topic, sender: "me", ciphertext: "CT_OUT", ts: Date.now() },
      auth
    );
    const pubFrame = sockets[1].sent.find((f) => f.type === "publish");
    assert.ok(pubFrame, "expected WS publish frame");
    assert.equal(pubFrame.id, "pub_ws_1");
    sockets[1].triggerMessage({ type: "published", ok: true, id: "pub_ws_1", sk: "0003#pub_ws_1" });
    await pubPromise;
    assert.equal(fetchCalls.length, 0);

    // Ack while connected uses WS (zero HTTP calls)
    await relay.ack(topic, auth, ["0002#m2"]);
    assert.ok(sockets[1].sent.some((f) => f.type === "ack" && f.sks[0] === "0002#m2"));
    assert.equal(fetchCalls.length, 0);

    // Publish while disconnected falls back once to POST /api/wc/publish (never /api/wc/poll!)
    sockets[1].triggerClose(1006);
    await relay.publish(
      { id: "pub_http_1", topic, sender: "me", ciphertext: "CT_OFFLINE", ts: Date.now() },
      auth
    );
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://honeypot.grexie.com/api/wc/publish");
  } finally {
    relay.close();
  }
});

test("SelfHealingRelaySocket heals silently dead sockets via watchdog, online, and visibilitychange", async () => {
  const sockets = [];
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: "hidden" });

  const relay = new SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 40,
    watchdogMs: 35,
    baseBackoffMs: 5000,
    maxBackoffMs: 15_000,
    jitterFn: () => 0,
    eventTargetWindow: win,
    eventTargetDocument: doc,
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
    fetchFn: async () => {
      throw new Error("no HTTP calls expected");
    },
  });

  try {
    const topic = "c".repeat(64);
    const auth = "d".repeat(64);
    relay.subscribe(topic, auth);
    assert.equal(sockets.length, 1);
    sockets[0].triggerOpen();

    // Wait for heartbeat ping + watchdog timeout with NO pong -> must force-close & open socket #2!
    const deadline = Date.now() + 500;
    while (sockets[0].readyState !== 3 && Date.now() < deadline) {
      await sleep(15);
    }
    assert.ok(sockets[0].sent.some((f) => f.type === "ping"), "expected app-level heartbeat ping");
    assert.equal(sockets[0].readyState, 3, "dead socket must be closed by watchdog");
    assert.equal(sockets.length, 2, "watchdog must immediately spawn replacement socket");

    // Close socket #2 so it sits waiting on the 5000ms backoff timer, then fire `online` -> instant reconnect!
    sockets[1].triggerClose(1006);
    assert.equal(sockets.length, 2);
    win.dispatchEvent(new Event("online"));
    assert.equal(sockets.length, 3, "online event must bypass backoff and reconnect immediately");

    // Close socket #3, then fire `visibilitychange` to visible -> instant reconnect!
    sockets[2].triggerClose(1006);
    assert.equal(sockets.length, 3);
    doc.visibilityState = "visible";
    doc.dispatchEvent(new Event("visibilitychange"));
    assert.equal(sockets.length, 4, "visibilitychange(visible) must reconnect immediately");

    // When socket #4 IS open and tab becomes visible again, it immediately probes with ping to catch Safari zombies
    sockets[3].triggerOpen();
    const pingsBefore = sockets[3].sent.filter((f) => f.type === "ping").length;
    doc.dispatchEvent(new Event("visibilitychange"));
    const pingsAfter = sockets[3].sent.filter((f) => f.type === "ping").length;
    assert.equal(pingsAfter, pingsBefore + 1, "visibilitychange on open socket must send liveness ping");
  } finally {
    relay.close();
  }
});

test("HoneypotWcWalletEngine + HoneypotWcDappClient complete PQ-008 handshake & RPC request with ZERO /api/wc/poll calls", async () => {
  const topicAuth = new Map();
  const topicSubs = new Map();
  const topicMessages = new Map();
  let seq = 1;

  function makeBrokerSocket(url) {
    const ws = new MockWebSocket(url);
    const origSend = ws.send.bind(ws);
    ws.send = (raw) => {
      origSend(raw);
      const frame = JSON.parse(raw);
      if (frame.type === "subscribe") {
        const subscribed = [];
        const backlog = [];
        for (const item of frame.topics) {
          const existingAuth = topicAuth.get(item.topic);
          if (existingAuth && existingAuth !== item.auth) continue;
          topicAuth.set(item.topic, item.auth);
          if (!topicSubs.has(item.topic)) topicSubs.set(item.topic, new Set());
          topicSubs.get(item.topic).add(ws);
          subscribed.push(item.topic);
          for (const msg of topicMessages.get(item.topic) ?? []) {
            if (!item.afterSk || msg.sk > item.afterSk) backlog.push(msg);
          }
        }
        queueMicrotask(() => ws.triggerMessage({ type: "subscribed", topics: subscribed, messages: backlog }));
      } else if (frame.type === "unsubscribe") {
        for (const t of frame.topics) topicSubs.get(t)?.delete(ws);
        queueMicrotask(() => ws.triggerMessage({ type: "unsubscribed", topics: frame.topics }));
      } else if (frame.type === "publish") {
        const existingAuth = topicAuth.get(frame.topic);
        if (existingAuth && existingAuth !== frame.auth) {
          queueMicrotask(() =>
            ws.triggerMessage({ type: "error", action: "publish", status: 403, id: frame.id, error: "bad auth" })
          );
          return;
        }
        topicAuth.set(frame.topic, frame.auth);
        const sk = `${String(seq++).padStart(15, "0")}#${frame.id}`;
        const env = {
          id: frame.id,
          topic: frame.topic,
          sender: frame.sender,
          ciphertext: frame.ciphertext,
          ts: frame.ts,
          sk,
        };
        if (!topicMessages.has(frame.topic)) topicMessages.set(frame.topic, []);
        topicMessages.get(frame.topic).push(env);
        queueMicrotask(() => {
          ws.triggerMessage({ type: "published", ok: true, id: frame.id, sk });
          for (const sub of topicSubs.get(frame.topic) ?? []) {
            if (sub !== ws && sub.readyState === 1) {
              sub.triggerMessage({ type: "message", message: env });
            }
          }
        });
      } else if (frame.type === "ack") {
        const list = topicMessages.get(frame.topic) ?? [];
        const skSet = new Set(frame.sks);
        topicMessages.set(
          frame.topic,
          list.filter((m) => !skSet.has(m.sk))
        );
        queueMicrotask(() => ws.triggerMessage({ type: "acked", ok: true }));
      } else if (frame.type === "ping") {
        queueMicrotask(() => ws.triggerMessage({ type: "pong", ts: frame.ts }));
      }
    };
    const origClose = ws.close.bind(ws);
    ws.close = (code, reason) => {
      for (const set of topicSubs.values()) set.delete(ws);
      origClose(code, reason);
    };
    queueMicrotask(() => ws.triggerOpen());
    return ws;
  }

  let pollHits = 0;
  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.includes("/api/wc/poll")) {
      pollHits++;
      throw new Error("FORBIDDEN: /api/wc/poll must never be called!");
    }
    if (u.includes("/api/wc/publish")) {
      const body = JSON.parse(String(init.body));
      const existingAuth = topicAuth.get(body.topic);
      if (existingAuth && existingAuth !== body.auth) {
        return { ok: false, status: 403, json: async () => ({ error: "bad auth" }) };
      }
      topicAuth.set(body.topic, body.auth);
      const sk = `${String(seq++).padStart(15, "0")}#${body.id}`;
      const env = {
        id: body.id,
        topic: body.topic,
        sender: body.sender,
        ciphertext: body.ciphertext,
        ts: body.ts,
        sk,
      };
      if (!topicMessages.has(body.topic)) topicMessages.set(body.topic, []);
      topicMessages.get(body.topic).push(env);
      for (const sub of topicSubs.get(body.topic) ?? []) {
        if (sub.readyState === 1) {
          queueMicrotask(() => sub.triggerMessage({ type: "message", message: env }));
        }
      }
      return { ok: true, status: 200, json: async () => ({ ok: true, sk }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  const walletRelay = new SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 60_000,
    webSocketFactory: makeBrokerSocket,
    fetchFn: mockFetch,
    eventTargetWindow: null,
    eventTargetDocument: null,
  });
  const dappRelay = new SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 60_000,
    webSocketFactory: makeBrokerSocket,
    fetchFn: mockFetch,
    eventTargetWindow: null,
    eventTargetDocument: null,
  });

  const wallet = new HoneypotWcWalletEngine({ relaySocket: walletRelay });
  const dapp = new HoneypotWcDappClient(
    { name: "Test dApp", description: "WS E2E Test", url: "https://dapp.example" },
    { relayOrigin: "https://honeypot.grexie.com", walletOrigin: "https://honeypot.grexie.com", relaySocket: dappRelay }
  );

  try {
    wallet.start();
    wallet.onRequest = (req) => {
      void wallet.respondToRequest(req, { result: `signed:${req.method}:${String(req.params[0])}` });
    };

    let capturedUri = "";
    const connectPromise = dapp.connectAndOpenWalletTab(
      ["fortitude:4314"],
      (uri) => {
        capturedUri = uri;
      },
      5_000
    );

    for (let i = 0; i < 40 && !capturedUri; i++) await sleep(5);
    assert.ok(capturedUri.startsWith("wc:"), "expected wc: pairing URI");

    const proposal = await wallet.pairFromUri(capturedUri, 5_000);
    assert.equal(proposal.proposer.name, "Test dApp");

    const walletSession = await wallet.approveProposal(proposal, [
      "fortitude:4314:fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2s9x7a",
    ]);
    const dappSession = await connectPromise;
    assert.equal(dappSession.sessionTopic, walletSession.sessionTopic);
    assert.equal(dappSession.safetyCode, walletSession.safetyCode);
    assert.equal(dappSession.e2eSuite, "x25519-mlkem1024");

    const sig = await dapp.request("fortitude:4314", "fort_signMessage", ["hello-ws"], 5_000);
    assert.equal(sig, "signed:fort_signMessage:hello-ws");
    assert.equal(pollHits, 0, "MUST execute ZERO /api/wc/poll calls end-to-end");

    await wallet.disconnectSession(walletSession.sessionTopic);
  } finally {
    wallet.stop();
    dapp.destroy();
  }
});

test("SelfHealingFortitudeWs uses active fort_blockNumber heartbeat (ZERO spurious disconnects on long idle) and only reconnects on actual timeout", async () => {
  assert.equal(
    resolveFortitudeWsUrl("https://rpc.testnet-maranaia.fortitude.grexie.com"),
    "wss://rpc.testnet-maranaia.fortitude.grexie.com/ws"
  );
  assert.equal(
    resolveFortitudeWsUrl("https://rpc.mainnet.fortitude.grexie.com/"),
    "wss://rpc.mainnet.fortitude.grexie.com/ws"
  );
  assert.equal(resolveFortitudeWsUrl("http://rpc.testnet-maranaia.fortitude.grexie.com"), null);
  assert.equal(resolveFortitudeWsUrl("https://evil.example"), null);
  assert.equal(resolveFortitudeWsUrl("https://user@rpc.testnet-maranaia.fortitude.grexie.com"), null);

  const sockets = [];
  const rootChanges = [];
  let replyHeartbeats = true;
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: "visible" });

  const fortWs = new SelfHealingFortitudeWs({
    rpcUrl: "https://rpc.testnet-maranaia.fortitude.grexie.com",
    expectedChainId: 4314,
    heartbeatMs: 30,
    watchdogMs: 25,
    baseBackoffMs: 5000,
    maxBackoffMs: 20_000,
    jitterFn: () => 0,
    eventTargetWindow: win,
    eventTargetDocument: doc,
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      const origSend = ws.send.bind(ws);
      ws.send = (raw) => {
        origSend(raw);
        const frame = JSON.parse(raw);
        if (replyHeartbeats && frame.method === "fort_blockNumber") {
          queueMicrotask(() => {
            if (ws.readyState === 1) {
              ws.triggerMessage({ jsonrpc: "2.0", id: frame.id, result: 100 });
            }
          });
        }
      };
      sockets.push(ws);
      return ws;
    },
    onStateRootsChanged: (ev, changes) => rootChanges.push({ ev, changes }),
  });

  try {
    fortWs.start();
    assert.equal(sockets.length, 1);
    assert.equal(sockets[0].url, "wss://rpc.testnet-maranaia.fortitude.grexie.com/ws");
    sockets[0].triggerOpen();

    // Initial head establishes baseline -> MUST NOT trigger a redundant balance refresh
    sockets[0].triggerMessage({
      event: "head",
      chain_id: 4314,
      height: 100,
      finalized_height: 99,
      state_root: "s1",
      note_root: "nr1",
      nullifier_root: "nf1",
      tx_count: 0,
    });
    assert.equal(rootChanges.length, 0);

    // Simulate long empty-block idle (multiple heartbeat intervals + visibilitychange) with NO BlockEvents:
    // socket MUST stay open with ZERO spurious disconnects!
    await sleep(110);
    doc.dispatchEvent(new Event("visibilitychange"));
    await sleep(40);
    assert.equal(sockets.length, 1, "healthy socket must NOT spuriously disconnect during idle intervals");
    assert.equal(sockets[0].readyState, 1);
    assert.ok(
      sockets[0].sent.filter((f) => f.method === "fort_blockNumber").length >= 3,
      "expected active fort_blockNumber heartbeats"
    );

    // Empty block with identical note_root & nullifier_root -> ZERO refreshes!
    sockets[0].triggerMessage({
      event: "block",
      chain_id: 4314,
      height: 101,
      finalized_height: 100,
      state_root: "s1",
      note_root: "nr1",
      nullifier_root: "nf1",
      tx_count: 0,
    });
    assert.equal(rootChanges.length, 0);

    // Wrong chain_id ignored
    sockets[0].triggerMessage({
      event: "block",
      chain_id: 9999,
      height: 102,
      finalized_height: 101,
      state_root: "s2",
      note_root: "nr_evil",
      nullifier_root: "nf_evil",
      tx_count: 1,
    });
    assert.equal(rootChanges.length, 0);

    // Block changing note_root ONLY -> reports exact diff { noteRootChanged: true, nullifierRootChanged: false }
    sockets[0].triggerMessage({
      event: "block",
      chain_id: 4314,
      height: 102,
      finalized_height: 101,
      state_root: "s2",
      note_root: "nr2",
      nullifier_root: "nf1",
      tx_count: 1,
    });
    assert.equal(rootChanges.length, 1);
    assert.equal(rootChanges[0].ev.height, 102);
    assert.deepEqual(rootChanges[0].changes, { noteRootChanged: true, nullifierRootChanged: false });

    // Now stop answering fort_blockNumber -> heartbeat probe times out after watchdogMs -> MUST heal!
    replyHeartbeats = false;
    await sleep(90);
    assert.equal(sockets[0].readyState, 3, "dead socket must be closed when heartbeat times out");
    assert.equal(sockets.length, 2, "must spawn replacement socket after heartbeat timeout");

    // Reconnect head showing nullifier_root changed while disconnected -> reports diff!
    replyHeartbeats = true;
    sockets[1].triggerOpen();
    sockets[1].triggerMessage({
      event: "head",
      chain_id: 4314,
      height: 105,
      finalized_height: 104,
      state_root: "s3",
      note_root: "nr2",
      nullifier_root: "nf2",
      tx_count: 2,
    });
    assert.equal(rootChanges.length, 2);
    assert.deepEqual(rootChanges[1].changes, { noteRootChanged: false, nullifierRootChanged: true });

    // Drop socket -> online heals immediately bypassing 5000ms backoff!
    sockets[1].triggerClose(1006);
    win.dispatchEvent(new Event("online"));
    assert.equal(sockets.length, 3);

    // Drop socket -> visibilitychange(visible) heals immediately!
    sockets[2].triggerClose(1006);
    doc.visibilityState = "visible";
    doc.dispatchEvent(new Event("visibilitychange"));
    assert.equal(sockets.length, 4);
  } finally {
    fortWs.close();
  }
});

test("FortitudeWsDeltaPacer coalesces bursts strictly single-flight and pauses while hidden", async () => {
  const doc = Object.assign(new EventTarget(), { visibilityState: "visible" });
  const runs = [];
  let activeRuns = 0;
  let maxConcurrent = 0;

  const pacer = new FortitudeWsDeltaPacer({
    initialDebounceMs: 15,
    minIntervalMs: 80,
    eventTargetDocument: doc,
    onSync: async (signal) => {
      activeRuns++;
      maxConcurrent = Math.max(maxConcurrent, activeRuns);
      runs.push({ ...signal, at: Date.now() });
      await sleep(30);
      activeRuns--;
    },
  });

  try {
    // Blast 15 rapid root-changing block notifications -> initial burst coalesces into 1 run
    for (let h = 1; h <= 15; h++) {
      pacer.notify({ noteRootChanged: h <= 8, nullifierRootChanged: h >= 8, tipHeight: h });
    }
    await sleep(30);
    // While run #1 is still in flight, blast 10 more blocks -> schedules at most ONE trailing pass after cooldown
    for (let h = 16; h <= 25; h++) {
      pacer.notify({ noteRootChanged: true, nullifierRootChanged: true, tipHeight: h });
    }
    await sleep(160);
    assert.equal(maxConcurrent, 1, "must NEVER run overlapping sync passes");
    assert.equal(runs.length, 2, "25 burst blocks must coalesce into initial + 1 trailing pass");
    assert.equal(runs[0].tipHeight, 15);
    assert.equal(runs[0].noteRootChanged, true);
    assert.equal(runs[0].nullifierRootChanged, true);
    assert.equal(runs[1].tipHeight, 25);

    // Hide tab -> incoming blocks MUST NOT trigger any sync while hidden
    doc.visibilityState = "hidden";
    pacer.notify({ noteRootChanged: true, nullifierRootChanged: true, tipHeight: 50 });
    await sleep(120);
    assert.equal(runs.length, 2, "must pause sync completely while tab is hidden");

    // Return to visible -> flushes ONE coalesced catch-up pass immediately
    doc.visibilityState = "visible";
    doc.dispatchEvent(new Event("visibilitychange"));
    await sleep(50);
    assert.equal(runs.length, 3);
    assert.equal(runs[2].tipHeight, 50);
  } finally {
    pacer.dispose();
  }
});

test("syncPublicSpentNullifiers single-flight coalescing + extract:'nullifiers' compact parsing + syncFortitudeWsDelta unrelated traffic + 60s price cache", async () => {
  clearSpotUsdPriceCacheForTests();

  const fortNet = {
    ...DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet"),
    genesisHash: "12".repeat(32),
  };
  const nfHex = "ab".repeat(32);
  let blockFetchCount = 0;
  let sawExtractNullifiers = false;

  await withMockGlobalFetch(
    async (url, init) => {
      const u = String(url);
      if (u === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path?.startsWith("/blocks?")) {
          blockFetchCount++;
          if (body.extract === "nullifiers") sawExtractNullifiers = true;
          await sleep(25);
          const qp = new URL("http://x" + body.path);
          const fromH = Number(qp.searchParams.get("from"));
          const toH = Number(qp.searchParams.get("to"));
          const blocks = [];
          for (let h = fromH; h <= toH; h++) {
            blocks.push({ height: h, nullifiers: h === 5 ? [`0x${nfHex}`] : [] });
          }
          return jsonResp({ from: fromH, to: toH, count: blocks.length, blocks });
        }
      }
      throw new Error(`unexpected fetch: ${u}`);
    },
    async () => {
      // Launch 5 concurrent calls for the same tip -> MUST coalesce into ONE single-flight `/blocks` request!
      const results = await Promise.all([
        syncPublicSpentNullifiers(fortNet, 5),
        syncPublicSpentNullifiers(fortNet, 5),
        syncPublicSpentNullifiers(fortNet, 5),
        syncPublicSpentNullifiers(fortNet, 5),
        syncPublicSpentNullifiers(fortNet, 5),
      ]);
      assert.equal(blockFetchCount, 1, "5 concurrent nullifier syncs must coalesce into 1 HTTP request");
      assert.equal(sawExtractNullifiers, true, "must pass extract: 'nullifiers' to /api/fortitude");
      for (const s of results) {
        assert.equal(s.has(nfHex), true, "compact projected nullifier must be ingested");
      }
    }
  );

  // Use a fresh genesisHash so nullifier cursor starts cleanly at 0 for delta sync checks
  const deltaNet = {
    ...DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet"),
    genesisHash: "34".repeat(32),
  };
  const acct = deriveFortitudeFromMaster32(new Uint8Array(32).fill(7), 0);
  const otherAcct = deriveFortitudeFromMaster32(new Uint8Array(32).fill(9), 0);
  const unrelatedSealed = sealTestNote(otherAcct, 999n, "unrelated-note-0", 0);
  const ownSealed = sealTestNote(acct, 500n, "own-note-1", 1);

  let blocksCallsDuringUnrelated = 0;
  let pricesCalls = 0;
  let fortCallCount = 0;
  let notesCalls = 0;

  await withMockGlobalFetch(
    async (url, init) => {
      const u = String(url);
      if (u === "/api/prices") {
        pricesCalls++;
        return jsonResp({ coins: { "coingecko:ethereum": { price: 3000 } } });
      }
      if (u === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path?.startsWith("/blocks?")) {
          blocksCallsDuringUnrelated++;
          return jsonResp({ from: 1, to: 1, count: 1, blocks: [{ height: 1, nullifiers: [] }] });
        }
        if (body.path === "/call") {
          fortCallCount++;
          return jsonResp({ output_hex: "0x" });
        }
        if (body.path?.startsWith("/notes")) {
          notesCalls++;
          // Return ONLY an unrelated account's note at leaf_index 0
          const qp = new URL("http://x" + body.path);
          const fromIdx = Number(qp.searchParams.get("from") ?? 0);
          const notes = fromIdx === 0 ? [unrelatedSealed.noteRecord] : [];
          return jsonResp({ epoch: 0, from: fromIdx, limit: 200, next_cursor: 1, has_more: false, notes });
        }
      }
      throw new Error(`unexpected fetch: ${u}`);
    },
    async () => {
      const delta = await syncFortitudeWsDelta(deltaNet, acct, {
        noteRootChanged: true,
        nullifierRootChanged: true,
        tipHeight: 150,
      });
      assert.equal(delta.fortChanged, false, "unrelated block must report fortChanged === false");
      assert.equal(delta.notesScanned, 1, "should scan only incremental new notes");
      assert.equal(delta.checkedNullifiers, false, "0-note account must skip /blocks nullifier download");
      assert.equal(blocksCallsDuringUnrelated, 0, "0-note account must issue ZERO /blocks calls");
      assert.equal(pricesCalls, 0, "delta sync must issue ZERO /api/prices calls");
      assert.equal(fortCallCount, 0, "delta sync must issue ZERO contract /call queries");
      assert.equal(notesCalls, 1, "delta sync fetches only incremental /notes once");

      // Verify 60s USD price cache prevents redundant /api/prices fetches
      const p1 = await fetchSpotUsdPrices(["coingecko:ethereum"]);
      const p2 = await fetchSpotUsdPrices(["coingecko:ethereum"]);
      assert.equal(p1["coingecko:ethereum"], 3000);
      assert.equal(p2["coingecko:ethereum"], 3000);
      assert.equal(pricesCalls, 1, "60s cache must coalesce repeat fetchSpotUsdPrices into 1 HTTP request");
    }
  );

  // Now receive a REAL owned note at leaf_index 1 -> fortChanged === true & totalBalance === 500n,
  // then check compact `extract: "nullifiers"` `/blocks`:
  // unrelated nullifier -> fortChanged === false; own nullifier -> fortChanged === true & balance drops to 0n!
  const unrelatedNf = "cd".repeat(32);
  let extractCount = 0;
  await withMockGlobalFetch(
    async (url, init) => {
      assert.equal(String(url), "/api/fortitude");
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.path?.startsWith("/notes")) {
        const qp = new URL("http://x" + body.path);
        const fromIdx = Number(qp.searchParams.get("from") ?? 0);
        assert.equal(fromIdx, 1, "must resume incremental /notes scan right at cursor=1");
        return jsonResp({
          epoch: 0,
          from: 1,
          limit: 200,
          next_cursor: 2,
          has_more: false,
          notes: [ownSealed.noteRecord],
        });
      }
      assert.ok(body.path?.startsWith("/blocks?"), `unexpected path ${body.path}`);
      assert.equal(body.extract, "nullifiers", "must request server-side compact nullifier projection");
      extractCount++;
      const qp = new URL("http://x" + body.path);
      const fromH = Number(qp.searchParams.get("from"));
      const toH = Number(qp.searchParams.get("to"));
      const blocks = [];
      for (let h = fromH; h <= toH; h++) {
        blocks.push({
          height: h,
          nullifiers: h === 2 ? [`0x${unrelatedNf}`] : h === 3 ? [`0x${ownSealed.nullifierHex}`] : [],
        });
      }
      return jsonResp({ from: fromH, to: toH, count: blocks.length, blocks });
    },
    async () => {
      const recv = await syncFortitudeWsDelta(deltaNet, acct, {
        noteRootChanged: true,
        nullifierRootChanged: false,
        tipHeight: 1,
      });
      assert.equal(recv.fortChanged, true, "receiving own note must report fortChanged === true");
      assert.equal(recv.totalBalance, 500n);
      assert.equal(recv.checkedNullifiers, false);

      const d1 = await syncFortitudeWsDelta(deltaNet, acct, {
        noteRootChanged: false,
        nullifierRootChanged: true,
        tipHeight: 2,
      });
      assert.equal(d1.checkedNullifiers, true);
      assert.equal(d1.fortChanged, false, "unrelated spent nullifier must keep fortChanged === false");
      assert.equal(d1.totalBalance, 500n);

      const d2 = await syncFortitudeWsDelta(deltaNet, acct, {
        noteRootChanged: false,
        nullifierRootChanged: true,
        tipHeight: 3,
      });
      assert.equal(d2.checkedNullifiers, true);
      assert.equal(d2.fortChanged, true, "spending own note must report fortChanged === true");
      assert.equal(d2.totalBalance, 0n);
      assert.equal(extractCount, 2);
    }
  );
});
