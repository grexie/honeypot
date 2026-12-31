import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const wcMod = await import(pathToFileURL(path.join(compiledDir, "services/walletConnect.js")).href);
const fortWsMod = await import(pathToFileURL(path.join(compiledDir, "services/fortitudeWs.js")).href);

const { SelfHealingRelaySocket, HoneypotWcWalletEngine, HoneypotWcDappClient } = wcMod;
const { SelfHealingFortitudeWs, resolveFortitudeWsUrl } = fortWsMod;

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

  relay.close();
});

test("SelfHealingRelaySocket heals silently dead sockets via watchdog, online, and visibilitychange", async () => {
  const sockets = [];
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: "hidden" });

  const relay = new SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 40,
    watchdogMs: 35,
    baseBackoffMs: 5000, // huge backoff so we prove online/visibilitychange bypass it immediately!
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

  const topic = "c".repeat(64);
  const auth = "d".repeat(64);
  relay.subscribe(topic, auth);
  assert.equal(sockets.length, 1);
  sockets[0].triggerOpen();

  // Wait for heartbeat ping + watchdog timeout with NO pong -> must force-close & open socket #2!
  await sleep(110);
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

  relay.close();
});

test("HoneypotWcWalletEngine + HoneypotWcDappClient complete PQ-008 handshake & RPC request with ZERO /api/wc/poll calls", async () => {
  // Minimal in-memory authenticated topic-scoped WS relay broker matching src/lib.rs semantics
  const topicAuth = new Map();
  const topicSubs = new Map(); // topic -> Set<ws>
  const topicMessages = new Map(); // topic -> Array<env>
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
      // Mirror HTTP POST /api/wc/publish -> solid-ws.internal live fanout!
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

    // Wait until dApp emits URI & publishes proposal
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

    // Send E2E request purely over WebSocket push!
    const sig = await dapp.request("fortitude:4314", "fort_signMessage", ["hello-ws"], 5_000);
    assert.equal(sig, "signed:fort_signMessage:hello-ws");
    assert.equal(pollHits, 0, "MUST execute ZERO /api/wc/poll calls end-to-end");

    await wallet.disconnectSession(walletSession.sessionTopic);
  } finally {
    wallet.stop();
    dapp.destroy();
  }
});

test("SelfHealingFortitudeWs validates RPC URLs, refreshes ONLY on note_root/nullifier_root changes, and self-heals", async () => {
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
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: "hidden" });

  const fortWs = new SelfHealingFortitudeWs({
    rpcUrl: "https://rpc.testnet-maranaia.fortitude.grexie.com",
    expectedChainId: 4314,
    watchdogMs: 50,
    baseBackoffMs: 5000,
    maxBackoffMs: 20_000,
    jitterFn: () => 0,
    eventTargetWindow: win,
    eventTargetDocument: doc,
    webSocketFactory: (url) => {
      const ws = new MockWebSocket(url);
      sockets.push(ws);
      return ws;
    },
    onStateRootsChanged: (ev) => rootChanges.push(ev),
  });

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

  // Block changing note_root -> triggers onStateRootsChanged!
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
  assert.equal(rootChanges[0].height, 102);

  // Silence > watchdogMs (50ms) -> auto-heals by closing socket #1 and opening socket #2!
  await sleep(80);
  assert.equal(sockets[0].readyState, 3);
  assert.equal(sockets.length, 2);

  // Reconnect head showing a nullifier_root change that occurred during downtime -> triggers refresh!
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
  assert.equal(rootChanges[1].nullifier_root, "nf2");

  // Drop socket -> online heals immediately bypassing 5000ms backoff!
  sockets[1].triggerClose(1006);
  win.dispatchEvent(new Event("online"));
  assert.equal(sockets.length, 3);

  // Drop socket -> visibilitychange(visible) heals immediately!
  sockets[2].triggerClose(1006);
  doc.visibilityState = "visible";
  doc.dispatchEvent(new Event("visibilitychange"));
  assert.equal(sockets.length, 4);

  fortWs.close();
});
