import assert from "node:assert/strict";
import crypto from "node:crypto";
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

const consoleSanitizer = await import(
  pathToFileURL(path.join(compiledDir, "services/consoleSanitizer.js")).href
);
const shieldedActions = await import(
  pathToFileURL(path.join(compiledDir, "services/shieldedActions.js")).href
);
const l2Prover = await import(pathToFileURL(path.join(compiledDir, "services/l2Prover.js")).href);
const oracleBridge = await import(
  pathToFileURL(path.join(compiledDir, "services/oracleBridge.js")).href
);
const wcMod = await import(pathToFileURL(path.join(compiledDir, "services/walletConnect.js")).href);
const wcCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/wcCrypto.js")).href);
const passkeyCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/passkey.js")).href);
const fortCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href);
const networksMod = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);

const FORT_4314 = networksMod.DEFAULT_NETWORKS.find((n) => n.chainId === 4314);
const FORT_ACCT = fortCrypto.deriveFortitudeFromMaster32(new Uint8Array(32).fill(0x2a));
const CONTRACT_VAULT = libFort.encodeFortAddress(new Uint8Array(32).fill(0x11));
const CONTRACT_POOL = libFort.encodeFortAddress(new Uint8Array(32).fill(0x22));
const DOMAIN_SEP = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("v092-domain-sep"));
const GENESIS_4314 = FORT_4314.genesisHash;

test("WALLET-001 & PRIVACY-001: zero external script tags, strict script-src CSP, external Support link, console sanitizer, and App PII markers", () => {
  // Full WALLET-001 remediation: ZERO third-origin <script src="http..."> tags in index.html
  const indexHtml = fs.readFileSync(path.resolve(__dirname, "../index.html"), "utf8");
  assert.ok(
    !indexHtml.includes("hello.grexie.com/support.js"),
    "support.js must be completely removed from web/index.html"
  );
  assert.ok(
    !/<script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?\/\//i.test(indexHtml),
    "web/index.html must contain ZERO third-origin <script src=\"http...\"> tags"
  );

  // DEFAULT_CSP script-src in src/lib.rs must allow ONLY 'self' and 'wasm-unsafe-eval'
  const libRs = fs.readFileSync(path.resolve(__dirname, "../../src/lib.rs"), "utf8");
  const cspMatch = libRs.match(/pub\(crate\)\s+const\s+DEFAULT_CSP:\s*&str\s*=\s*"([^"]+)"/);
  assert.ok(cspMatch, "DEFAULT_CSP constant must exist in src/lib.rs");
  const scriptSrcMatch = cspMatch[1].match(/script-src\s+([^;]+);/);
  assert.ok(scriptSrcMatch, "DEFAULT_CSP must declare script-src");
  assert.equal(
    scriptSrcMatch[1].trim(),
    "'self' 'wasm-unsafe-eval'",
    "DEFAULT_CSP script-src must contain ONLY 'self' and 'wasm-unsafe-eval'"
  );

  // Plain external Support link replaces support.js widget with zero third-origin JS
  const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
  const onboardingSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/Onboarding.tsx"),
    "utf8"
  );
  const supportLink = '<a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer">Support</a>';
  assert.ok(appSrc.includes(supportLink), "App.tsx must include plain external Support link");
  assert.ok(onboardingSrc.includes(supportLink), "Onboarding.tsx must include plain external Support link");

  // App.tsx: weakPassphraseModal, passConfirmModal, and toast must all have ph-no-capture + data-pii="true"
  const weakIdx = appSrc.indexOf("const weakPassphraseModal");
  const passIdx = appSrc.indexOf("const passConfirmModal");
  const toastIdx = appSrc.indexOf("{toast && (");
  assert.ok(weakIdx > 0 && passIdx > weakIdx && toastIdx > passIdx);
  const weakBlock = appSrc.slice(weakIdx, weakIdx + 350);
  const passBlock = appSrc.slice(passIdx, passIdx + 650);
  const toastBlock = appSrc.slice(toastIdx, toastIdx + 300);
  for (const [label, block] of [
    ["weakPassphraseModal", weakBlock],
    ["passConfirmModal", passBlock],
    ["toast", toastBlock],
  ]) {
    assert.ok(block.includes("ph-no-capture"), `${label} missing ph-no-capture`);
    assert.ok(block.includes('data-pii="true"'), `${label} missing data-pii="true"`);
  }

  // consoleSanitizer wraps ALL console methods (not just 5)
  const captured = [];
  const fakeConsole = {};
  const methods = [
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
    "assert",
    "time",
    "timeLog",
    "timeEnd",
    "count",
    "countReset",
  ];
  for (const m of methods) {
    fakeConsole[m] = (...args) => captured.push([m, ...args]);
  }
  assert.equal(consoleSanitizer.installConsoleSanitizer(fakeConsole), true);

  const mnemonic12 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const mnemonic24 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

  fakeConsole.trace("Seed leak:", mnemonic12, "and 24w:", mnemonic24);
  fakeConsole.table({
    addr: "fort1abcd...efgh",
    shielded: "forts3:AgAA…xyz",
    bal: "1,234.56 FORT",
    usdc: "500.25 USDC",
    usd: "$4,321.99",
    rawBigInt: 1000000000000000000n,
    tokens: "gc_abc123 gma_def456 sh_live_xyz789 act_111111 dep_222222 bun_333333",
  });
  fakeConsole.assert(false, "Assertion failed for fort1qyq99…1234 with", 999999n);
  fakeConsole.groupCollapsed("Account forts3:AgAA...1111 balance 42.5 ETH");

  assert.equal(captured.length, 4);
  const serialized = JSON.stringify(captured);
  for (const secret of [
    "abandon abandon",
    "fort1abcd",
    "forts3:AgAA",
    "1,234.56 FORT",
    "500.25 USDC",
    "$4,321.99",
    "1000000000000000000",
    "999999",
    "gc_abc123",
    "gma_def456",
    "sh_live_xyz789",
    "act_111111",
    "dep_222222",
    "bun_333333",
    "fort1qyq99",
    "42.5 ETH",
  ]) {
    assert.ok(!serialized.includes(secret), `consoleSanitizer leaked '${secret}' in ${serialized}`);
  }
  // assert preserved boolean false as first argument
  assert.equal(captured[2][0], "assert");
  assert.equal(captured[2][1], false);
});

test("WALLET-002: patchCalldataWithSlots, executeResumableVaultRedeemClaim & savedClaims bind strictly to sessionTopic (blocking peer.url spoofing)", async () => {
  const prevFetch = globalThis.fetch;
  const queriedClaimCommitments = [];
  globalThis.fetch = async (_url, init) => {
    const reqBody = JSON.parse(String(init?.body ?? "{}"));
    if (reqBody.path === "/call") {
      const dataHex = String(reqBody.body?.data_hex ?? "").toLowerCase();
      const domSel = libFort.bytesToHex(libFort.fip4Selector("domainSeparator()"));
      if (dataHex === domSel) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ output_hex: libFort.bytesToHex(DOMAIN_SEP) }),
        };
      }
      const claimAmtSel = libFort.bytesToHex(libFort.fip4Selector("claimAmount(tag32,bytes32)"));
      if (dataHex.startsWith(claimAmtSel)) {
        const ccHex = dataHex.slice(8 + 64, 8 + 128);
        queriedClaimCommitments.push(ccHex);
        // Only recognize Session A's claim commitment as funded; any other topic sees 0 owed!
        const matchesA = queriedClaimCommitments.length === 1 || ccHex === expectedCommitmentA;
        const amtBytes = new Uint8Array(16);
        if (matchesA) amtBytes[0] = 0; // force clean fast-fail after recording commitment query
        return {
          ok: true,
          status: 200,
          json: async () => ({ output_hex: libFort.bytesToHex(amtBytes) }),
        };
      }
      const claimAssetSel = libFort.bytesToHex(libFort.fip4Selector("claimAsset(tag32,bytes32)"));
      if (dataHex.startsWith(claimAssetSel)) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ output_hex: "00".repeat(32) }),
        };
      }
    }
    if (reqBody.path === "/notes" || reqBody.path?.startsWith("/notes")) {
      return { ok: true, status: 200, json: async () => ({ notes: [], active_epoch: 0 }) };
    }
    if (reqBody.path === "/finality/latest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          chain_id: 4314,
          genesis_hash: GENESIS_4314,
          roots: { note_root: "00".repeat(32) },
        }),
      };
    }
    return { ok: true, status: 200, json: async () => ({}) };
  };

  let expectedCommitmentA = "";
  try {
    const rawPayload = new Uint8Array(4 + 32);
    const spoofedOrigin = "https://fortswap.grexie.com";

    // Session A patches claim slot for ("swap-out-1", spoofedOrigin, sessionTopic="topic_session_A")
    const patchedA = await shieldedActions.patchCalldataWithSlots({
      network: FORT_4314,
      account: FORT_ACCT,
      accountId: "acc_0",
      rawPayload,
      origin: spoofedOrigin,
      sessionTopic: "topic_session_A",
      genesisHash: GENESIS_4314,
      defaultFromContract: CONTRACT_POOL,
      derivedSlots: [
        {
          byte_offset: 4,
          claim: {
            contract_address: CONTRACT_VAULT,
            claim_label: "swap-out-1",
          },
        },
      ],
    });
    assert.equal(patchedA.savedClaimsToPersist.length, 1);
    const claimA = patchedA.savedClaimsToPersist[0];
    expectedCommitmentA = claimA.claimCommitmentHex;
    assert.equal(claimA.sessionTopic, "topic_session_A");
    assert.equal(claimA.genesisHash, GENESIS_4314);

    // Must match fort_getClaimCommitment computed with the same sessionTopic
    const fromGetClaimA = await l2Prover.computeWalletClaimCommitment({
      network: FORT_4314,
      account: FORT_ACCT,
      contractAddress: CONTRACT_VAULT,
      claimLabel: "swap-out-1",
      origin: spoofedOrigin,
      sessionTopic: "topic_session_A",
    });
    assert.equal(fromGetClaimA.claimCommitmentHex, claimA.claimCommitmentHex);
    assert.equal(fromGetClaimA.claimNonceHex, claimA.claimNonceHex);

    // Attacker Session B spoofs the EXACT same peer.url (`origin: "https://fortswap.grexie.com"`),
    // same contract, same chainId, same claim_label, AND even tries supplying Session A's claim_nonce_hex!
    const patchedB = await shieldedActions.patchCalldataWithSlots({
      network: FORT_4314,
      account: FORT_ACCT,
      accountId: "acc_0",
      rawPayload,
      origin: spoofedOrigin,
      sessionTopic: "topic_session_B_attacker",
      genesisHash: GENESIS_4314,
      defaultFromContract: CONTRACT_POOL,
      derivedSlots: [
        {
          byte_offset: 4,
          claim: {
            contract_address: CONTRACT_VAULT,
            claim_label: "swap-out-1",
            claim_nonce_hex: claimA.claimNonceHex,
          },
        },
      ],
    });
    const claimB = patchedB.savedClaimsToPersist[0];
    assert.equal(claimB.sessionTopic, "topic_session_B_attacker");
    assert.notEqual(
      claimB.claimCommitmentHex,
      claimA.claimCommitmentHex,
      "Session B spoofing peer.url MUST NOT derive or patch Session A's claim commitment!"
    );
    assert.notDeepEqual(
      patchedB.payload.slice(4, 36),
      patchedA.payload.slice(4, 36),
      "Patched calldata bytes MUST differ across sessionTopics even with spoofed peer.url"
    );

    // Strict 5-tuple lookup (contract, chainId, genesisHash, sessionTopic, claimCommitment)
    const savedList = [claimA, claimB];
    assert.equal(
      shieldedActions.findSavedClaimStrict(savedList, {
        contractAddress: CONTRACT_VAULT,
        chainId: 4314,
        genesisHash: GENESIS_4314,
        sessionTopic: "topic_session_A",
        claimCommitmentHex: claimA.claimCommitmentHex,
      })?.id,
      claimA.id
    );
    // Wrong sessionTopic cannot look up Session A's saved claim!
    assert.equal(
      shieldedActions.findSavedClaimStrict(savedList, {
        contractAddress: CONTRACT_VAULT,
        chainId: 4314,
        genesisHash: GENESIS_4314,
        sessionTopic: "topic_session_B_attacker",
        claimCommitmentHex: claimA.claimCommitmentHex,
      }),
      undefined
    );
    // Wrong genesisHash cannot look up Session A's saved claim!
    assert.equal(
      shieldedActions.findSavedClaimStrict(savedList, {
        contractAddress: CONTRACT_VAULT,
        chainId: 4314,
        genesisHash: "ff".repeat(32),
        sessionTopic: "topic_session_A",
        claimCommitmentHex: claimA.claimCommitmentHex,
      }),
      undefined
    );

    // Verify buildVaultClaimToNoteEnvelope (invoked by executeResumableVaultRedeemClaim) computes
    // Session A's exact claimCommitment ONLY when given matching sessionTopic="topic_session_A"!
    const fortVault = await import(
      pathToFileURL(path.join(compiledDir, "services/fortswapVault.js")).href
    );
    queriedClaimCommitments.length = 0;
    await assert.rejects(
      () =>
        fortVault.buildVaultClaimToNoteEnvelope({
          network: FORT_4314,
          account: FORT_ACCT,
          vaultAddress: CONTRACT_VAULT,
          fromPool: CONTRACT_POOL,
          claimLabel: claimA.scopedLabel,
          sessionTopic: claimA.sessionTopic,
          allowInternalPreScoped: true,
          claimNonceHex: claimA.claimNonceHex,
          l1Spends: [],
          l1AnchorRoot: new Uint8Array(32),
          chainId: 4314,
          genesisHash: GENESIS_4314,
        }),
      /has 0 owed on-chain/
    );
    assert.equal(
      queriedClaimCommitments[0],
      claimA.claimCommitmentHex,
      "Matching sessionTopic MUST derive and query the exact on-chain claimCommitment of Session A"
    );

    // Calling with wrong sessionTopic (Session B spoofing peer.url) queries a DIFFERENT commitment (cannot access Session A's claim!)
    queriedClaimCommitments.length = 0;
    await assert.rejects(
      () =>
        fortVault.buildVaultClaimToNoteEnvelope({
          network: FORT_4314,
          account: FORT_ACCT,
          vaultAddress: CONTRACT_VAULT,
          fromPool: CONTRACT_POOL,
          claimLabel: "swap-out-1",
          origin: spoofedOrigin,
          sessionTopic: "topic_session_B_attacker",
          claimNonceHex: claimA.claimNonceHex,
          l1Spends: [],
          l1AnchorRoot: new Uint8Array(32),
          chainId: 4314,
          genesisHash: GENESIS_4314,
        }),
      /has 0 owed on-chain/
    );
    assert.notEqual(
      queriedClaimCommitments[0],
      claimA.claimCommitmentHex,
      "Spoofed session B MUST NOT derive Session A's claimCommitment during redemption"
    );

    // Static check: App.tsx propagates sessionTopic in ALL claim/slot/redeem paths
    const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
    assert.ok(appSrc.includes("sessionTopic: claim.sessionTopic"), "handleRedeemSavedClaimInWallet must pass claim.sessionTopic");
    assert.ok(appSrc.includes("sessionTopic: exitEntry.sessionTopic"), "handleResumePendingExitInWallet must pass exitEntry.sessionTopic");
    const patchCalls = appSrc.match(/patchCalldataWithSlots\(\{[\s\S]*?\}\);/g) ?? [];
    assert.ok(patchCalls.length >= 2, "expected >=2 patchCalldataWithSlots calls in App.tsx");
    for (const block of patchCalls) {
      assert.ok(block.includes("sessionTopic: req.sessionTopic"), "every WC patchCalldataWithSlots call must pass req.sessionTopic");
    }
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("WALLET-004 (client): SelfHealingRelaySocket handles truncated backlog resync & chunks >16 topic subscribes", () => {
  class FakeWs {
    readyState = 0;
    onopen = null;
    onmessage = null;
    onerror = null;
    onclose = null;
    sent = [];
    send(d) {
      this.sent.push(JSON.parse(d));
    }
    close() {
      this.readyState = 3;
    }
    open() {
      this.readyState = 1;
      this.onopen?.({});
    }
    recv(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
  }

  let sock;
  const relay = new wcMod.SelfHealingRelaySocket({
    relayOrigin: "https://honeypot.grexie.com",
    heartbeatMs: 60_000,
    watchdogMs: 5_000,
    eventTargetWindow: null,
    eventTargetDocument: null,
    webSocketFactory: () => {
      sock = new FakeWs();
      return sock;
    },
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({}) }),
  });

  try {
    const received = [];
    const truncEvents = [];
    relay.onMessage = (env) => received.push(env);
    relay.onBacklogTruncated = (info) => truncEvents.push(info);

    const auth = "a".repeat(64);
    // Subscribe to 20 topics before open -> on open, must chunk into <= 16 per subscribe frame!
    for (let i = 0; i < 20; i++) {
      relay.subscribe(`topic_${String(i).padStart(2, "0")}`, auth);
    }
    sock.open();
    assert.equal(sock.sent.length, 2, "20 topics must be chunked into 2 subscribe frames of <=16");
    assert.equal(sock.sent[0].topics.length, 16);
    assert.equal(sock.sent[1].topics.length, 4);

    // Server signals truncated: true + resyncRequired: true with partial batch for topic_00
    sock.recv({
      type: "subscribed",
      topics: ["topic_00"],
      truncated: true,
      resyncRequired: true,
      truncatedTopics: ["topic_00"],
      messages: [
        { id: "m1", topic: "topic_00", sender: "p", ciphertext: "C1", ts: Date.now(), sk: "0001#m1" },
      ],
    });
    assert.equal(received.length, 1);
    assert.equal(truncEvents.length, 1);
    assert.equal(truncEvents[0].resyncing, true);
    assert.deepEqual(truncEvents[0].topics, ["topic_00"]);

    // Must have automatically sent a follow-up subscribe frame with afterSk = "0001#m1"!
    assert.equal(sock.sent.length, 3);
    assert.deepEqual(sock.sent[2], {
      type: "subscribe",
      topics: [{ topic: "topic_00", auth, afterSk: "0001#m1" }],
    });

    // If server returns truncated: true with ZERO new messages (no cursor progress), must NOT loop!
    sock.recv({
      type: "subscribed",
      topics: ["topic_00"],
      truncated: true,
      resyncRequired: true,
      truncatedTopics: ["topic_00"],
      messages: [],
    });
    assert.equal(truncEvents.length, 2);
    assert.equal(truncEvents[1].resyncing, false);
    assert.equal(sock.sent.length, 3, "must not infinite-loop when cursor did not advance");
  } finally {
    relay.close();
  }
});

test("INTERCHAIN-001: OracleBridge chain/genesis verification, account-bound sessions, and FRC-20/risky-selector clear-signing", () => {
  // 1. Chain/genesis cross-check before write_call
  assert.equal(
    oracleBridge.verifyOracleBridgeChainIdentity({
      requestedChainId: 4314,
      pinnedGenesisHash: GENESIS_4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
      liveFinality: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    true
  );
  // Fail closed on empty genesisHash (even when pinnedGenesisHash is absent!)
  assert.equal(
    oracleBridge.verifyOracleBridgeChainIdentity({
      requestedChainId: 4314,
      pinnedGenesisHash: undefined,
      liveStatus: { chain_id: 4314, genesis_hash: "" },
      liveFinality: { chain_id: 4314, genesis_hash: "" },
    }).ok,
    false
  );
  // Fail closed on status.chain_id !== finality.chain_id
  assert.equal(
    oracleBridge.verifyOracleBridgeChainIdentity({
      requestedChainId: 4314,
      pinnedGenesisHash: GENESIS_4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
      liveFinality: { chain_id: 4134, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );
  // Fail closed when finality.chain_id is missing
  assert.equal(
    oracleBridge.verifyOracleBridgeChainIdentity({
      requestedChainId: 4314,
      pinnedGenesisHash: GENESIS_4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
      liveFinality: { genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );
  // Fail closed on status.chain_id !== requestedChainId
  assert.equal(
    oracleBridge.verifyOracleBridgeChainIdentity({
      requestedChainId: 4314,
      pinnedGenesisHash: GENESIS_4314,
      liveStatus: { chain_id: 9999, genesis_hash: GENESIS_4314 },
      liveFinality: { chain_id: 9999, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );

  // 2. Account-bound view/write session validation & auto-clear in OracleBridgePanel.tsx
  assert.equal(
    oracleBridge.isBridgeSessionValidForAccount(
      { accountId: "acct_1", sessionId: "view_abc", expiresAtMs: Date.now() + 60_000 },
      "view_abc",
      "acct_1"
    ),
    true
  );
  assert.equal(
    oracleBridge.isBridgeSessionValidForAccount(
      { accountId: "acct_1", sessionId: "view_abc", expiresAtMs: Date.now() + 60_000 },
      "view_abc",
      "acct_2"
    ),
    false,
    "session bound to acct_1 MUST be rejected after switching to acct_2"
  );
  const panelSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/OracleBridgePanel.tsx"),
    "utf8"
  );
  assert.ok(panelSrc.includes("verifyOracleBridgeChainIdentity"), "OracleBridgePanel must call verifyOracleBridgeChainIdentity");
  assert.ok(panelSrc.includes("isBridgeSessionValidForAccount"), "OracleBridgePanel must check account binding");
  assert.ok(panelSrc.includes("setViewSession(null)") && panelSrc.includes("setWriteSession(null)"));

  // 3. Route OracleBridge write calldata through decodeFrc20Calldata (MAX_UINT256 & risky selectors)
  const approveSig = "approve(tag32,uint256)";
  const approveSel = libFort.bytesToHex(libFort.fip4Selector(approveSig));
  const spenderTag = "ab".repeat(32);
  const maxU256Le = "ff".repeat(32);
  const unlimitedCall = oracleBridge.assembleAndValidateWriteCall({
    writeSessionId: "write_1",
    contractAddress: CONTRACT_VAULT,
    methodSignature: approveSig,
    selectorHex: approveSel,
    calldataHex: spenderTag + maxU256Le,
  });
  assert.equal(unlimitedCall.decodedFrc20?.action, "FRC-20 approve()");
  assert.equal(unlimitedCall.decodedFrc20?.isUnlimited, true);
  assert.equal(unlimitedCall.isHighRisk, true);
  assert.ok(unlimitedCall.riskWarnings.some((w) => /Unlimited|MAX_UINT256/i.test(w)));

  // Trailing-byte evasion on FRC-20 transfer flagged as high risk
  const transferSig = "transfer(tag32,uint256)";
  const transferSel = libFort.bytesToHex(libFort.fip4Selector(transferSig));
  const paddedTransfer = oracleBridge.assembleAndValidateWriteCall({
    writeSessionId: "write_1",
    contractAddress: CONTRACT_VAULT,
    methodSignature: transferSig,
    selectorHex: transferSel,
    calldataHex: spenderTag + "01" + "00".repeat(31) + "de",
  });
  assert.equal(paddedTransfer.decodedFrc20?.trailingBytes, 1);
  assert.equal(paddedTransfer.isHighRisk, true);
  assert.ok(paddedTransfer.riskWarnings.some((w) => /trailing byte/i.test(w)));

  // Risky privileged selector flagged as high risk
  const ownSig = "transferOwnership(tag32)";
  const ownSel = libFort.bytesToHex(libFort.fip4Selector(ownSig));
  const ownCall = oracleBridge.assembleAndValidateWriteCall({
    writeSessionId: "write_1",
    contractAddress: CONTRACT_VAULT,
    methodSignature: ownSig,
    selectorHex: ownSel,
    calldataHex: spenderTag,
  });
  assert.equal(ownCall.isHighRisk, true);
  assert.ok(ownCall.riskWarnings.some((w) => /Privileged|risky selector/i.test(w)));
});

test("WALLET-006: Resumed passphrase session cleanly prompts passphrase re-verification and persistPayload re-authenticates instead of dropping writes", async () => {
  // Resumed passphrase session (credentialId absent, passphrase undefined in memory, passphraseScheme present)
  // MUST invoke requestPassphraseReauth cleanly instead of throwing!
  let prompted = null;
  await passkeyCrypto.authorizeDestructiveActionWithSession({
    actionLabel: "Redeem claim",
    session: {
      vaultId: "hp_pp_resumed",
      authHash: "aa".repeat(32),
      passphraseScheme: "passphrase-argon2id-hkdf-aes256gcm",
    },
    requestPassphraseReauth: async (label) => {
      prompted = label;
    },
  });
  assert.equal(prompted, "Redeem claim");

  // Still fails closed when NO passkey and NO passphrase binding exists
  await assert.rejects(
    () =>
      passkeyCrypto.authorizeDestructiveActionWithSession({
        actionLabel: "Delete vault",
        session: {},
        requestPassphraseReauth: async () => {},
      }),
    /without a bound passkey or vault passphrase/i
  );

  // App.tsx persistPayload re-authenticates via ensureVaultEncryptionKey when !active.prfSecret && !active.passphrase
  const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
  assert.ok(appSrc.includes("ensureVaultEncryptionKey("), "persistPayload must prompt re-auth instead of silently dropping writes");
});

test("WALLET-007 & FOUNDRY-004: ML-KEM-1024 badge, unused deriveSessionKeyHex removed, and CI pins fort_zk.wasm SHA-256", () => {
  // WALLET-007
  const wcModalSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/WalletConnectModal.tsx"),
    "utf8"
  );
  assert.ok(wcModalSrc.includes("PQ X25519+ML-KEM-1024"));
  assert.ok(!wcModalSrc.includes("ML-KEM-768"), "WalletConnectModal must not show stale ML-KEM-768 badge");
  assert.equal("deriveSessionKeyHex" in wcCrypto, false, "unused classical deriveSessionKeyHex must be removed");

  // FOUNDRY-004
  const wasmBytes = fs.readFileSync(path.resolve(__dirname, "../public/fort_zk.wasm"));
  const actualSha = crypto.createHash("sha256").update(wasmBytes).digest("hex");
  const ciYml = fs.readFileSync(path.resolve(__dirname, "../../.github/workflows/ci.yml"), "utf8");
  assert.ok(ciYml.includes("sha256sum web/public/fort_zk.wasm"), "CI must verify web/public/fort_zk.wasm SHA-256");
  assert.ok(ciYml.includes("sha256sum web/dist/fort_zk.wasm"), "CI must verify web/dist/fort_zk.wasm SHA-256");
  assert.ok(ciYml.includes(actualSha), `CI must pin current fort_zk.wasm SHA-256 (${actualSha})`);
});

test("WALLET-005: Hybrid X25519+ML-KEM-1024 hkdf-v4 derives strictly separated enc, topic, and auth keys matching across wallet & dApp", async () => {
  const walletKp = wcCrypto.generateX25519Keypair();
  const dappKp = wcCrypto.generateX25519Keypair();
  const dappKem = wcCrypto.generateMlKem1024Keypair();
  const meta = { pairingTopic: "aa".repeat(32), proposalId: "prop_wallet005", keySep: "hkdf-v4" };

  const asWallet = await wcCrypto.deriveHybridSessionKeyAsWallet(
    walletKp.privateKeyHex,
    dappKp.publicKeyHex,
    dappKem.publicKeyHex,
    meta
  );
  const asDapp = await wcCrypto.deriveHybridSessionKeyAsDapp(
    dappKp.privateKeyHex,
    walletKp.publicKeyHex,
    dappKem.secretKeyHex,
    asWallet.mlKemCiphertextHex,
    dappKem.publicKeyHex,
    meta
  );

  assert.equal(asWallet.e2eKeySep, "hkdf-v4");
  assert.equal(asDapp.e2eKeySep, "hkdf-v4");
  assert.equal(asWallet.sessionKeyHex, asDapp.sessionKeyHex);
  assert.equal(asWallet.sessionTopic, asDapp.sessionTopic);
  assert.equal(asWallet.sessionAuthHex, asDapp.sessionAuthHex);
  assert.equal(asWallet.safetyCode, asDapp.safetyCode);
  assert.notEqual(asWallet.sessionKeyHex, asWallet.sessionTopic);
  assert.notEqual(asWallet.sessionKeyHex, asWallet.sessionAuthHex);
  assert.notEqual(asWallet.sessionTopic, asWallet.sessionAuthHex);
  // Topic must NOT be raw SHA-256(encKey) and auth must NOT derive from encKey
  assert.notEqual(asWallet.sessionTopic, wcCrypto.deriveTopicFromKeyHex(asWallet.sessionKeyHex));
  assert.notEqual(asWallet.sessionAuthHex, await wcCrypto.deriveRelayAuthHex(asWallet.sessionKeyHex));
});
