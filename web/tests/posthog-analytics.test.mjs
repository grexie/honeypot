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

const analytics = await import(pathToFileURL(path.join(compiledDir, "services/analytics.js")).href);
const consoleSanitizer = await import(
  pathToFileURL(path.join(compiledDir, "services/consoleSanitizer.js")).href
);

test("PostHog Web Analytics config resolves meta tags + Vite env with zero hardcoded tokens & clean no-op when unset", () => {
  assert.equal(analytics.resolvePosthogConfig({}, null), null);
  assert.equal(analytics.resolvePosthogConfig({ VITE_POSTHOG_PROJECT_TOKEN: "phc_test_1234567890" }, null), null);
  assert.equal(analytics.resolvePosthogConfig({ VITE_POSTHOG_HOST: "https://p.grexie.com" }, null), null);

  const mockDoc = {
    querySelector(sel) {
      if (sel === 'meta[name="posthog-token"]') return { getAttribute: () => "phc_runtime_token_1234567890" };
      if (sel === 'meta[name="posthog-host"]') return { getAttribute: () => "https://p.grexie.com/" };
      if (sel === 'meta[name="posthog-ui-host"]') return { getAttribute: () => "https://us.posthog.com/" };
      return null;
    },
  };
  const resolved = analytics.resolvePosthogConfig({}, mockDoc);
  assert.deepEqual(resolved, {
    token: "phc_runtime_token_1234567890",
    host: "https://p.grexie.com",
    uiHost: "https://us.posthog.com",
  });

  // Verify static privacy guarantees in analytics.ts and main.tsx
  const src = fs.readFileSync(path.resolve(__dirname, "../src/services/analytics.ts"), "utf8");
  const mainSrc = fs.readFileSync(path.resolve(__dirname, "../src/main.tsx"), "utf8");
  assert.ok(mainSrc.includes("initPosthogAnalytics()"));
  assert.ok(src.includes('defaults: "2026-08-30"'));
  assert.ok(src.includes("disable_session_recording: true"));
  assert.ok(src.includes("disable_external_dependency_loading: true"));
  assert.ok(src.includes("autocapture: false"));
  assert.ok(src.includes("enable_recording_console_log: false"));
  assert.ok(src.includes("disable_surveys: true"));
  assert.ok(src.includes('person_profiles: "identified_only"'));
  assert.ok(src.includes("mask_all_text: true"));
  assert.ok(src.includes("mask_all_element_attributes: true"));
  assert.ok(src.includes("mask_personal_data_properties: true"));
  assert.ok(!src.includes("posthog.identify("), "NEVER call posthog.identify");
  assert.ok(!/phc_[A-Za-z0-9]{10,}/.test(src), "NEVER hardcode real PostHog tokens in analytics.ts");
  assert.ok(!src.includes("p.grexie.com") && !src.includes("us.i.posthog.com"), "NEVER hardcode PostHog hosts in analytics.ts");
});

test("PostHog before_send strips #hash fragments, filters query allowlist, redacts routes/addresses/tokens, and scrubs elements", () => {
  // Hash + disallowed query params stripped; allowlisted params preserved
  const cleanUrl = analytics.sanitizeAnalyticsUrl(
    "https://honeypot.grexie.com/action/act_abc123456789?utm_source=fortscan&network=4314&token=secret_tok&vault_id=hp_v1#wc=wc:topic123@2?symKey=deadbeef"
  );
  assert.equal(
    cleanUrl,
    "https://honeypot.grexie.com/action/[redacted]?utm_source=fortscan&network=4314"
  );

  // Dynamic address & hash path segments redacted
  assert.equal(
    analytics.sanitizeAnalyticsUrl(
      "https://honeypot.grexie.com/send/fort1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq?tab=shielded&cb=secret123"
    ),
    "https://honeypot.grexie.com/send/[redacted]?tab=shielded"
  );
  assert.equal(
    analytics.sanitizeAnalyticsUrl(
      "https://honeypot.grexie.com/tx/0x1234567890abcdef1234567890abcdef12345678"
    ),
    "https://honeypot.grexie.com/tx/[redacted]"
  );

  const sanitized = analytics.sanitizeAnalyticsEvent({
    event: "$pageview",
    uuid: "evt_1",
    properties: {
      $current_url:
        "https://honeypot.grexie.com/deploy/dep_9876543210?ref=x&code=oauth123#cb=deadbeef",
      $pathname: "/approve/0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
      $referrer:
        "https://fortscan.grexie.com/?signature=abc&utm_medium=link#secret=123",
      $initial_referrer: "https://evil.example/?token=tok#frag",
      $prev_pageview_pathname: "/send/forts3:AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      custom_note:
        "Sent from alice@example.com IP 192.168.1.10 with Bearer my_secret_jwt_tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig and phc_abcdef1234567890abcdef12345",
      mnemonic: "abandon abandon abandon",
      $elements_chain: "button:text=Send 10 FORT",
      $elements: [
        {
          tag_name: "button",
          nth_child: 1,
          $el_text: "Send 10 FORT to fort1...",
          attr__data_addr: "0x1234",
          classes: ["hp-btn"],
        },
      ],
    },
  });

  const props = sanitized?.properties ?? {};
  assert.equal(props.$current_url, "https://honeypot.grexie.com/deploy/[redacted]?ref=x");
  assert.equal(props.$pathname, "/approve/[redacted]");
  assert.equal(props.$referrer, "https://fortscan.grexie.com/?utm_medium=link");
  assert.equal(props.$initial_referrer, "https://evil.example/");
  assert.equal(props.$prev_pageview_pathname, "/send/[redacted]");
  assert.ok(!props.custom_note.includes("alice@example.com"));
  assert.ok(!props.custom_note.includes("192.168.1.10"));
  assert.ok(!props.custom_note.includes("my_secret_jwt_tok"));
  assert.ok(!props.custom_note.includes("eyJhbGci"));
  assert.ok(!props.custom_note.includes("phc_abcdef"));
  assert.equal(props.mnemonic, "[redacted]");
  assert.equal(props.$elements_chain, undefined);
  assert.deepEqual(props.$elements, [{ tag_name: "button", nth_child: 1, classes: ["hp-btn"] }]);
});

test("WALLET-001 / PRIVACY-001: PostHog permanently disables session replay, external loading, autocapture, and __grexieSupportReplay", () => {
  const opts = analytics.buildPosthogInitOptions({
    token: "phc_test_1234567890abcdef",
    host: "https://p.grexie.com",
    uiHost: "https://us.posthog.com",
  });
  assert.equal(opts.disable_session_recording, true);
  assert.equal(opts.disable_external_dependency_loading, true);
  assert.equal(opts.autocapture, false);
  assert.equal(opts.enable_recording_console_log, false);
  assert.equal(opts.disable_surveys, true);
  assert.equal(opts.person_profiles, "identified_only");
  assert.equal(opts.mask_all_text, true);
  assert.equal(opts.mask_all_element_attributes, true);
  assert.equal(opts.mask_personal_data_properties, true);
  assert.deepEqual(opts.capture_performance, { web_vitals: true });

  const sr = opts.session_recording;
  assert.ok(sr);
  assert.equal(sr.maskAllInputs, true);
  assert.equal(sr.maskTextSelector, "*");
  assert.equal(sr.recordConsoleLogs, false);
  assert.equal(sr.recordHeaders, false);
  assert.equal(sr.recordBody, false);
  assert.equal(sr.recordCrossOriginIframes, false);
  assert.ok(sr.blockSelector.includes(".ph-no-capture"));
  assert.ok(sr.blockSelector.includes("[data-pii]"));
  assert.ok(sr.blockSelector.includes('input[type="file"]'));
  assert.ok(sr.blockSelector.includes("[data-qr]"));

  const netSanitized = sr.maskCapturedNetworkRequestFn({
    name: "https://honeypot.grexie.com/action/act_abc123456789?token=secret#wc=wc:123@2",
    isInitial: true,
    requestHeaders: { authorization: "Bearer secret" },
    responseHeaders: { "set-cookie": "a=b" },
    requestBody: '{"mnemonic":"abc"}',
    responseBody: '{"spend_sk":"0xdeadbeef"}',
  });
  assert.equal(netSanitized?.name, "https://honeypot.grexie.com/action/[redacted]");
  assert.equal(netSanitized?.requestHeaders, undefined);
  assert.equal(netSanitized?.responseHeaders, undefined);
  assert.equal(netSanitized?.requestBody, null);
  assert.equal(netSanitized?.responseBody, null);

  assert.equal(
    sr.maskTextFn("Transfer to forts3:AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA blocked"),
    "Transfer to [redacted] blocked"
  );
  assert.equal(sr.maskAttributeFn("data-address", "fort1abcdef"), "[redacted]");
  assert.equal(
    sr.maskAttributeFn("href", "https://honeypot.grexie.com/send/fort1qqqqqqqqqqqqqqqqqqqqqq#cb=sec"),
    "https://honeypot.grexie.com/send/[redacted]"
  );

  // WALLET-001: installSupportReplayBridge MUST NOT expose window.__grexieSupportReplay
  const fakeWin = { __grexieSupportReplay: { stale: true } };
  const disabledBridge = analytics.installSupportReplayBridge(fakeWin, () => true, {});
  assert.equal("__grexieSupportReplay" in fakeWin, false, "__grexieSupportReplay must be removed from window");
  assert.ok(Object.isFrozen(disabledBridge));
  assert.deepEqual(disabledBridge.optInSessionReplay(), {
    supported: false,
    active: false,
    sessionId: null,
    replayUrl: null,
  });
  assert.equal(disabledBridge.isSessionReplayActive(), false);
  assert.equal(disabledBridge.getSessionId(), null);
  assert.equal(disabledBridge.getReplayUrl(), null);

  // Even with a mock PostHog client, optInSessionReplay MUST NEVER call startSessionRecording or enable console recording!
  let startCalled = false;
  let consoleRecordingEnabled = false;
  const mockClient = {
    set_config(cfg) {
      if (cfg?.enable_recording_console_log) consoleRecordingEnabled = true;
    },
    startSessionRecording() {
      startCalled = true;
    },
    stopSessionRecording() {},
    sessionRecordingStarted() {
      return startCalled;
    },
    get_session_id() {
      return "ses_replay_123";
    },
    get_session_replay_url() {
      return "https://us.posthog.com/project/1/replay/ses_replay_123";
    },
  };
  const strictBridge = analytics.createSupportReplayBridge(() => true, mockClient);
  assert.ok(Object.isFrozen(strictBridge));
  const res = strictBridge.optInSessionReplay();
  assert.equal(startCalled, false, "startSessionRecording must NEVER be invoked on wallet origin");
  assert.equal(consoleRecordingEnabled, false, "enable_recording_console_log must NEVER be enabled");
  assert.deepEqual(res, {
    supported: false,
    active: false,
    sessionId: null,
    replayUrl: null,
  });
  assert.equal(strictBridge.isSessionReplayActive(), false);
  assert.equal(strictBridge.getSessionId(), null);
  assert.equal(strictBridge.getReplayUrl(), null);
});

test("Early-boot console sanitizer scrubs secrets/PII in logs & Errors while preserving diagnostics", () => {
  const captured = [];
  const fakeConsole = {
    log: (...a) => captured.push(["log", ...a]),
    info: (...a) => captured.push(["info", ...a]),
    debug: (...a) => captured.push(["debug", ...a]),
    warn: (...a) => captured.push(["warn", ...a]),
    error: (...a) => captured.push(["error", ...a]),
  };
  assert.equal(consoleSanitizer.installConsoleSanitizer(fakeConsole), true);
  // Idempotent second call does not double-wrap
  const errRef = fakeConsole.error;
  assert.equal(consoleSanitizer.installConsoleSanitizer(fakeConsole), true);
  assert.equal(fakeConsole.error, errRef);

  const errObj = new Error(
    "Failed POST https://rpc.testnet.example/action/act_1234567890?token=tok#wc=wc:abc@2?symKey=deadbeef for fort1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  );
  errObj.code = -32603;
  errObj.status = 502;
  errObj.cause = new Error("Bearer jwt_secret_123 email alice@example.com ip 10.0.0.5");

  const cyclic = { code: "RPC_FAIL", status: 503, mnemonic: "abandon abandon art", nested: {} };
  cyclic.nested.self = cyclic;
  cyclic.nested.seed = "0x" + "aa".repeat(32);

  fakeConsole.error("[honeypot:rpc] submitFortitudeTx failed", errObj, cyclic);
  assert.equal(captured.length, 1);
  const [_level, tag, scrubbedErr, scrubbedObj] = captured[0];
  assert.equal(tag, "[honeypot:rpc] submitFortitudeTx failed");
  assert.equal(scrubbedErr.code, -32603);
  assert.equal(scrubbedErr.status, 502);
  assert.ok(scrubbedErr.message.includes("https://rpc.testnet.example/action/[redacted]"));
  assert.ok(!scrubbedErr.message.includes("wc:abc"));
  assert.ok(!scrubbedErr.message.includes("fort1qyq"));
  assert.ok(!scrubbedErr.cause.message.includes("jwt_secret_123"));
  assert.ok(!scrubbedErr.cause.message.includes("alice@example.com"));
  assert.ok(!scrubbedErr.cause.message.includes("10.0.0.5"));
  assert.equal(scrubbedObj.code, "RPC_FAIL");
  assert.equal(scrubbedObj.status, 503);
  assert.equal(scrubbedObj.mnemonic, "[redacted]");
  assert.equal(scrubbedObj.nested.self, "[Circular]");
  assert.equal(scrubbedObj.nested.seed, "[redacted]");

  // Verify bootstrapConsole is imported first in main.tsx
  const mainSrc = fs.readFileSync(path.resolve(__dirname, "../src/main.tsx"), "utf8");
  assert.ok(mainSrc.trimStart().startsWith('import "./bootstrapConsole";'));
});

test("All sensitive wallet, modal, QR, backup, and consent components mark ph-no-capture and data-pii", () => {
  const mustHavePiiMarkers = [
    "../src/App.tsx",
    "../src/components/AccountsModal.tsx",
    "../src/components/ActionIntentPanel.tsx",
    "../src/components/BulkAddressRequestApprovalPanel.tsx",
    "../src/components/ConnectApprovalModal.tsx",
    "../src/components/ContactsModal.tsx",
    "../src/components/DappPlayground.tsx",
    "../src/components/DeployIntentPanel.tsx",
    "../src/components/McpAuthorizePanel.tsx",
    "../src/components/Onboarding.tsx",
    "../src/components/OracleBridgePanel.tsx",
    "../src/components/ReceiveModal.tsx",
    "../src/components/SeedVaultModal.tsx",
    "../src/components/SendModal.tsx",
    "../src/components/SwapBridgePanel.tsx",
    "../src/components/Tag40RequestModal.tsx",
    "../src/components/WalletConnectModal.tsx",
  ];
  for (const rel of mustHavePiiMarkers) {
    const src = fs.readFileSync(path.resolve(__dirname, rel), "utf8");
    assert.ok(src.includes("ph-no-capture"), `${rel} must include ph-no-capture`);
    assert.ok(src.includes('data-pii="true"'), `${rel} must include data-pii="true"`);
  }
  const receiveSrc = fs.readFileSync(path.resolve(__dirname, "../src/components/ReceiveModal.tsx"), "utf8");
  assert.ok(receiveSrc.includes('data-qr="true"'), "ReceiveModal.tsx QR element must include data-qr=\"true\"");
});

