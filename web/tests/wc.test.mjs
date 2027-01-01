import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const wcGuard = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const networks = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const wcCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/wcCrypto.js")).href);
const tokens = await import(pathToFileURL(path.join(compiledDir, "services/tokens.js")).href);
const swapBridge = await import(pathToFileURL(path.join(compiledDir, "services/swapBridge.js")).href);
const bip = await import(pathToFileURL(path.join(compiledDir, "crypto/bip.js")).href);

const {
  extractWcUriFromLocation,
  validateFortSignTransactionRequest,
  shouldRedirectFaucetToGistUi,
  parseFortitudeCaip2,
  normalizeGenesisHash,
} = wcGuard;
const { DEFAULT_NETWORKS } = networks;
const { deriveTopicFromKeyHex, parseWcUri } = wcCrypto;
const { DEFAULT_TOKENS, getTokenIconCandidates, toProxiedIconSrc } = tokens;
const { isAllowedLifiRouter } = swapBridge;
const { hexToBytes } = bip;

const GENESIS_4314 = "9052935d74fd616017059ba7fc7b0806faef44e462da5f7f3a28db51668460ec";
const GENESIS_4314_BYTES = Array.from(Buffer.from(GENESIS_4314, "hex"));
const OTHER_GENESIS = "11".repeat(32);

const fort4314 = DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
assert.ok(fort4314, "fortitude-testnet must exist in DEFAULT_NETWORKS");

test("DEFAULT_NETWORKS exposes v0.5.0 testnet 4314 and excludes unlaunched mainnet 4134 and retired 4080", () => {
  assert.equal(fort4314.chainId, 4314);
  assert.equal(fort4314.caip2, "fortitude:4314");
  assert.equal(fort4314.genesisHash, GENESIS_4314);
  assert.equal(
    DEFAULT_NETWORKS.some((n) => n.kind === "fortitude" && n.chainId === 4134 && !n.isComingSoon),
    false
  );
  assert.equal(
    DEFAULT_NETWORKS.some((n) => n.kind === "fortitude" && n.chainId === 4080),
    false
  );
});

test("extractWcUriFromLocation handles encoded/raw #wc=, #uri=, legacy ?wc=, ?uri=, precedence, cleanUrl", () => {
  const symA = "aa".repeat(32);
  const topicA = deriveTopicFromKeyHex(symA);
  const sample = `wc:${topicA}@2?relay-protocol=irn&symKey=${symA}`;
  const enc = encodeURIComponent(sample);

  const r1 = extractWcUriFromLocation({ pathname: "/", search: "", hash: `#wc=${enc}` });
  assert.equal(r1.uri, sample);
  assert.equal(r1.hadWcParam, true);
  assert.equal(r1.cleanUrl, "/");

  const r2 = extractWcUriFromLocation({ pathname: "/", search: "", hash: `#wc=${sample}` });
  assert.equal(r2.uri, sample);
  assert.equal(r2.hadWcParam, true);
  assert.equal(r2.cleanUrl, "/");

  const r3 = extractWcUriFromLocation({ pathname: "/app", search: "?keep=1", hash: `#uri=${enc}` });
  assert.equal(r3.uri, sample);
  assert.equal(r3.cleanUrl, "/app?keep=1");

  const legacy = extractWcUriFromLocation({ pathname: "/", search: `?wc=${enc}&foo=bar`, hash: "" });
  assert.equal(legacy.uri, sample);
  assert.equal(legacy.hadWcParam, true);
  assert.equal(legacy.cleanUrl, "/?foo=bar");

  const legacyUri = extractWcUriFromLocation({ pathname: "/", search: `?uri=${enc}`, hash: "" });
  assert.equal(legacyUri.uri, sample);
  assert.equal(legacyUri.cleanUrl, "/");

  const symB = "bb".repeat(32);
  const topicB = deriveTopicFromKeyHex(symB);
  const other = `wc:${topicB}@2?relay-protocol=irn&symKey=${symB}`;
  const prec = extractWcUriFromLocation({
    pathname: "/",
    search: `?wc=${encodeURIComponent(sample)}`,
    hash: `#wc=${encodeURIComponent(other)}`,
  });
  assert.equal(prec.uri, other);
  assert.equal(prec.cleanUrl, "/");

  const parsed = parseWcUri(sample);
  assert.ok(parsed);
  assert.equal(parsed.topic, topicA);
  assert.equal(parsed.symKey, symA);

  const parsedFrag = parseWcUri(`https://honeypot.grexie.com/#wc=${enc}`);
  assert.ok(parsedFrag);
  assert.equal(parsedFrag.topic, topicA);
  assert.equal(parsedFrag.symKey, symA);

  // [HP-04] parseWcUri rejects topic != SHA-256(symKey), non-hex symKey, and non-@2 version
  assert.throws(() => parseWcUri(`wc:${"00".repeat(32)}@2?relay-protocol=irn&symKey=${symA}`), /topic does not match/);
  assert.throws(() => parseWcUri(`wc:${topicA}@2?relay-protocol=irn&symKey=${"zz".repeat(32)}`), /64-hex/);
  assert.throws(() => parseWcUri(`wc:${topicA}@1?relay-protocol=irn&symKey=${symA}`), /@2/);
  assert.throws(() => parseWcUri(`wc:${topicA}?relay-protocol=irn&symKey=${symA}`), /@2/);
});

test("parseFortitudeCaip2 and normalizeGenesisHash are strict", () => {
  assert.equal(parseFortitudeCaip2("fortitude:4314"), 4314);
  assert.equal(parseFortitudeCaip2("fortitude:04314"), null);
  assert.equal(parseFortitudeCaip2("eip155:1"), null);
  assert.equal(parseFortitudeCaip2("fortitude:abc"), null);
  assert.equal(normalizeGenesisHash(GENESIS_4314), GENESIS_4314);
  assert.equal(normalizeGenesisHash("0x" + GENESIS_4314.toUpperCase()), GENESIS_4314);
  assert.equal(normalizeGenesisHash(GENESIS_4314_BYTES), GENESIS_4314);
  assert.equal(normalizeGenesisHash("deadbeef"), null);
});

test("validateFortSignTransactionRequest full security matrix", () => {
  const baseTx = {
    to: "fort1recipient",
    value: "100",
    data: [],
    chain_id: 4314,
    genesis_hash: GENESIS_4314,
    rpc_url: fort4314.rpcUrl,
    gas_limit: 500_000,
  };

  // Exact match via /status
  const okStatus = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: baseTx,
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
  });
  assert.equal(okStatus.ok, true);
  if (okStatus.ok) {
    assert.equal(okStatus.chainId, 4314);
    assert.equal(okStatus.genesisHash, GENESIS_4314);
  }

  // Exact match via /finality/latest byte-array fallback
  const okFinality = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: baseTx,
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314 },
    liveFinality: { chain_id: 4314, genesis_hash: GENESIS_4314_BYTES },
  });
  assert.equal(okFinality.ok, true);

  // Reject unlaunched mainnet 4134 and retired legacy testnet 4080
  for (const chain of ["fortitude:4134", "fortitude:4080"]) {
    const res = validateFortSignTransactionRequest({
      reqChainId: chain,
      sessionChains: [chain],
      txObj: { ...baseTx, chain_id: Number(chain.split(":")[1]) },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    });
    assert.equal(res.ok, false);
  }

  // Reject missing / malformed reqChainId
  for (const badChain of [undefined, "", "4314", "eip155:4314", "fortitude:0"]) {
    const res = validateFortSignTransactionRequest({
      reqChainId: badChain,
      txObj: baseTx,
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    });
    assert.equal(res.ok, false);
  }

  // Reject unauthorized sessionChains
  const unauth = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["eip155:1"],
    txObj: baseTx,
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
  });
  assert.equal(unauth.ok, false);
  if (!unauth.ok) assert.equal(unauth.code, 4100);

  // Reject active network mismatch
  const eth = DEFAULT_NETWORKS.find((n) => n.key === "eth-mainnet");
  const activeMismatch = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: baseTx,
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: eth,
    liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
  });
  assert.equal(activeMismatch.ok, false);

  // Reject txObj.chain_id mismatch
  const txChainMismatch = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: { ...baseTx, chain_id: 4134 },
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
  });
  assert.equal(txChainMismatch.ok, false);

  // Reject missing genesis_hash
  const { genesis_hash: _drop, ...noGen } = baseTx;
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: noGen,
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );

  // Reject mismatched genesis_hash vs live / pinned
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: { ...baseTx, genesis_hash: OTHER_GENESIS },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: { ...baseTx, genesis_hash: OTHER_GENESIS },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: OTHER_GENESIS },
    }).ok,
    false
  );

  // Reject missing / invalid live RPC status
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: baseTx,
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: null,
    }).ok,
    false
  );
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: baseTx,
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314 },
    }).ok,
    false
  );

  // Reject txObj.rpc_url mismatch
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      txObj: { ...baseTx, rpc_url: "https://evil.example/rpc" },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );
});

test("shouldRedirectFaucetToGistUi matches github-oauth-v1, github-gist-v1, and 403/github login errors only", () => {
  assert.equal(shouldRedirectFaucetToGistUi({ verification: "github-oauth-v1" }), true);
  assert.equal(shouldRedirectFaucetToGistUi({ verification: "github-gist-v1" }), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "HTTP 403: verification required"), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Sign in with GitHub to claim from the testnet faucet."), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Faucet now uses GitHub login."), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Please submit a GitHub gist"), true);
  assert.equal(shouldRedirectFaucetToGistUi({ verification: "none" }), false);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Cooldown active (HTTP 429)"), false);
  assert.equal(shouldRedirectFaucetToGistUi(undefined), false);
});

test("[v0.5.2 HP-06 + HP-10 + HP-11] LI.FI router allowlist, strict hexToBytes, and toProxiedIconSrc sanitization", () => {
  // HP-06: LI.FI audited router allowlist
  assert.equal(isAllowedLifiRouter(1, "0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE"), true);
  assert.equal(isAllowedLifiRouter(8453, "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"), true);
  assert.equal(isAllowedLifiRouter(1, "0x000000000000000000000000000000000000dEaD"), false);
  assert.equal(isAllowedLifiRouter(999999, "0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE"), false);

  // HP-10: strict hexToBytes rejects non-hex characters
  assert.throws(() => hexToBytes("zzzz"), /Invalid hex/);
  assert.throws(() => hexToBytes("0x12gg"), /Invalid hex/);
  assert.deepEqual(hexToBytes("0x0aFF"), new Uint8Array([0x0a, 0xff]));

  // HP-11: toProxiedIconSrc blocks SVG data URIs, //, .., and /api/
  assert.equal(toProxiedIconSrc("data:image/svg+xml;base64,PHN2Zz4="), "");
  assert.equal(toProxiedIconSrc("//evil.example/a.png"), "");
  assert.equal(toProxiedIconSrc("/tokens/../logo.png"), "");
  assert.equal(toProxiedIconSrc("/api/vault/get"), "");
  assert.equal(toProxiedIconSrc("/logo.png"), "/logo.png");
  assert.equal(toProxiedIconSrc("/tokens/fort.png"), "/tokens/fort.png");
  assert.equal(toProxiedIconSrc("data:image/png;base64,iVBORw0KGgo="), "data:image/png;base64,iVBORw0KGgo=");
  assert.equal(
    toProxiedIconSrc("https://grexie.com/brands/fortitude.png"),
    "/api/icon?url=https%3A%2F%2Fgrexie.com%2Fbrands%2Ffortitude.png"
  );
});

test("bundled token icons resolve locally for FORT and all curated EVM tokens without remote proxy leakage", () => {
  const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public");

  // FORT uses the Fortitude logo (/tokens/fort.png), never Honeypot's /logo.png
  for (const chainKey of ["fortitude-testnet", "fortitude-mainnet"]) {
    const fort = DEFAULT_TOKENS.find((t) => t.chainKey === chainKey && t.kind === "native");
    assert.ok(fort, `${chainKey} native FORT must exist in DEFAULT_TOKENS`);
    const candidates = getTokenIconCandidates(fort, chainKey === "fortitude-mainnet" ? 4134 : 4314, null, {
      allowRemoteProxy: false,
    });
    assert.deepEqual(candidates, ["/tokens/fort.png"]);
  }

  // Every curated native and ERC-20 token must have a local bundled PNG on disk and never emit /api/icon
  for (const tok of DEFAULT_TOKENS) {
    if (tok.kind === "frc20" || tok.kind === "reputation") continue;
    const net = DEFAULT_NETWORKS.find((n) => n.key === tok.chainKey);
    assert.ok(net, `network ${tok.chainKey} must exist`);
    const candidates = getTokenIconCandidates(tok, net.chainId, null, { allowRemoteProxy: false });
    assert.ok(candidates.length >= 1, `${tok.chainKey}:${tok.symbol} must resolve a bundled icon`);
    for (const c of candidates) {
      assert.match(c, /^\/tokens\/[a-z0-9._-]+\.png$/, `unexpected icon path ${c} for ${tok.chainKey}:${tok.symbol}`);
      assert.ok(fs.existsSync(path.join(publicDir, c.slice(1))), `missing bundled asset ${c}`);
    }
  }

  // PRIVACY-001: unknown user-imported tokens never trigger /api/icon when allowRemoteProxy is false
  const customCandidates = getTokenIconCandidates(
    {
      chainKey: "eth-mainnet",
      address: "0x000000000000000000000000000000000000dEaD",
      symbol: "CUSTOM",
      name: "Custom Token",
      decimals: 18,
      kind: "erc20",
      color: "#d99326",
      iconUrl: "https://evil.example/custom.png",
    },
    1,
    null,
    { allowRemoteProxy: false }
  );
  assert.deepEqual(customCandidates, []);
});

test("[FIP-103] validateFortSignTransactionRequest strictly validates sponsored & sponsor_url", () => {
  const fort4314 = DEFAULT_NETWORKS.find((n) => n.chainId === 4314);
  const baseCall = {
    chain_id: 4314,
    genesis_hash: GENESIS_4314,
    to: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
    data: "0x5f9edaee",
    value: "0",
    gas_limit: 1500000,
  };

  // Valid Grants DAO gas sponsorship request
  const okRes = validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    peerUrl: "https://grants.fortitude.grexie.com",
    txObj: {
      ...baseCall,
      sponsored: true,
      sponsor_url: "https://grants.fortitude.grexie.com/api/sponsor/sign",
    },
    allNetworks: DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.sponsored, true);
  assert.equal(okRes.sponsorUrl, "https://grants.fortitude.grexie.com/api/sponsor/sign");

  // Reject http:// sponsor_url
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      peerUrl: "https://grants.fortitude.grexie.com",
      txObj: { ...baseCall, sponsored: true, sponsor_url: "http://grants.fortitude.grexie.com/api/sponsor/sign" },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );

  // Reject cross-origin untrusted sponsor_url
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      peerUrl: "https://dapp.example",
      txObj: { ...baseCall, sponsored: true, sponsor_url: "https://evil.example/api/sponsor/sign" },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );

  // Reject sponsored native transfer (empty data)
  assert.equal(
    validateFortSignTransactionRequest({
      reqChainId: "fortitude:4314",
      peerUrl: "https://grants.fortitude.grexie.com",
      txObj: {
        ...baseCall,
        data: "0x",
        sponsored: true,
        sponsor_url: "https://grants.fortitude.grexie.com/api/sponsor/sign",
      },
      allNetworks: DEFAULT_NETWORKS,
      activeNetwork: fort4314,
      liveStatus: { chain_id: 4314, genesis_hash: GENESIS_4314 },
    }).ok,
    false
  );
});
