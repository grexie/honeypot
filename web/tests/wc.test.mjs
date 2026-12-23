import assert from "node:assert/strict";
import test from "node:test";
import { pathToFileURL } from "node:url";
import path from "node:path";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const wcGuard = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const networks = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const wcCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/wcCrypto.js")).href);

const {
  extractWcUriFromLocation,
  validateFortSignTransactionRequest,
  shouldRedirectFaucetToGistUi,
  parseFortitudeCaip2,
  normalizeGenesisHash,
} = wcGuard;
const { DEFAULT_NETWORKS } = networks;
const { parseWcUri } = wcCrypto;

const GENESIS_4314 = "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd";
const GENESIS_4314_BYTES = Array.from(Buffer.from(GENESIS_4314, "hex"));
const OTHER_GENESIS = "11".repeat(32);

const fort4314 = DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
assert.ok(fort4314, "fortitude-testnet must exist in DEFAULT_NETWORKS");

test("DEFAULT_NETWORKS exposes v0.5.0 testnet 4314 and excludes unlaunched mainnet 4134 and retired 4080", () => {
  assert.equal(fort4314.chainId, 4314);
  assert.equal(fort4314.caip2, "fortitude:4314");
  assert.equal(fort4314.genesisHash, GENESIS_4314);
  assert.equal(
    DEFAULT_NETWORKS.some((n) => n.kind === "fortitude" && n.chainId === 4134),
    false
  );
  assert.equal(
    DEFAULT_NETWORKS.some((n) => n.kind === "fortitude" && n.chainId === 4080),
    false
  );
});

test("extractWcUriFromLocation handles encoded/raw #wc=, #uri=, legacy ?wc=, ?uri=, precedence, cleanUrl", () => {
  const sample = "wc:0123456789abcdef@2?relay-protocol=irn&symKey=" + "aa".repeat(32);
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

  const other = "wc:fedcba9876543210@2?relay-protocol=irn&symKey=" + "bb".repeat(32);
  const prec = extractWcUriFromLocation({
    pathname: "/",
    search: `?wc=${encodeURIComponent(sample)}`,
    hash: `#wc=${encodeURIComponent(other)}`,
  });
  assert.equal(prec.uri, other);
  assert.equal(prec.cleanUrl, "/");

  const parsed = parseWcUri(sample);
  assert.ok(parsed);
  assert.equal(parsed.topic, "0123456789abcdef");
  assert.equal(parsed.symKey, "aa".repeat(32));

  const parsedFrag = parseWcUri(`https://honeypot.grexie.com/#wc=${enc}`);
  assert.ok(parsedFrag);
  assert.equal(parsedFrag.topic, "0123456789abcdef");
  assert.equal(parsedFrag.symKey, "aa".repeat(32));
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

test("shouldRedirectFaucetToGistUi matches github-gist-v1 and 403/gist errors only", () => {
  assert.equal(shouldRedirectFaucetToGistUi({ verification: "github-gist-v1" }), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "HTTP 403: verification required"), true);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Please submit a GitHub gist"), true);
  assert.equal(shouldRedirectFaucetToGistUi({ verification: "none" }), false);
  assert.equal(shouldRedirectFaucetToGistUi(null, "Cooldown active (HTTP 429)"), false);
  assert.equal(shouldRedirectFaucetToGistUi(undefined), false);
});
