/**
 * Honeypot v0.9.5 Wave 3 Security & Clear-Signing Test Suite
 *
 * Covers:
 * 1. Maranaia v0.9.5 genesis hash (`c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`)
 * 2. `FortitudeLiquidityPool` (`FIP-119`) Mainnet 4134 & Maranaia 4314 `KNOWN_FORTITUDE_CONTRACTS`
 *    registration, exact issuer `tag40` checksum verification, and zero venue hardcoding
 * 3. Complete `FortitudeLiquidityPool` write & view selector clear-signing + 4-field disclosure
 *    decoding (`issueAndWithdraw`, `issueToRecipient`, `cancelUnclaimedIssuance`, `claimIssuance`,
 *    `bindAndClaimIssuance`, `returnFort`, `registerIssuanceLpToken`, `returnLpTokens`,
 *    `redeemLpPosition`, plus views and malformed disclosure fail-closed handling)
 * 4. Complete `FortitudeGrantsDAO` v0.9.5 clear-signing for ALL 13 disclosure-bearing scheduled
 *    bootstrap actions + ALL 16 new lifecycle/tally/veto/milestone selectors + `proposeGovAction`
 *    kind 5 (30d Mainnet / 1h Maranaia, >1/3 veto) & kind 6 (permanent freeze)
 * 5. Mandatory pre-sign GitHub rationale fail-closed verification (`verifyGithubRationaleDisclosure`
 *    and `assertDisclosureVerifiedForSigning`): matched -> allowed; mismatch -> blocked;
 *    unavailable / 404 / 502 -> blocked; branch / non-GitHub / traversal / zero hash -> blocked
 *    with zero network calls; stale verification binding -> blocked.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const OUT_DIR = process.env.HP_WC_TEST_DIR;
if (!OUT_DIR) {
  throw new Error("HP_WC_TEST_DIR must be set (run via `npm test`).");
}

const imp = (rel) => import(pathToFileURL(path.join(OUT_DIR, rel)).href);

const networks = await imp("services/networks.js");
const tokens = await imp("services/tokens.js");
const calldataDecoders = await imp("services/calldataDecoders.js");
const githubRationale = await imp("services/githubRationale.js");
const vaultApi = await imp("services/vaultApi.js");
const oracleBridge = await imp("services/oracleBridge.js");
const fortitudeCrypto = await imp("crypto/fortitude.js");
const tag40Mod = await imp("crypto/tag40.js");
const bip = await imp("crypto/bip.js");

const V095_MARANAIA_GENESIS =
  "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7";
const FLP_MAINNET = "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe";
const FLP_MARANAIA = "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh";
const GAR_MAINNET = "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c";
const GAR_MARANAIA = "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8";
const BTY_MAINNET = "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96";
const BTY_MARANAIA = "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre";
const FLP_ISSUER_TAG40_MAINNET =
  "ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern";
const FLP_ISSUER_TAG40_MARANAIA =
  "ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf";

const VALID_COMMIT = "0123456789abcdef0123456789abcdef01234567";
const VALID_URL = `https://github.com/grexie/fort/blob/${VALID_COMMIT}/docs/disclosures/2027-01-g1.md`;
const VALID_HASH_HEX = "ab".repeat(32);
const VALID_HASH_BYTES = bip.hexToBytes(VALID_HASH_HEX);

// FIP-4 wire encoders matching Forlica (`forc 0.9.4`)
const te = new TextEncoder();
function encU8(n) {
  return Uint8Array.of(n & 0xff);
}
function encBool(b) {
  return Uint8Array.of(b ? 1 : 0);
}
function encU16(n) {
  return Uint8Array.of(n & 0xff, (n >> 8) & 0xff);
}
function encU32(n) {
  return Uint8Array.of(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
}
function encBytes32Arr(items) {
  return concatBytes(encU16(items.length), ...items);
}
function encU64(n) {
  let v = BigInt(n);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
function encU128(n) {
  let v = BigInt(n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
function encStr(s) {
  const b = te.encode(s);
  return concatBytes(encU16(b.length), b);
}
function encBytesU16(b) {
  return concatBytes(encU16(b.length), b);
}
function concatBytes(...chunks) {
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
function encDisclosure4(name, reason, url, hashBytes) {
  return concatBytes(encStr(name), encStr(reason), encStr(url), hashBytes);
}

async function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const res = await handler(String(url), init);
    return {
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      json: async () => res.body,
      text: async () => (typeof res.body === "string" ? res.body : JSON.stringify(res.body)),
    };
  };
  try {
    return await fn();
  } finally {
    globalThis.fetch = orig;
  }
}

test("Wave 3 (1): Maranaia v0.9.5 genesis hash & FortitudeLiquidityPool KNOWN_FORTITUDE_CONTRACTS + tag40 verification", () => {
  const maranaia = networks.DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
  assert.ok(maranaia);
  assert.equal(maranaia.chainId, 4314);
  assert.equal(maranaia.genesisHash, V095_MARANAIA_GENESIS);

  // Known contracts include FortitudeLiquidityPool on BOTH Mainnet 4134 and Maranaia 4314
  const flp4134 = tokens.getKnownFortitudeContract(FLP_MAINNET, 4134);
  const flp4314 = tokens.getKnownFortitudeContract(FLP_MARANAIA, 4314);
  assert.ok(flp4134, "Mainnet FortitudeLiquidityPool must be in KNOWN_FORTITUDE_CONTRACTS");
  assert.ok(flp4314, "Maranaia FortitudeLiquidityPool must be in KNOWN_FORTITUDE_CONTRACTS");
  assert.equal(flp4134.badge, "Liquidity Pool");
  assert.equal(flp4134.category, "liquidity");
  assert.equal(flp4314.badge, "Liquidity Pool");
  assert.equal(flp4314.category, "liquidity");

  // Verify ZERO specific exchange venue names exist in KNOWN_FORTITUDE_CONTRACTS, calldataDecoders.ts, or githubRationale.ts!
  const knownContractsText = JSON.stringify(tokens.KNOWN_FORTITUDE_CONTRACTS).toLowerCase();
  const decodersText = fs
    .readFileSync(path.resolve("src/services/calldataDecoders.ts"), "utf8")
    .toLowerCase();
  const rationaleText = fs
    .readFileSync(path.resolve("src/services/githubRationale.ts"), "utf8")
    .toLowerCase();
  for (const forbidden of ["okx", "binance", "kraken", "bybit", "hyperliquid", "coinbase"]) {
    assert.ok(
      !knownContractsText.includes(forbidden),
      `Forbidden venue string "${forbidden}" in KNOWN_FORTITUDE_CONTRACTS`
    );
    assert.ok(
      !decodersText.includes(forbidden),
      `Forbidden venue string "${forbidden}" in calldataDecoders.ts`
    );
    assert.ok(
      !rationaleText.includes(forbidden),
      `Forbidden venue string "${forbidden}" in githubRationale.ts`
    );
  }

  // Exact issuer tag40s for both Mainnet 4134 and Maranaia 4314 verify cleanly!
  const decMain = tag40Mod.decodeTag40Base36(FLP_ISSUER_TAG40_MAINNET, 4134, FLP_MAINNET);
  assert.equal(decMain.length, 40);
  assert.equal(tag40Mod.verifyTag40Bytes(decMain, 4134, FLP_MAINNET), true);
  assert.equal(tag40Mod.verifyTag40Bytes(decMain, 4314, FLP_MARANAIA), false);

  const decMara = tag40Mod.decodeTag40Base36(FLP_ISSUER_TAG40_MARANAIA, 4314, FLP_MARANAIA);
  assert.equal(decMara.length, 40);
  assert.equal(tag40Mod.verifyTag40Bytes(decMara, 4314, FLP_MARANAIA), true);
  assert.equal(tag40Mod.verifyTag40Bytes(decMara, 4134, FLP_MAINNET), false);
});

test("Wave 3 (2): FortitudeLiquidityPool (FIP-119) decodes ALL write & view selectors and 4-field disclosures", () => {
  const ctx = { chainId: 4314, contractAddress: FLP_MARANAIA };
  const dummyAddrBytes = fortitudeCrypto.decodeFortAddress(tokens.DEFAULT_FORT_TFRC20_ADDR);
  const routerAddrBytes = fortitudeCrypto.decodeFortAddress(tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR);

  // Verify exact ABI selectors
  assert.equal(
    bip.bytesToHex(
      fortitudeCrypto.fip4Selector(
        "issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)"
      )
    ),
    "8b241973"
  );
  assert.equal(
    bip.bytesToHex(
      fortitudeCrypto.fip4Selector(
        "issueToRecipient(u8,string,u8,bytes32,string,string,string,bytes32,uint128)"
      )
    ),
    "6979ddc2"
  );

  // 1. issueAndWithdraw (0x8b241973)
  const amtWithdraw = 50_000n * 10n ** 18n;
  const issueAndWithdrawBytes = concatBytes(
    bip.hexToBytes("8b241973"),
    encU8(1), // KIND_MM_LOAN
    encStr("Spot Market Maker"),
    encDisclosure4("Liquidity Desk Alpha", "Initial market-making loan tranche", VALID_URL, VALID_HASH_BYTES),
    encU128(amtWithdraw),
    encBytesU16(new Uint8Array(64).fill(0x55))
  );
  const decWithdraw = calldataDecoders.decodeFrc20Calldata(issueAndWithdrawBytes, ctx);
  assert.equal(decWithdraw?.action, "FortitudeLiquidityPool.issueAndWithdraw()");
  assert.equal(decWithdraw?.contractFamily, "FortitudeLiquidityPool");
  assert.equal(decWithdraw?.isHighRisk, true);
  assert.equal(decWithdraw?.rawAmount, amtWithdraw);
  assert.equal(decWithdraw?.disclosure?.venue, "Spot Market Maker");
  assert.equal(decWithdraw?.disclosure?.recipientName, "Liquidity Desk Alpha");
  assert.equal(decWithdraw?.disclosure?.reason, "Initial market-making loan tranche");
  assert.equal(decWithdraw?.disclosure?.rationaleUrl, VALID_URL);
  assert.equal(decWithdraw?.disclosure?.rationaleHashHex, VALID_HASH_HEX);
  assert.equal(decWithdraw?.trailingBytes, 0);

  // 2. issueToRecipient (0x6979ddc2) with destKind=0 (fort1...)
  const amtRecip = 25_000n * 10n ** 18n;
  const issueToRecipBytes = concatBytes(
    bip.hexToBytes("6979ddc2"),
    encU8(3), // KIND_DEX_LIQUIDITY
    encStr("On-Chain AMM"),
    encU8(0), // DEST_ADDRESS
    dummyAddrBytes,
    encDisclosure4("DEX Liquidity Program", "Seed deep on-chain liquidity", VALID_URL, VALID_HASH_BYTES),
    encU128(amtRecip)
  );
  const decRecip = calldataDecoders.decodeFrc20Calldata(issueToRecipBytes, ctx);
  assert.equal(decRecip?.action, "FortitudeLiquidityPool.issueToRecipient()");
  assert.equal(decRecip?.isHighRisk, true);
  assert.equal(decRecip?.targetAddress, tokens.DEFAULT_FORT_TFRC20_ADDR);
  assert.equal(decRecip?.rawAmount, amtRecip);
  assert.equal(decRecip?.disclosure?.recipientName, "DEX Liquidity Program");
  assert.equal(decRecip?.disclosure?.rationaleUrl, VALID_URL);
  assert.equal(decRecip?.disclosure?.rationaleHashHex, VALID_HASH_HEX);
  assert.equal(decRecip?.trailingBytes, 0);

  // 3. Truncated issueAndWithdraw STILL flags malformed disclosure + isHighRisk (cannot bypass gate!)
  const truncWithdraw = calldataDecoders.decodeFrc20Calldata(
    concatBytes(bip.hexToBytes("8b241973"), encU8(1), encStr("Desk")),
    ctx
  );
  assert.equal(truncWithdraw?.isHighRisk, true);
  assert.equal(truncWithdraw?.disclosure?.malformed, true);

  // 4. All other FortitudeLiquidityPool write & view selectors
  const otherCases = [
    ["cancelUnclaimedIssuance", concatBytes(bip.hexToBytes("58cbdae1"), encU64(7)), true, 7n],
    [
      "claimIssuance",
      concatBytes(bip.hexToBytes("534ac463"), encU64(3), encU128(1000n), encBytesU16(new Uint8Array(16))),
      undefined,
      3n,
    ],
    [
      "bindAndClaimIssuance",
      concatBytes(
        bip.hexToBytes("22559b08"),
        encU64(4),
        encBytesU16(new Uint8Array(8)),
        encBytesU16(new Uint8Array(8)),
        encU128(2000n),
        encBytesU16(new Uint8Array(16))
      ),
      undefined,
      4n,
    ],
    ["returnFort", concatBytes(bip.hexToBytes("1dc7b8a2"), encU64(9)), undefined, 9n],
    ["registerIssuanceLpToken", concatBytes(bip.hexToBytes("1b625ced"), encU64(2), dummyAddrBytes), undefined, 2n],
    ["returnLpTokens", concatBytes(bip.hexToBytes("c6830e0c"), encU64(2), dummyAddrBytes), undefined, 2n],
    [
      "redeemLpPosition",
      concatBytes(bip.hexToBytes("b99eebdd"), encU64(2), dummyAddrBytes, routerAddrBytes, encBytesU16(new Uint8Array([1, 2, 3, 4]))),
      true,
      2n,
    ],
    ["poolInfo", bip.hexToBytes("7d02e6c7"), undefined, undefined],
    ["availableFort", bip.hexToBytes("c44e2b2b"), undefined, undefined],
    ["getIssuance", concatBytes(bip.hexToBytes("27b973af"), encU64(5)), undefined, 5n],
    ["getIssuanceDisclosure", concatBytes(bip.hexToBytes("24e05630"), encU64(5)), undefined, 5n],
    ["getIssuanceLpHolding", concatBytes(bip.hexToBytes("41d3abb3"), encU64(5), dummyAddrBytes), undefined, 5n],
    ["boundTagOf", concatBytes(bip.hexToBytes("527b66f8"), dummyAddrBytes), undefined, undefined],
  ];
  for (const [fnName, payload, expectedRisk, expectedId] of otherCases) {
    const dec = calldataDecoders.decodeFrc20Calldata(payload, ctx);
    assert.ok(dec, `Expected decoded call for FortitudeLiquidityPool.${fnName}`);
    assert.equal(dec.action, `FortitudeLiquidityPool.${fnName}()`);
    assert.equal(dec.contractFamily, "FortitudeLiquidityPool");
    if (expectedRisk !== undefined) assert.equal(dec.isHighRisk, expectedRisk);
    if (expectedId !== undefined) assert.equal(dec.grantId, expectedId);
  }
});

test("Wave 3 (3): FortitudeGrantsDAO v0.9.5 decodes ALL 13 disclosure-bearing bootstrap actions + all new lifecycle selectors", () => {
  const daoAddr = tokens.FORT_GRANTS_DAO_MARANAIA_ADDR;
  const ctx = { chainId: 4314, contractAddress: daoAddr };
  const validDaoTag = tag40Mod.deriveTag40Bytes(new Uint8Array(32).fill(0x22), 4314, daoAddr);
  const targetAddrBytes = fortitudeCrypto.decodeFortAddress(tokens.DEFAULT_FORT_TFRC20_ADDR);
  const disc = encDisclosure4("Recipient Org", "Published v0.9.5 governance rationale", VALID_URL, VALID_HASH_BYTES);

  // ALL 13 disclosure-bearing scheduled bootstrap actions
  const bootstrap13 = [
    [
      "scheduleBootstrapAction",
      "b9f2a0f6",
      concatBytes(
        encU8(8), // BK_TRANSFER_AUTH
        encU64(0),
        validDaoTag,
        encU128(0n),
        encU64(0),
        encU64(0),
        new Uint8Array(32),
        disc
      ),
    ],
    ["authorityAwardGrant", "5b0aae01", concatBytes(encU64(12), disc)],
    ["revokeGrant", "94facdc1", concatBytes(encU64(12), encBool(true), disc)],
    ["setReputation", "958a2be4", concatBytes(validDaoTag, encU16(500), encU64(1000), encU16(100), disc)],
    ["slashValidatorStanding", "31f7cffc", concatBytes(validDaoTag, disc)],
    ["setPoolQuarterlyCap", "8c33b65f", concatBytes(encU8(2), encU128(100_000n), disc)],
    ["setGovernanceParams", "c0df4181", concatBytes(encU64(604_800_000), encU64(172_800_000), encU16(1000), encU16(5000), disc)],
    ["scheduleSetModerator", "2a0ad14e", concatBytes(validDaoTag, disc)],
    ["scheduleUnblacklist", "d62e0d1e", concatBytes(validDaoTag, new Uint8Array(32), disc)],
    ["scheduleTransferGrantAuthority", "dac5d53e", concatBytes(validDaoTag, disc)],
    [
      "scheduleBridgePool4ToL1",
      "d29ff39b",
      concatBytes(
        targetAddrBytes,
        new Uint8Array(32).fill(0x33),
        encBytesU16(new Uint8Array(32).fill(0x44)),
        encBytesU16(new Uint8Array(48).fill(0x55)),
        disc
      ),
    ],
    ["recordSponsoredUsage", "2ce4a3f0", concatBytes(targetAddrBytes, encU128(777n), disc)],
    ["scheduleSetAliasRegistry", "bc77d08b", concatBytes(targetAddrBytes, disc)],
  ];

  assert.equal(bootstrap13.length, 13);
  for (const [name, selHex, argsBytes] of bootstrap13) {
    const payload = concatBytes(bip.hexToBytes(selHex), argsBytes);
    const dec = calldataDecoders.decodeFrc20Calldata(payload, ctx);
    assert.ok(dec, `Expected decoded call for FortitudeGrantsDAO.${name} (0x${selHex})`);
    assert.equal(dec.action, `FortitudeGrantsDAO.${name}()`);
    assert.equal(dec.contractFamily, "FortitudeGrantsDAO");
    assert.equal(dec.isHighRisk, true);
    assert.equal(dec.disclosure?.recipientName, "Recipient Org");
    assert.equal(dec.disclosure?.reason, "Published v0.9.5 governance rationale");
    assert.equal(dec.disclosure?.rationaleUrl, VALID_URL);
    assert.equal(dec.disclosure?.rationaleHashHex, VALID_HASH_HEX);
    assert.equal(dec.trailingBytes, 0);
    if (dec.tag40) {
      assert.equal(dec.tag40ChecksumValid, true);
    }
  }

  // ALL 16 new v0.9.5 lifecycle/veto/tally/milestone selectors
  const lifecycle16 = [
    ["authorityVetoProposal", "569551b1", concatBytes(encU64(1), encStr("emergency veto")), true],
    ["authorityVetoBootstrapAction", "c1426118", concatBytes(encU64(2), encStr("halt action")), true],
    ["cancelBootstrapAction", "df2c94d2", encU64(2), true],
    ["publicVetoBootstrapAction", "413b7a30", encU64(2), undefined],
    ["executeBootstrapAction", "cfbc9c57", encU64(2), true],
    ["expireBootstrapAction", "85f66b5a", encU64(2), undefined],
    ["acceptGrantAuthority", "267f5290", encU64(2), true],
    ["expireProposal", "ce363d80", encU64(5), undefined],
    ["finalizeMilestone", "2c9dfd25", encU64(5), undefined],
    ["reclaimExpiredGrant", "cba6c7bb", encU64(5), true],
    ["claimChallengeBondRefund", "b654e831", concatBytes(encU64(5), encU8(1), encBytesU16(new Uint8Array(16))), undefined],
    ["linkAlias", "84100c97", concatBytes(new Uint8Array(32).fill(0x77), encBytesU16(new Uint8Array(8)), encBytesU16(new Uint8Array(8))), undefined],
    ["advanceProposalSnapshot", "7f6e5a4b", concatBytes(encU64(5), encU64(64)), undefined],
    ["advanceProposalTally", "86b7c49f", concatBytes(encU64(5), encU64(64)), undefined],
    ["advanceBootstrapSnapshot", "80036fd4", concatBytes(encU64(2), encU64(64)), undefined],
    ["advanceMilestoneSnapshot", "5d8e628c", concatBytes(encU64(5), encU64(64)), undefined],
  ];
  for (const [name, selHex, argsBytes, expectedRisk] of lifecycle16) {
    const dec = calldataDecoders.decodeFrc20Calldata(
      concatBytes(bip.hexToBytes(selHex), argsBytes),
      ctx
    );
    assert.ok(dec, `Expected decoded call for FortitudeGrantsDAO.${name} (0x${selHex})`);
    assert.equal(dec.action, `FortitudeGrantsDAO.${name}()`);
    assert.equal(dec.contractFamily, "FortitudeGrantsDAO");
    if (expectedRisk !== undefined) assert.equal(dec.isHighRisk, expectedRisk);
  }

  // Verify high-risk governance actions (proposeGovAction kind 5 & 6, renounce, enablePermissionless)
  const implBytes = fortitudeCrypto.decodeFortAddress(tokens.FORT_ADVISORY_POOL_MARANAIA_ADDR);
  const tagSlot = new Uint8Array(40);
  tagSlot.set(implBytes, 0);
  const gov5 = calldataDecoders.decodeFrc20Calldata(
    concatBytes(bip.hexToBytes("db64b790"), encU8(5), tagSlot, encU16(0), encU64(0), encU16(0)),
    ctx
  );
  assert.equal(gov5?.isHighRisk, true);
  assert.match(gov5?.riskMessage || "", /30-day Mainnet \/ 1-hour Maranaia timelock.*>1\/3 public veto/i);
  const gov6 = calldataDecoders.decodeFrc20Calldata(
    concatBytes(bip.hexToBytes("db64b790"), encU8(6), tagSlot, encU16(0), encU64(0), encU16(0)),
    ctx
  );
  assert.equal(gov6?.isHighRisk, true);
  assert.match(gov6?.riskMessage || "", /Permanent DAO Proxy Freeze/i);

  assert.equal(calldataDecoders.decodeFrc20Calldata(bip.hexToBytes("0f9f6d74"), ctx)?.isHighRisk, true);
  assert.equal(calldataDecoders.decodeFrc20Calldata(bip.hexToBytes("76e85611"), ctx)?.isHighRisk, true);

  // OracleBridge recognizes new disclosure-bearing calls as high-risk & surfaces decoded disclosure
  const assembledFlp = oracleBridge.assembleAndValidateWriteCall(
    {
      writeSessionId: "ws_flp",
      contractAddress: FLP_MARANAIA,
      methodSignature: "issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)",
      selectorHex: "8b241973",
      calldataHex: bip.bytesToHex(
        concatBytes(
          encU8(2),
          encStr("Liquidity Venue"),
          encDisclosure4("Partner", "Provide liquidity", VALID_URL, VALID_HASH_BYTES),
          encU128(10_000n),
          encBytesU16(new Uint8Array(8))
        )
      ),
    },
    { chainId: 4314 }
  );
  assert.equal(assembledFlp.isHighRisk, true);
  assert.equal(assembledFlp.decodedFrc20?.disclosure?.rationaleUrl, VALID_URL);
  assert.equal(assembledFlp.decodedFrc20?.disclosure?.rationaleHashHex, VALID_HASH_HEX);
});

test("Wave 3 (4): Pre-sign GitHub rationale verification fails closed on mismatch, unavailable, invalid URL, zero hash, and stale binding", async () => {
  const baseDisclosure = {
    recipientName: "Desk Alpha",
    reason: "Tranche 1",
    rationaleUrl: VALID_URL,
    rationaleHashHex: VALID_HASH_HEX,
  };

  // 1. Matched -> verified & allowed
  await withMockFetch(
    async (url, init) => {
      assert.equal(url, "/api/github/rationale");
      assert.equal(JSON.parse(init.body).url, VALID_URL);
      return {
        status: 200,
        body: {
          ok: true,
          sha3_256: VALID_HASH_HEX,
          bytes_len: 128,
          excerpt: "# Rationale\nApproved by governance.",
        },
      };
    },
    async () => {
      const res = await githubRationale.verifyGithubRationaleDisclosure(baseDisclosure);
      assert.equal(res.ok, true);
      assert.equal(res.status, "verified");
      assert.equal(res.computedHashHex, VALID_HASH_HEX);
      assert.equal(res.bytesLen, 128);
      assert.match(res.excerpt || "", /Approved by governance/);
      // Guard passes for exact matching disclosure
      assert.doesNotThrow(() =>
        githubRationale.assertDisclosureVerifiedForSigning(baseDisclosure, res)
      );
      // Guard BLOCKS if verified result is reused against a different disclosure URL/hash!
      assert.throws(
        () =>
          githubRationale.assertDisclosureVerifiedForSigning(
            { ...baseDisclosure, rationaleHashHex: "cd".repeat(32) },
            res
          ),
        /does not match/i
      );
    }
  );

  // 2. SHA3-256 mismatch -> BLOCKED!
  await withMockFetch(
    async () => ({
      status: 200,
      body: {
        ok: true,
        sha3_256: "ff".repeat(32),
        bytes_len: 64,
        excerpt: "Tampered doc",
      },
    }),
    async () => {
      const res = await githubRationale.verifyGithubRationaleDisclosure(baseDisclosure);
      assert.equal(res.ok, false);
      assert.equal(res.status, "mismatch");
      assert.equal(res.computedHashHex, "ff".repeat(32));
      assert.throws(
        () => githubRationale.assertDisclosureVerifiedForSigning(baseDisclosure, res),
        /Signing blocked.*mismatch/i
      );
    }
  );

  // 3. Unavailable (HTTP 404 / 502) -> BLOCKED!
  for (const status of [404, 502]) {
    await withMockFetch(
      async () => ({
        status,
        body: { error: status === 404 ? "rationale document not found on GitHub" : "upstream error" },
      }),
      async () => {
        const res = await githubRationale.verifyGithubRationaleDisclosure(baseDisclosure);
        assert.equal(res.ok, false);
        assert.equal(res.status, "unavailable");
        assert.throws(
          () => githubRationale.assertDisclosureVerifiedForSigning(baseDisclosure, res),
          /Signing blocked/i
        );
      }
    );
  }

  // 4. Invalid URLs & zero hash -> BLOCKED client-side with ZERO network requests!
  let networkCalls = 0;
  await withMockFetch(
    async () => {
      networkCalls += 1;
      return { status: 200, body: { ok: true, sha3_256: VALID_HASH_HEX } };
    },
    async () => {
      const invalidCases = [
        { ...baseDisclosure, rationaleHashHex: "0".repeat(64) },
        { ...baseDisclosure, rationaleUrl: "https://github.com/grexie/fort/blob/main/docs/G1.md" },
        {
          ...baseDisclosure,
          rationaleUrl: `https://github.com/grexie/fort/blob/${VALID_COMMIT.toUpperCase()}/docs/G1.md`,
        },
        {
          ...baseDisclosure,
          rationaleUrl: `https://raw.githubusercontent.com/grexie/fort/${VALID_COMMIT}/docs/G1.md`,
        },
        {
          ...baseDisclosure,
          rationaleUrl: `https://github.com/grexie/fort/blob/${VALID_COMMIT}/docs/../secret.md`,
        },
        { ...baseDisclosure, rationaleUrl: `${VALID_URL}?raw=1` },
        { ...baseDisclosure, rationaleUrl: "https://evil.example/a/b/blob/0123456789abcdef0123456789abcdef01234567/x.md" },
        { ...baseDisclosure, malformed: true },
      ];
      for (const bad of invalidCases) {
        const res = await githubRationale.verifyGithubRationaleDisclosure(bad);
        assert.equal(res.ok, false);
        assert.equal(res.status, "invalid");
        assert.throws(
          () => githubRationale.assertDisclosureVerifiedForSigning(bad, res),
          /Signing blocked/i
        );
      }
      assert.equal(networkCalls, 0, "Invalid URL/hash must fail closed without calling /api/github/rationale");
    }
  );
});

test("Wave 3b (5): Known FIP-120 genesis contracts, GrexieAuthorityRegistry, FortitudeBugBountyPayout & GrantsDAO split/top-up decoders", async () => {
  // 1. Both Mainnet 4134 & Maranaia 4314 GrexieAuthorityRegistryProxy + FortitudeBugBountyProxy registered!
  const gar4134 = tokens.getKnownFortitudeContract(GAR_MAINNET, 4134);
  const gar4314 = tokens.getKnownFortitudeContract(GAR_MARANAIA, 4314);
  const bty4134 = tokens.getKnownFortitudeContract(BTY_MAINNET, 4134);
  const bty4314 = tokens.getKnownFortitudeContract(BTY_MARANAIA, 4314);
  assert.equal(gar4134?.badge, "Authority Registry");
  assert.equal(gar4314?.badge, "Authority Registry");
  assert.equal(bty4134?.badge, "Bug Bounty");
  assert.equal(bty4314?.badge, "Bug Bounty");

  const garCtx = { chainId: 4314, contractAddress: GAR_MARANAIA };
  const btyCtx = { chainId: 4314, contractAddress: BTY_MARANAIA };
  const daoCtx = { chainId: 4314, contractAddress: tokens.FORT_GRANTS_DAO_MARANAIA_ADDR };
  const btyAddrBytes = fortitudeCrypto.decodeFortAddress(BTY_MARANAIA);
  const garAddrBytes = fortitudeCrypto.decodeFortAddress(GAR_MARANAIA);
  const newTag40Bytes = tag40Mod.deriveTag40Bytes(new Uint8Array(32).fill(0x5a), 4314, BTY_MARANAIA);
  const zeroTag40 = new Uint8Array(40);
  const zeroAddr32 = new Uint8Array(32);

  // 2. GrexieAuthorityRegistry — ALL operational & tag40 recovery multisig methods + critical banners!
  const initRecTags = calldataDecoders.decodeFrc20Calldata(
    concatBytes(
      bip.hexToBytes("259116a7"),
      encU8(2),
      encU8(3),
      encBytesU16(new Uint8Array(120).fill(0x11))
    ),
    garCtx
  );
  assert.equal(initRecTags?.action, "GrexieAuthorityRegistry.initRecoveryTags()");
  assert.equal(initRecTags?.isHighRisk, true);
  assert.match(initRecTags?.criticalBanner || "", /2-of-3 normal \/ 3-of-3 emergency/i);

  // proposeAuthorityChangeByTag: PK_SET_DEV_DEST (4) & PK_ROTATE_RECOVERY_TAGS (9) -> unmistakable criticalBanner!
  const propDevDestByTag = calldataDecoders.decodeFrc20Calldata(
    concatBytes(
      bip.hexToBytes("f72598da"),
      encU8(4), // PK_SET_DEV_DEST
      zeroAddr32,
      zeroTag40,
      encBytesU16(new Uint8Array(1601).fill(0x02)),
      encU8(0),
      encU8(0),
      encStr("Rotate Role-0 treasury destination")
    ),
    garCtx
  );
  assert.equal(propDevDestByTag?.action, "GrexieAuthorityRegistry.proposeAuthorityChangeByTag()");
  assert.match(propDevDestByTag?.criticalBanner || "", /CRITICAL TREASURY ALERT.*devTreasuryDestination/i);

  const propRotRecTags = calldataDecoders.decodeFrc20Calldata(
    concatBytes(
      bip.hexToBytes("f72598da"),
      encU8(9), // PK_ROTATE_RECOVERY_TAGS
      zeroAddr32,
      zeroTag40,
      encBytesU16(new Uint8Array(120).fill(0x22)),
      encU8(2),
      encU8(3),
      encStr("Rotate recovery tag40 signers")
    ),
    garCtx
  );
  assert.match(propRotRecTags?.criticalBanner || "", /CRITICAL RECOVERY MULTISIG ALERT/i);

  // proposeEmergencyRotationByTag (0xc7703737) -> unmistakable CRITICAL EMERGENCY ALERT!
  const propEmByTag = calldataDecoders.decodeFrc20Calldata(
    concatBytes(
      bip.hexToBytes("c7703737"),
      encU8(7), // PK_EMERGENCY_ROTATE_OP
      btyAddrBytes,
      newTag40Bytes,
      encBytesU16(new Uint8Array(0)),
      encStr("Emergency hot key compromise response")
    ),
    garCtx
  );
  assert.equal(propEmByTag?.action, "GrexieAuthorityRegistry.proposeEmergencyRotationByTag()");
  assert.equal(propEmByTag?.targetAddress, BTY_MARANAIA);
  assert.equal(propEmByTag?.tag40, fortitudeCrypto.encodeTag40Base36(newTag40Bytes));
  assert.match(propEmByTag?.criticalBanner || "", /CRITICAL EMERGENCY ALERT.*48h Mainnet \/ 10m Maranaia/i);

  // Other GrexieAuthorityRegistry methods
  const garCases = [
    ["approveAuthorityChangeByTag", concatBytes(bip.hexToBytes("319a770c"), encU64(4)), true],
    ["cancelAuthorityChangeByTag", concatBytes(bip.hexToBytes("66f01b25"), encU64(4), encStr("abort")), true],
    ["authorizeExternalCancelByTag", concatBytes(bip.hexToBytes("a3f19161"), btyAddrBytes, VALID_HASH_BYTES), true],
    ["consumeExternalCancelByTag", concatBytes(bip.hexToBytes("485f4921"), VALID_HASH_BYTES), true],
    [
      "proposeAuthorityChange",
      concatBytes(
        bip.hexToBytes("4208b6d1"),
        encU8(5), // PK_ROTATE_RECOVERY
        zeroAddr32,
        zeroTag40,
        encBytesU16(new Uint8Array(32)),
        encU8(2),
        encStr("Rotate ML-DSA recovery keys"),
        encBytesU16(Uint8Array.of(0, 1)),
        encBytesU16(new Uint8Array(16))
      ),
      true,
    ],
    [
      "proposeEmergencyRotation",
      concatBytes(
        bip.hexToBytes("cc67783b"),
        encU8(8), // PK_EMERGENCY_ROTATE_DEV_DEST
        zeroAddr32,
        zeroTag40,
        encBytesU16(new Uint8Array(1601).fill(0x02)),
        encStr("Emergency treasury dest rotation"),
        encBytesU16(Uint8Array.of(0, 1, 2)),
        encBytesU16(new Uint8Array(24))
      ),
      true,
    ],
    ["executeAuthorityChange", concatBytes(bip.hexToBytes("fe674eb2"), encU64(4)), true],
    [
      "cancelAuthorityChange",
      concatBytes(
        bip.hexToBytes("59873ca8"),
        encU64(4),
        encStr("cancelled"),
        encBytesU16(Uint8Array.of(0, 1)),
        encBytesU16(new Uint8Array(16))
      ),
      true,
    ],
    [
      "verifyAndRecordRecoveryCancel",
      concatBytes(
        bip.hexToBytes("a27719e2"),
        VALID_HASH_BYTES,
        encBytesU16(Uint8Array.of(0, 1)),
        encBytesU16(new Uint8Array(16))
      ),
      true,
    ],
  ];
  for (const [fnName, payload, expectedRisk] of garCases) {
    const dec = calldataDecoders.decodeFrc20Calldata(payload, garCtx);
    assert.equal(dec?.action, `GrexieAuthorityRegistry.${fnName}()`);
    assert.equal(dec?.contractFamily, "GrexieAuthorityRegistry");
    assert.equal(dec?.isHighRisk, expectedRisk);
    if (fnName === "proposeAuthorityChange" || fnName === "proposeEmergencyRotation") {
      assert.ok(dec?.criticalBanner, `Expected criticalBanner on ${fnName}`);
    }
  }

  // 3. FortitudeBugBountyPayout — scheduleTip & publishPayout disclosure + ALL bounty methods!
  const tipAmount = 1_500n * 10n ** 18n;
  const schedTipPayload = concatBytes(
    bip.hexToBytes("c9190117"),
    zeroAddr32, // standalone reportCommitmentOrZero
    encBytes32Arr([]),
    encU64(0),
    zeroAddr32,
    new Uint8Array(32).fill(0x77), // recipientCommitment
    encU8(1), // Post-Mainnet Bucket
    encU128(tipAmount),
    encU64(42),
    encDisclosure4("", "Outstanding fuzzing harness contribution", VALID_URL, VALID_HASH_BYTES),
    encBytesU16(new Uint8Array(32).fill(0xaa))
  );
  const decTip = calldataDecoders.decodeFrc20Calldata(schedTipPayload, btyCtx);
  assert.equal(decTip?.action, "FortitudeBugBountyPayout.scheduleTip()");
  assert.equal(decTip?.contractFamily, "FortitudeBugBountyPayout");
  assert.equal(decTip?.isHighRisk, true);
  assert.equal(decTip?.rawAmount, tipAmount);
  assert.equal(decTip?.disclosure?.recipientName, "anonymous researcher");
  assert.equal(decTip?.disclosure?.reason, "Outstanding fuzzing harness contribution");
  assert.equal(decTip?.disclosure?.rationaleUrl, VALID_URL);
  assert.equal(decTip?.disclosure?.rationaleHashHex, VALID_HASH_HEX);

  // Per-bucket Tip Cap Split: bucket=0 (Pre-Mainnet) up to 10,000 FORT; bucket=1 (Post-Mainnet) up to 5,000 FORT!
  const makeTipPayload = (bucket, amt) =>
    concatBytes(
      bip.hexToBytes("c9190117"),
      zeroAddr32,
      encBytes32Arr([]),
      encU64(0),
      zeroAddr32,
      new Uint8Array(32).fill(0x77),
      encU8(bucket),
      encU128(amt),
      encU64(43),
      encDisclosure4("Contributor", "Tip cap split test", VALID_URL, VALID_HASH_BYTES),
      encBytesU16(new Uint8Array(32).fill(0xaa))
    );
  const preTipOk = calldataDecoders.decodeFrc20Calldata(
    makeTipPayload(0, 10_000n * 10n ** 18n),
    btyCtx
  );
  assert.match(preTipOk?.riskMessage || "", /<= 10,000 FORT cap/i);
  assert.ok(!/exceeds 10,000 FORT/i.test(preTipOk?.riskMessage || ""));
  const preTipOver = calldataDecoders.decodeFrc20Calldata(
    makeTipPayload(0, 10_001n * 10n ** 18n),
    btyCtx
  );
  assert.match(preTipOver?.riskMessage || "", /exceeds 10,000 FORT MAX_PRE_MAINNET_TIP_FORT/i);

  const postTipOk = calldataDecoders.decodeFrc20Calldata(
    makeTipPayload(1, 5_000n * 10n ** 18n),
    btyCtx
  );
  assert.match(postTipOk?.riskMessage || "", /<= 5,000 FORT cap/i);
  assert.ok(!/exceeds 5,000 FORT/i.test(postTipOk?.riskMessage || ""));
  const postTipOver = calldataDecoders.decodeFrc20Calldata(
    makeTipPayload(1, 5_001n * 10n ** 18n),
    btyCtx
  );
  assert.match(postTipOver?.riskMessage || "", /exceeds 5,000 FORT MAX_POST_MAINNET_TIP_FORT/i);

  // Verify pre-sign GitHub rationale verification works end-to-end on decoded scheduleTip disclosure!
  await withMockFetch(
    async () => ({
      status: 200,
      body: { ok: true, sha3_256: VALID_HASH_HEX, bytes_len: 96, excerpt: "# Tip Rationale" },
    }),
    async () => {
      const tipVer = await githubRationale.verifyGithubRationaleDisclosure(decTip.disclosure);
      assert.equal(tipVer.ok, true);
      assert.doesNotThrow(() =>
        githubRationale.assertDisclosureVerifiedForSigning(decTip.disclosure, tipVer)
      );
    }
  );
  await withMockFetch(
    async () => ({
      status: 200,
      body: { ok: true, sha3_256: "ee".repeat(32), bytes_len: 96, excerpt: "Tampered" },
    }),
    async () => {
      const tipBad = await githubRationale.verifyGithubRationaleDisclosure(decTip.disclosure);
      assert.equal(tipBad.ok, false);
      assert.throws(
        () => githubRationale.assertDisclosureVerifiedForSigning(decTip.disclosure, tipBad),
        /Signing blocked/i
      );
    }
  );

  // publishPayout (0x4c1214cd) ALSO extracts full 4-field disclosure requiring GitHub verification!
  const pubPayoutPayload = concatBytes(
    bip.hexToBytes("4c1214cd"),
    encU64(9),
    encDisclosure4("Alice Researcher", "Critical VM soundness fix", VALID_URL, VALID_HASH_BYTES),
    encU8(5), // Critical
    encStr("commit:abcdef"),
    encBytesU16(new Uint8Array(16).fill(0x33)),
    new Uint8Array(32).fill(0x01),
    new Uint8Array(32).fill(0x02),
    new Uint8Array(32).fill(0x03),
    new Uint8Array(32).fill(0x04),
    new Uint8Array(32).fill(0x05),
    encBytesU16(new Uint8Array(32).fill(0xbb))
  );
  const decPubPayout = calldataDecoders.decodeFrc20Calldata(pubPayoutPayload, btyCtx);
  assert.equal(decPubPayout?.action, "FortitudeBugBountyPayout.publishPayout()");
  assert.equal(decPubPayout?.grantId, 9n);
  assert.equal(decPubPayout?.label, "Critical");
  assert.equal(decPubPayout?.disclosure?.recipientName, "Alice Researcher");
  assert.equal(decPubPayout?.disclosure?.rationaleUrl, VALID_URL);
  assert.equal(decPubPayout?.disclosure?.rationaleHashHex, VALID_HASH_HEX);

  // All remaining FortitudeBugBountyPayout methods
  const btyCases = [
    ["topUpPostMainnet", bip.hexToBytes("2d035d66")],
    ["topUpFromDao", concatBytes(bip.hexToBytes("b3ac003e"), encU8(1))],
    ["syncBountyVesting", bip.hexToBytes("97c7176b")],
    [
      "importPreMainnetAnchors",
      concatBytes(bip.hexToBytes("84d44f24"), encBytesU16(new Uint8Array(64)), encBytesU16(new Uint8Array(16))),
    ],
    [
      "finalizePreMainnetImport",
      concatBytes(bip.hexToBytes("a05f3e39"), encU32(42), encStr(VALID_URL), VALID_HASH_BYTES, encBytesU16(new Uint8Array(16))),
    ],
    [
      "anchorReports",
      concatBytes(bip.hexToBytes("054be128"), VALID_HASH_BYTES, encU32(5), encBytesU16(new Uint8Array(16))),
    ],
    [
      "schedulePayout",
      concatBytes(
        bip.hexToBytes("ffaaf991"),
        VALID_HASH_BYTES,
        new Uint8Array(32).fill(0x09),
        encBytes32Arr([new Uint8Array(32).fill(0x08)]),
        encU64(0),
        encBool(true),
        encU8(5),
        encU128(5_000n * 10n ** 18n),
        new Uint8Array(32).fill(0x01),
        new Uint8Array(32).fill(0x02),
        new Uint8Array(32).fill(0x03),
        new Uint8Array(32).fill(0x04),
        encBytesU16(new Uint8Array(16))
      ),
    ],
    [
      "authorizeBatch",
      concatBytes(bip.hexToBytes("b219822c"), encBytesU16(concatBytes(encU64(1), encU64(2))), encU64(0), encBytesU16(new Uint8Array(16))),
    ],
    [
      "cancelPayout",
      concatBytes(bip.hexToBytes("e63c4665"), encU64(1), encStr("duplicate"), encU8(0), encBytesU16(new Uint8Array(0)), encBytesU16(new Uint8Array(0))),
    ],
    [
      "authorizeTipBatch",
      concatBytes(bip.hexToBytes("7e334549"), encBytesU16(encU64(1)), encU64(0), encBytesU16(new Uint8Array(16))),
    ],
    [
      "cancelTip",
      concatBytes(bip.hexToBytes("7414f525"), encU64(1), encStr("duplicate"), encU8(2), encBytesU16(Uint8Array.of(0, 1)), encBytesU16(new Uint8Array(16))),
    ],
    ["scheduleRewardTable", concatBytes(bip.hexToBytes("4b870277"), encBytesU16(new Uint8Array(32)))],
    ["executeRewardTable", bip.hexToBytes("7059df1a")],
    ["scheduleBackendKeyRotation", concatBytes(bip.hexToBytes("63d90e36"), encBytesU16(new Uint8Array(32)))],
    ["executeBackendKeyRotation", bip.hexToBytes("ddd32c1f")],
    [
      "scheduleUpgrade",
      concatBytes(bip.hexToBytes("73df419d"), garAddrBytes, encStr(VALID_URL), encStr("v0.9.6 audit fix"), encStr(VALID_URL), encU32(2)),
    ],
    ["executeUpgrade", bip.hexToBytes("80f9f23f")],
    [
      "closePreMainnetReport",
      concatBytes(
        bip.hexToBytes("0a3615a7"),
        VALID_HASH_BYTES,
        encU8(1),
        encBytesU16(new Uint8Array(32).fill(0xcd))
      ),
    ],
  ];
  for (const [fnName, payload] of btyCases) {
    const dec = calldataDecoders.decodeFrc20Calldata(payload, btyCtx);
    assert.equal(dec?.action, `FortitudeBugBountyPayout.${fnName}()`);
    assert.equal(dec?.contractFamily, "FortitudeBugBountyPayout");
    if (fnName === "scheduleUpgrade" || fnName === "executeUpgrade") {
      assert.ok(dec?.criticalBanner, `Expected criticalBanner on ${fnName}`);
    }
  }

  // 4. FortitudeGrantsDAO — proposeBountyTopUp (k == 8) & submitProposalWithSplit (wallet % vs contract %)!
  const topUpAmt = 50_000n * 10n ** 18n;
  const decTopUp = calldataDecoders.decodeFrc20Calldata(
    concatBytes(bip.hexToBytes("7496cfb5"), encU8(3), encU128(topUpAmt), encU8(1)),
    daoCtx
  );
  assert.equal(decTopUp?.action, "FortitudeGrantsDAO.proposeBountyTopUp()");
  assert.equal(decTopUp?.isHighRisk, true);
  assert.equal(decTopUp?.rawAmount, topUpAmt);
  assert.match(decTopUp?.summary || "", /k == 8.*Post-Mainnet Bucket.*Pool #3/i);

  const splitAmt = 100_000n * 10n ** 18n;
  const decSplit = calldataDecoders.decodeFrc20Calldata(
    concatBytes(
      bip.hexToBytes("275a38d1"),
      encU8(1), // pool 1
      encStr("Audit Tooling Grant"),
      encStr(VALID_URL),
      VALID_HASH_BYTES,
      encU128(splitAmt),
      encU16(2000), // upfront
      encU64(0), // cliff
      encU64(86_400_000), // vest
      encU8(2), // milestones
      zeroAddr32, // sc
      encU128(0n), // fee
      encU128(0n), // ep
      btyAddrBytes, // contractRecipient
      encU16(3500), // 35.00% smart contract / 65.00% wallet!
      encBytesU16(bip.hexToBytes("2d035d66")) // topUpPostMainnet()
    ),
    daoCtx
  );
  assert.equal(decSplit?.action, "FortitudeGrantsDAO.submitProposalWithSplit()");
  assert.equal(decSplit?.targetAddress, BTY_MARANAIA);
  assert.equal(decSplit?.rawAmount, splitAmt);
  assert.match(decSplit?.summary || "", /65\.00% applicant wallet \/ 35\.00% smart contract/i);
  assert.ok((decSplit?.summary || "").includes(BTY_MARANAIA));
  assert.equal(decSplit?.trailingBytes, 0);

  // 5. [I-1]: Multi-passkey local mirror lookup returns exact credential record on shared browser
  const store = new Map();
  const prevLS = globalThis.localStorage;
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  try {
    const recA = {
      vaultId: "vault_a",
      credentialId: "cred_a",
      envelope: { scheme: "prf", iv: "aa", ct: "bb" },
      updatedAt: 2000,
    };
    const recB = {
      vaultId: "vault_b",
      credentialId: "cred_b",
      envelope: { scheme: "prf", iv: "cc", ct: "dd" },
      updatedAt: 3000,
    };
    vaultApi.saveLocalVaultRecord(recA);
    vaultApi.saveLocalVaultRecord(recB); // overwrites shared LOCAL_VAULT_KEY
    assert.equal(vaultApi.loadLocalVaultRecord()?.credentialId, "cred_b");
    assert.equal(vaultApi.loadLocalVaultRecordForCredential("cred_a")?.vaultId, "vault_a");
    assert.equal(vaultApi.loadLocalVaultRecordForCredential("cred_b")?.vaultId, "vault_b");
    assert.equal(vaultApi.loadLocalVaultRecordForCredential("cred_missing"), null);
  } finally {
    globalThis.localStorage = prevLS;
  }
  const appSource = fs.readFileSync(path.resolve("src/App.tsx"), "utf8");
  assert.ok(
    appSource.includes("loadLocalVaultRecordForCredential(stored.credentialId)"),
    "[I-1] App.tsx session resume MUST use loadLocalVaultRecordForCredential(stored.credentialId)"
  );
});
