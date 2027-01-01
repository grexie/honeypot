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

const tag40Mod = await import(pathToFileURL(path.join(compiledDir, "crypto/tag40.js")).href);
const fortMod = await import(pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href);
const bipMod = await import(pathToFileURL(path.join(compiledDir, "crypto/bip.js")).href);
const decodersMod = await import(
  pathToFileURL(path.join(compiledDir, "services/calldataDecoders.js")).href
);
const networksMod = await import(
  pathToFileURL(path.join(compiledDir, "services/networks.js")).href
);
const tokensMod = await import(pathToFileURL(path.join(compiledDir, "services/tokens.js")).href);
const wcGuardMod = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const wcMod = await import(pathToFileURL(path.join(compiledDir, "services/walletConnect.js")).href);
const tag40ReqMod = await import(
  pathToFileURL(path.join(compiledDir, "services/tag40Request.js")).href
);
const analyticsMod = await import(
  pathToFileURL(path.join(compiledDir, "services/analytics.js")).href
);
const consoleMod = await import(
  pathToFileURL(path.join(compiledDir, "services/consoleSanitizer.js")).href
);

const { bytesToHex, hexToBytes } = bipMod;

const V094_MARANAIA_GENESIS = "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7";
const DAO_4314 = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
const ADVISORY_4314 = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
const INVESTOR_4314 = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";

const CROSS_LANG_VECTORS = [
  {
    name: "DAO 4314",
    chainId: 4314,
    contract: DAO_4314,
    rawHex: "39a81709cb75a268b8fd282e9135b814657c1a797672483130e9ef31e8595e7a",
    expectedTag40: "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l",
  },
  {
    name: "Advisory 4314",
    chainId: 4314,
    contract: ADVISORY_4314,
    rawHex: "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b",
    expectedTag40: "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse",
  },
  {
    name: "Investor 4314",
    chainId: 4314,
    contract: INVESTOR_4314,
    rawHex: "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a",
    expectedTag40: "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc",
  },
];

function concat(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u16le(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

function u128le(n) {
  let v = BigInt(n);
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

function fip4String(s) {
  const enc = new TextEncoder().encode(s);
  return concat(u16le(enc.length), enc);
}

function fip4Bytes(b) {
  return concat(u32le(b.length), b);
}

test("v0.9.4 tag40: cross-language Rust test vectors match byte-for-byte & malformed/mismatched tags fail", () => {
  for (const v of CROSS_LANG_VECTORS) {
    const raw = hexToBytes(v.rawHex);
    const derived = tag40Mod.deriveTag40Bytes(raw, v.chainId, v.contract);
    assert.equal(derived.length, 40, `${v.name}: tag40 must be 40 bytes`);
    const encoded = tag40Mod.encodeTag40Base36(derived);
    assert.equal(encoded.length, 65, `${v.name}: Base36 tag40 must be 65 chars`);
    assert.equal(encoded, v.expectedTag40, `${v.name}: Base36 mismatch vs Rust vector`);

    assert.equal(tag40Mod.verifyTag40Bytes(derived, v.chainId, v.contract), true);
    assert.equal(tag40Mod.verifyTag40BytesNonZero(derived, v.chainId, v.contract), true);
    assert.equal(tag40Mod.isValidTag40ForContract(encoded, v.chainId, v.contract), true);

    // Roundtrip decode with checksum verification
    const decoded = tag40Mod.decodeTag40Base36(encoded, v.chainId, v.contract);
    assert.equal(bytesToHex(decoded), bytesToHex(derived));

    // Uppercase input accepted & case-insensitive
    const decodedUpper = tag40Mod.parseFortTag40(encoded.toUpperCase(), v.chainId, v.contract);
    assert.equal(bytesToHex(decodedUpper), bytesToHex(derived));

    // 80-char hex accepted when checksum valid
    const decodedHex = tag40Mod.parseFortTag40(`0x${bytesToHex(derived)}`, v.chainId, v.contract);
    assert.equal(bytesToHex(decodedHex), bytesToHex(derived));

    // Wrong chain rejected
    assert.equal(tag40Mod.verifyTag40Bytes(derived, 4134, v.contract), false);
    assert.throws(() => tag40Mod.parseFortTag40(encoded, 4134, v.contract));

    // Wrong contract rejected
    const otherContract = v.contract === DAO_4314 ? ADVISORY_4314 : DAO_4314;
    assert.equal(tag40Mod.verifyTag40Bytes(derived, v.chainId, otherContract), false);
    assert.throws(() => tag40Mod.parseFortTag40(encoded, v.chainId, otherContract));

    // Single-character typo rejected
    const lastChar = encoded.endsWith("0") ? "1" : "0";
    const mutated = encoded.slice(0, -1) + lastChar;
    assert.equal(tag40Mod.isValidTag40ForContract(mutated, v.chainId, v.contract), false);
    assert.throws(() => tag40Mod.decodeTag40Base36(mutated, v.chainId, v.contract));
  }

  // Zero sentinel `[0; 40]`
  const zeroBytes = new Uint8Array(40);
  const zeroStr = "ft1" + "0".repeat(62);
  assert.equal(tag40Mod.encodeTag40Base36(zeroBytes), zeroStr);
  assert.equal(tag40Mod.verifyTag40Bytes(zeroBytes, 4314, DAO_4314), true);
  assert.equal(tag40Mod.verifyTag40BytesNonZero(zeroBytes, 4314, DAO_4314), false);

  // Malformed zero `[0; 32] || nonzero` MUST be rejected
  const badZero = new Uint8Array(40);
  badZero[39] = 1;
  assert.equal(tag40Mod.verifyTag40Bytes(badZero, 4314, DAO_4314), false);

  // Base36 overflow (> 2^320 - 1) rejected
  assert.throws(() => tag40Mod.decodeTag40Base36Unchecked("ft1" + "z".repeat(62)));

  // Reject bare 64-hex tag32 and fort1... addresses in parseFortTag40
  assert.throws(
    () => tag40Mod.parseFortTag40(CROSS_LANG_VECTORS[0].rawHex, 4314, DAO_4314),
    /tag32/i
  );
  assert.throws(
    () => tag40Mod.parseFortTag40(DAO_4314, 4314, DAO_4314),
    /fort1/i
  );
});

test("v0.9.4 networks & known contracts: Maranaia 4314 genesis hash and DAO/Advisory/Investor registry", () => {
  const maranaia = networksMod.DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
  assert.ok(maranaia);
  assert.equal(maranaia.chainId, 4314);
  assert.equal(maranaia.genesisHash, V094_MARANAIA_GENESIS);

  assert.equal(tokensMod.getKnownFortitudeContract(DAO_4314, 4314)?.badge, "Grants DAO");
  assert.equal(tokensMod.getKnownFortitudeContract(ADVISORY_4314, 4314)?.badge, "Advisory Pool");
  assert.equal(tokensMod.getKnownFortitudeContract(INVESTOR_4314, 4314)?.badge, "Investor Pool");
  assert.equal(
    tokensMod.getKnownFortitudeContract(tokensMod.DEFAULT_FORT_TFRC20_ADDR, 4314)?.badge,
    "tFRC20"
  );
});

test("v0.9.4 calldataDecoders: exact FIP-4 selectors and clear-signing for FRC-20, VestingPool, GrantsDAO & AliasRegistry", () => {
  const expectedSelectors = [
    ["balanceOf(tag40)", "900a5b6b"],
    ["transfer(tag40,uint256)", "0983a48d"],
    ["approve(tag40,uint256)", "3ae532dd"],
    ["allowance(tag40,tag40)", "c6a48dc1"],
    ["transferFrom(tag40,tag40,uint256)", "62bc3bd8"],
    ["transferAndCall(address,uint256,bytes)", "5c766278"],
    ["faucetDrip(tag40)", "a731138a"],
    ["transferAdmin(tag40)", "25e34ebb"],
    ["acceptAdmin()", "e162ada1"],
    ["addByAddress(address,uint128,string)", "cb36a1c2"],
    ["addByTag(tag40,uint128,string)", "589076ad"],
    ["addBeneficiariesBatch(bytes)", "d113cae2"],
    ["removeBeneficiary(u64)", "1fb4a634"],
    ["bindBeneficiaryWallet(address,bytes,bytes)", "0a72d787"],
    ["claimVested(u64,uint128,bytes)", "e4530fe0"],
    ["bindAndClaimVested(u64,bytes,bytes,uint128,bytes)", "66fd7de5"],
    ["poolInfo()", "7d02e6c7"],
    ["boundTagOf(address)", "527b66f8"],
    ["transferGrantAuthority(tag40)", "b8e1ea4e"],
    ["setReputation(tag40,u16,u64,u16)", "c5191f97"],
    ["slashValidatorStanding(tag40)", "39beeb69"],
    ["syncDecayedReputation(tag40)", "987e3d74"],
    ["proposeGovAction(u8,tag40,u16,u64,u16)", "db64b790"],
    ["setModerator(tag40,bool)", "730e879e"],
    ["setProposalBlacklist(tag40,bool)", "d5da03cb"],
    ["proposeOwnership(bytes32,tag40)", "d314cbd8"],
  ];
  for (const [sig, want] of expectedSelectors) {
    assert.equal(bytesToHex(fortMod.fip4Selector(sig)), want, `selector mismatch for ${sig}`);
  }

  const daoTag = tag40Mod.decodeTag40Base36(CROSS_LANG_VECTORS[0].expectedTag40, 4314, DAO_4314);
  const advTag = tag40Mod.decodeTag40Base36(CROSS_LANG_VECTORS[1].expectedTag40, 4314, ADVISORY_4314);
  const invTag = tag40Mod.decodeTag40Base36(CROSS_LANG_VECTORS[2].expectedTag40, 4314, INVESTOR_4314);
  const daoAddrBytes = fortMod.decodeFortAddress(DAO_4314);

  // FRC-20 transfer(tag40,uint256)
  const xferCall = fortMod.encodeFrc20TransferTag40(daoTag, 12345n);
  const decXfer = decodersMod.decodeFrc20Calldata(xferCall, {
    chainId: 4314,
    contractAddress: DAO_4314,
  });
  assert.equal(decXfer?.action, "FRC-20 transfer()");
  assert.equal(decXfer?.contractFamily, "FRC-20");
  assert.equal(decXfer?.tag40, CROSS_LANG_VECTORS[0].expectedTag40);
  assert.equal(decXfer?.rawAmount, 12345n);
  assert.equal(decXfer?.tag40ChecksumValid, true);
  assert.equal(decXfer?.isHighRisk, false);

  // FRC-20 transfer with mismatched contract flags HIGH RISK checksum error!
  const decWrongContract = decodersMod.decodeFrc20Calldata(xferCall, {
    chainId: 4314,
    contractAddress: ADVISORY_4314,
  });
  assert.equal(decWrongContract?.tag40ChecksumValid, false);
  assert.equal(decWrongContract?.isHighRisk, true);
  assert.match(decWrongContract?.riskMessage || "", /checksum does NOT match/i);

  // FRC-20 approve(tag40,uint256) unlimited
  const maxU256 = (1n << 256n) - 1n;
  const appCall = fortMod.encodeFrc20ApproveTag40(daoTag, maxU256);
  const decApp = decodersMod.decodeFrc20Calldata(appCall, {
    chainId: 4314,
    contractAddress: DAO_4314,
  });
  assert.equal(decApp?.action, "FRC-20 approve()");
  assert.equal(decApp?.isUnlimited, true);
  assert.equal(decApp?.isHighRisk, true);

  // FRC-20 transferFrom(tag40,tag40,uint256) & allowance(tag40,tag40) & faucetDrip(tag40) & transferAndCall
  const decTf = decodersMod.decodeFrc20Calldata(
    fortMod.encodeFrc20TransferFromTag40(advTag, invTag, 99n)
  );
  assert.equal(decTf?.action, "FRC-20 transferFrom()");
  assert.equal(decTf?.fromTag40, CROSS_LANG_VECTORS[1].expectedTag40);
  assert.equal(decTf?.tag40, CROSS_LANG_VECTORS[2].expectedTag40);
  assert.equal(decTf?.rawAmount, 99n);

  const decAllow = decodersMod.decodeFrc20Calldata(
    fortMod.encodeFrc20AllowanceTag40(advTag, invTag)
  );
  assert.equal(decAllow?.action, "FRC-20 allowance()");
  assert.equal(decAllow?.fromTag40, CROSS_LANG_VECTORS[1].expectedTag40);
  assert.equal(decAllow?.tag40, CROSS_LANG_VECTORS[2].expectedTag40);

  const decDrip = decodersMod.decodeFrc20Calldata(fortMod.encodeFrc20FaucetDripTag40(daoTag));
  assert.equal(decDrip?.action, "FRC-20 faucetDrip()");
  assert.equal(decDrip?.tag40, CROSS_LANG_VECTORS[0].expectedTag40);

  const decTac = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("transferAndCall(address,uint256,bytes)"),
      daoAddrBytes,
      fortMod.u256le(500n),
      fip4Bytes(new Uint8Array([1, 2, 3]))
    )
  );
  assert.equal(decTac?.action, "FRC-20 transferAndCall()");
  assert.equal(decTac?.targetAddress, DAO_4314);
  assert.equal(decTac?.rawAmount, 500n);

  // GrexieVestingPool decoders
  const decVestAdmin = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("transferAdmin(tag40)"), advTag),
    { chainId: 4314, contractAddress: ADVISORY_4314 }
  );
  assert.equal(decVestAdmin?.contractFamily, "GrexieVestingPool");
  assert.equal(decVestAdmin?.action, "GrexieVestingPool.transferAdmin()");
  assert.equal(decVestAdmin?.tag40, CROSS_LANG_VECTORS[1].expectedTag40);
  assert.equal(decVestAdmin?.isHighRisk, true);
  assert.equal(decVestAdmin?.tag40ChecksumValid, true);

  assert.equal(
    decodersMod.decodeFrc20Calldata(fortMod.fip4Selector("acceptAdmin()"))?.action,
    "GrexieVestingPool.acceptAdmin()"
  );
  assert.equal(
    decodersMod.decodeFrc20Calldata(fortMod.fip4Selector("poolInfo()"))?.action,
    "GrexieVestingPool.poolInfo()"
  );
  assert.equal(
    decodersMod.decodeFrc20Calldata(
      concat(fortMod.fip4Selector("boundTagOf(address)"), daoAddrBytes)
    )?.targetAddress,
    DAO_4314
  );

  const decAddAddr = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("addByAddress(address,uint128,string)"),
      daoAddrBytes,
      u128le(1000n),
      fip4String("Advisor A")
    )
  );
  assert.equal(decAddAddr?.action, "GrexieVestingPool.addByAddress()");
  assert.equal(decAddAddr?.targetAddress, DAO_4314);
  assert.equal(decAddAddr?.rawAmount, 1000n);
  assert.equal(decAddAddr?.label, "Advisor A");

  const decAddTag = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("addByTag(tag40,uint128,string)"),
      advTag,
      u128le(2000n),
      fip4String("Advisor B")
    ),
    { chainId: 4314, contractAddress: ADVISORY_4314 }
  );
  assert.equal(decAddTag?.action, "GrexieVestingPool.addByTag()");
  assert.equal(decAddTag?.tag40, CROSS_LANG_VECTORS[1].expectedTag40);
  assert.equal(decAddTag?.rawAmount, 2000n);
  assert.equal(decAddTag?.label, "Advisor B");
  assert.equal(decAddTag?.tag40ChecksumValid, true);

  const decBatch = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("addBeneficiariesBatch(bytes)"), fip4Bytes(new Uint8Array(64)))
  );
  assert.equal(decBatch?.action, "GrexieVestingPool.addBeneficiariesBatch()");
  assert.equal(decBatch?.isHighRisk, true);

  const decRem = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("removeBeneficiary(u64)"), u64le(7n))
  );
  assert.equal(decRem?.action, "GrexieVestingPool.removeBeneficiary()");
  assert.equal(decRem?.grantId, 7n);
  assert.equal(decRem?.isHighRisk, true);

  const decBind = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("bindBeneficiaryWallet(address,bytes,bytes)"),
      daoAddrBytes,
      fip4Bytes(new Uint8Array(10)),
      fip4Bytes(new Uint8Array(12))
    )
  );
  assert.equal(decBind?.action, "GrexieVestingPool.bindBeneficiaryWallet()");
  assert.equal(decBind?.targetAddress, DAO_4314);

  const decClaim = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("claimVested(u64,uint128,bytes)"),
      u64le(3n),
      u128le(5000n),
      fip4Bytes(new Uint8Array(32))
    )
  );
  assert.equal(decClaim?.action, "GrexieVestingPool.claimVested()");
  assert.equal(decClaim?.grantId, 3n);
  assert.equal(decClaim?.rawAmount, 5000n);

  const decBindClaim = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("bindAndClaimVested(u64,bytes,bytes,uint128,bytes)"),
      u64le(4n),
      fip4Bytes(new Uint8Array(8)),
      fip4Bytes(new Uint8Array(8)),
      u128le(9000n),
      fip4Bytes(new Uint8Array(16))
    )
  );
  assert.equal(decBindClaim?.action, "GrexieVestingPool.bindAndClaimVested()");
  assert.equal(decBindClaim?.grantId, 4n);
  assert.equal(decBindClaim?.rawAmount, 9000n);

  // FortitudeGrantsDAO decoders
  const decAuth = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("transferGrantAuthority(tag40)"), daoTag),
    { chainId: 4314, contractAddress: DAO_4314 }
  );
  assert.equal(decAuth?.contractFamily, "FortitudeGrantsDAO");
  assert.equal(decAuth?.action, "FortitudeGrantsDAO.transferGrantAuthority()");
  assert.equal(decAuth?.isHighRisk, true);
  assert.equal(decAuth?.tag40ChecksumValid, true);

  const decSetRep = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("setReputation(tag40,u16,u64,u16)"),
      daoTag,
      u16le(300),
      u64le(123456n),
      u16le(50)
    )
  );
  assert.equal(decSetRep?.action, "FortitudeGrantsDAO.setReputation()");
  assert.equal(decSetRep?.tag40, CROSS_LANG_VECTORS[0].expectedTag40);
  assert.equal(decSetRep?.isHighRisk, true);

  assert.equal(
    decodersMod.decodeFrc20Calldata(
      concat(fortMod.fip4Selector("slashValidatorStanding(tag40)"), daoTag)
    )?.action,
    "FortitudeGrantsDAO.slashValidatorStanding()"
  );
  assert.equal(
    decodersMod.decodeFrc20Calldata(
      concat(fortMod.fip4Selector("syncDecayedReputation(tag40)"), daoTag)
    )?.action,
    "FortitudeGrantsDAO.syncDecayedReputation()"
  );
  const decGov = decodersMod.decodeFrc20Calldata(
    concat(
      fortMod.fip4Selector("proposeGovAction(u8,tag40,u16,u64,u16)"),
      new Uint8Array([1]),
      daoTag,
      u16le(100),
      u64le(55n),
      u16le(20)
    )
  );
  assert.equal(decGov?.action, "FortitudeGrantsDAO.proposeGovAction()");
  assert.equal(decGov?.tag40, CROSS_LANG_VECTORS[0].expectedTag40);

  const decMod = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("setModerator(tag40,bool)"), daoTag, new Uint8Array([1]))
  );
  assert.equal(decMod?.action, "FortitudeGrantsDAO.setModerator()");
  assert.equal(decMod?.boolFlag, true);
  assert.equal(decMod?.isHighRisk, true);

  const decBlk = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("setProposalBlacklist(tag40,bool)"), daoTag, new Uint8Array([1]))
  );
  assert.equal(decBlk?.action, "FortitudeGrantsDAO.setProposalBlacklist()");
  assert.equal(decBlk?.boolFlag, true);
  assert.equal(decBlk?.isHighRisk, true);

  // FRC135AliasRegistry
  const nodeHash = new Uint8Array(32).fill(0xab);
  const decAlias = decodersMod.decodeFrc20Calldata(
    concat(fortMod.fip4Selector("proposeOwnership(bytes32,tag40)"), nodeHash, daoTag)
  );
  assert.equal(decAlias?.contractFamily, "FRC135AliasRegistry");
  assert.equal(decAlias?.action, "FRC135AliasRegistry.proposeOwnership()");
  assert.equal(decAlias?.nodeHashHex, "ab".repeat(32));
  assert.equal(decAlias?.tag40, CROSS_LANG_VECTORS[0].expectedTag40);
  assert.equal(decAlias?.isHighRisk, true);
});

test("WalletConnect fort_getTag40 & fort_getContractTag registration and strict parameter validation", () => {
  assert.ok(wcMod.DEFAULT_WC_METHODS.includes("fort_getTag40"));
  assert.ok(wcMod.DEFAULT_WC_METHODS.includes("fort_getContractTag"));

  const ok4314 = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:4314",
    paramObj: { contract: ADVISORY_4314, chainId: 4314, label: "Vesting Portal" },
  });
  assert.equal(ok4314.ok, true);
  assert.equal(ok4314.contract, ADVISORY_4314);
  assert.equal(ok4314.chainId, 4314);
  assert.equal(ok4314.label, "Vesting Portal");

  const ok4134 = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:4134",
    paramObj: { contract_address: tokensMod.FORT_GRANTS_DAO_MAINNET_ADDR },
  });
  assert.equal(ok4134.ok, true);
  assert.equal(ok4134.chainId, 4134);

  // Conflicting contract fields rejected
  const badConflict = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:4314",
    paramObj: { contract: ADVISORY_4314, contract_address: INVESTOR_4314 },
  });
  assert.equal(badConflict.ok, false);

  // Chain mismatch between WC chainId and param chainId rejected
  const badChainMismatch = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:4314",
    paramObj: { contract: ADVISORY_4314, chainId: 4134 },
  });
  assert.equal(badChainMismatch.ok, false);

  // Unsupported chain rejected
  const badChain = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:9999",
    paramObj: { contract: ADVISORY_4314 },
  });
  assert.equal(badChain.ok, false);

  // Invalid contract rejected
  const badContract = wcGuardMod.validateFortGetTag40Request({
    reqChainId: "fortitude:4314",
    paramObj: { contract: "0x1234567890abcdef" },
  });
  assert.equal(badContract.ok, false);
});

test("Deep-linked tag40 requests: URL extraction, aliases, SSRF blocking, scrubbing & same-origin /api/tag40/deliver relay", async () => {
  const validSearch =
    `?action=request-tag40&contract=${ADVISORY_4314}&chain=4314` +
    `&label=${encodeURIComponent("Grexie Vesting Onboarding")}` +
    `&webhook=${encodeURIComponent("https://vesting.fortitude.grexie.com/api/hooks/tag40")}` +
    `&state=${encodeURIComponent('{"beneficiary_id":42}')}&keep=1`;
  const ex = tag40ReqMod.extractTag40RequestFromLocation({
    pathname: "/",
    search: validSearch,
    hash: "",
  });
  assert.equal(ex.hadTag40Param, true);
  assert.equal(ex.error, null);
  assert.ok(ex.request);
  assert.equal(ex.request.contract, ADVISORY_4314);
  assert.equal(ex.request.chainId, 4314);
  assert.equal(ex.request.label, "Grexie Vesting Onboarding");
  assert.equal(ex.request.webhookHost, "vesting.fortitude.grexie.com");
  assert.equal(ex.request.isThirdPartyWebhook, false);
  assert.equal(ex.request.userData, '{"beneficiary_id":42}');
  assert.equal(ex.cleanUrl, "/?keep=1");

  // Alias params `chain_id`, `webhook_url`, `user_data` + third-party host flag
  const exAlias = tag40ReqMod.extractTag40RequestFromLocation({
    pathname: "/",
    search:
      `?action=request-tag40&contract=${DAO_4314}&chain_id=4134` +
      `&webhook_url=${encodeURIComponent("https://hooks.partner-app.example/tag40")}` +
      `&user_data=req_99`,
    hash: "",
  });
  assert.equal(exAlias.error, null);
  assert.equal(exAlias.request?.chainId, 4134);
  assert.equal(exAlias.request?.webhookHost, "hooks.partner-app.example");
  assert.equal(exAlias.request?.isThirdPartyWebhook, true);
  assert.equal(exAlias.request?.userData, "req_99");
  assert.equal(exAlias.cleanUrl, "/");

  // Strict SSRF blocking on client
  const badWebhooks = [
    "http://hooks.example.com/tag40",
    "file:///etc/passwd",
    "https://localhost/hook",
    "https://api.localhost/hook",
    "https://svc.internal/hook",
    "https://printer.local/hook",
    "https://127.0.0.1/hook",
    "https://169.254.169.254/latest/meta-data/",
    "https://10.0.0.1/hook",
    "https://[::1]/hook",
    "https://user:pass@hooks.example.com/hook",
    "https://hooks.example.com:8443/hook",
    "https://honeypot.grexie.com/api/tag40/deliver",
    "https://1.2.3.4.nip.io/hook",
  ];
  for (const wh of badWebhooks) {
    const res = tag40ReqMod.validateTag40WebhookUrlClient(wh);
    assert.equal(res.ok, false, `must reject SSRF/disallowed webhook: ${wh}`);
  }

  // Oversized label (>120) & user_data (>4096B) rejected
  const overLabel = tag40ReqMod.extractTag40RequestFromLocation({
    pathname: "/",
    search: `?action=request-tag40&contract=${DAO_4314}&chain=4314&label=${"a".repeat(121)}`,
    hash: "",
  });
  assert.equal(overLabel.request, null);
  assert.ok(overLabel.error);

  const overUd = tag40ReqMod.extractTag40RequestFromLocation({
    pathname: "/",
    search: `?action=request-tag40&contract=${DAO_4314}&chain=4314&user_data=${"x".repeat(4097)}`,
    hash: "",
  });
  assert.equal(overUd.request, null);
  assert.ok(overUd.error);

  // deliverTag40ViaServer MUST call same-origin `/api/tag40/deliver` ONLY — NEVER the remote webhook directly!
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: true,
      status: 200,
      async json() {
        return { ok: true, status: 200 };
      },
    };
  };
  const derivedBytes = tag40Mod.decodeTag40Base36(
    CROSS_LANG_VECTORS[1].expectedTag40,
    4314,
    ADVISORY_4314
  );
  const delivery = await tag40ReqMod.deliverTag40ViaServer(
    {
      webhookUrl: "https://hooks.partner-app.example/fortitude/tag40",
      chainId: 4314,
      contract: ADVISORY_4314,
      tag40: CROSS_LANG_VECTORS[1].expectedTag40,
      tag40Hex: bytesToHex(derivedBytes),
      userData: '{"grant":7}',
    },
    fakeFetch
  );
  assert.equal(delivery.ok, true);
  assert.equal(delivery.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/api/tag40/deliver");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.credentials, "same-origin");
  const sentBody = JSON.parse(calls[0].init.body);
  assert.equal(sentBody.webhook_url, "https://hooks.partner-app.example/fortitude/tag40");
  assert.equal(sentBody.chain_id, 4314);
  assert.equal(sentBody.contract, ADVISORY_4314);
  assert.equal(sentBody.tag40, CROSS_LANG_VECTORS[1].expectedTag40);
  assert.equal(sentBody.tag40_hex, bytesToHex(derivedBytes));
  assert.equal(sentBody.user_data, '{"grant":7}');

  // Ensure Tag40RequestModal never calls fetch(request.webhookUrl) directly
  const modalSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/Tag40RequestModal.tsx"),
    "utf8"
  );
  assert.ok(modalSrc.includes("deliverTag40ViaServer"));
  assert.ok(!modalSrc.includes("fetch("), "Tag40RequestModal must relay only through deliverTag40ViaServer");
});

test("Privacy scrubbing: consoleSanitizer & PostHog analytics redact ft1... tag40 strings and deep-link webhook/state params", () => {
  const sampleTag40 = CROSS_LANG_VECTORS[0].expectedTag40;

  // Console sanitizer scrubs ft1... tag40
  const scrubbedLog = consoleMod.redactSensitiveText(
    `Approved tag40 ${sampleTag40} for ${DAO_4314}`
  );
  assert.ok(!scrubbedLog.includes(sampleTag40), "consoleSanitizer must redact ft1... tag40");
  assert.ok(!scrubbedLog.includes(DAO_4314), "consoleSanitizer must redact fort1... address");

  // Analytics URL sanitizer strips webhook, state, user_data, contract query params
  const scrubbedUrl = analyticsMod.sanitizeAnalyticsUrl(
    `https://honeypot.grexie.com/?action=request-tag40&contract=${ADVISORY_4314}&chain=4314&webhook=https://secret.example/cb&state=secret_state&user_data=pii`
  );
  assert.equal(scrubbedUrl, "https://honeypot.grexie.com/");

  // Analytics event sanitizer redacts ft1... tag40 in freeform properties
  const evt = analyticsMod.sanitizeAnalyticsEvent({
    event: "$pageview",
    properties: {
      note: `user tag ${sampleTag40}`,
    },
  });
  assert.ok(!String(evt?.properties?.note || "").includes(sampleTag40));
});
