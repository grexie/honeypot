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

const l2Prover = await import(pathToFileURL(path.join(compiledDir, "services/l2Prover.js")).href);
const fortswapVault = await import(
  pathToFileURL(path.join(compiledDir, "services/fortswapVault.js")).href
);
const wcGuard = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const networks = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const fortitudeCrypto = await import(
  pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href
);
const libFort = await import("libfortitude");

const wasmPath = path.resolve(__dirname, "../public/fort_zk.wasm");
const wasmBytes = fs.readFileSync(wasmPath);
await libFort.initFortZk(wasmBytes);

// Direct raw WASM instance for cold-verifying Protocol V15 `FTL2ST02`/`FTL2PF02` (`ZK-010`)
// envelopes with explicit `(chain_id, contract_address_hex)` binding!
const { instance: rawZkInst } = await WebAssembly.instantiate(wasmBytes, {});
const rawZk = rawZkInst.exports;
function coldVerifyL2V2(verifierIdHex, proofBytes, stmtBytes, chainId, contractAddrBytes) {
  const reqBytes = new TextEncoder().encode(
    JSON.stringify({
      verifier_id_hex: verifierIdHex,
      proof_hex: libFort.bytesToHex(proofBytes),
      statement_envelope_hex: libFort.bytesToHex(stmtBytes),
      chain_id: chainId,
      contract_address_hex: libFort.bytesToHex(contractAddrBytes),
    })
  );
  const inPtr = rawZk.fort_zk_alloc(reqBytes.length);
  new Uint8Array(rawZk.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
  const outLen = rawZk.fort_zk_verify_l2(inPtr, reqBytes.length);
  const outPtr = rawZk.fort_zk_out_ptr();
  const resp = JSON.parse(
    new TextDecoder().decode(new Uint8Array(rawZk.memory.buffer, outPtr, outLen).slice())
  );
  rawZk.fort_zk_dealloc(inPtr, reqBytes.length);
  if (!resp.ok) throw new Error(resp.error || "fort_zk_verify_l2 v2 failed");
  return { proofWeight: Number(resp.proof_weight) };
}

const routerAbi = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/FortSwapV2Router.abi.json"), "utf8")
);
const routerCircuits = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/FortSwapV2Router.circuits.json"), "utf8")
);
const depositCircuit = routerCircuits.find((c) => c.function_name === "depositFRC20WithTagProof");
assert.ok(depositCircuit, "FortSwapV2Router::depositFRC20WithTagProof circuit fixture must exist");

// Deterministic synthetic wallet & contract addresses for CI
const SPEND_KEY = libFort.hexToBytes(
  "ffbbae4f351b619460fa09eaed2696331eba5800a356b06a87d92bb369480200"
);
const SPEND_SK = libFort.deriveFrcKoalaSpendSk(SPEND_KEY);
const OWNER_PK = libFort.deriveFrcOwnerPk(SPEND_SK);
const TOKEN_ADDR = libFort.encodeFortAddress(libFort.hexToBytes("11".repeat(32)));
const ROUTER_ADDR = libFort.encodeFortAddress(libFort.hexToBytes("22".repeat(32)));
const VAULT_ADDR = libFort.encodeFortAddress(libFort.hexToBytes("33".repeat(32)));
const ZERO_HEX = "0x" + "00".repeat(32);

const GENESIS_HASH = libFort.hexToBytes("44".repeat(32));

function makeCtx(origin = null) {
  return {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    targetContractAddress: ROUTER_ADDR,
    allowGlobalSpendSk: true,
    allowedScopedTagContracts: [TOKEN_ADDR],
    deriveScopedTag: async (addr) => libFort.zkCallerTag(SPEND_KEY, libFort.decodeFortAddress(addr)),
    resolveDomainSeparator: async (addr) =>
      l2Prover.computeFortSwapV087DomainSeparator(addr, 4314n, GENESIS_HASH),
    origin,
  };
}

function readU64Le(buf, off) {
  let out = 0n;
  for (let i = 7; i >= 0; i--) {
    out = (out << 8n) | BigInt(buf[off + i]);
  }
  return out;
}

function readU128Le(buf, off) {
  let out = 0n;
  for (let i = 15; i >= 0; i--) {
    out = (out << 8n) | BigInt(buf[off + i]);
  }
  return out;
}

function concatBytes(...parts) {
  const total = parts.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Reconstructs the EXACT on-chain FTL2ST02 (or legacy FTL2ST01) statement envelope strictly from
 * decoded calldata bytes and cold-verifies the trailing FTL2PF02/FTL2PF01 STARK proof against the
 * pinned v0.8.7 verifier_id_hex (including `Grok FORLICA-005` `HashedBytes32("asset")`).
 */
function verifyDepositCalldataAndProofOnchainParity(payload, opts = {}) {
  // FortSwapV2Router v0.8.7 ABI layout (`0x335580ab`, 12 args):
  //   tag32 asset [4..36], bytes32 assetHash [36..68], bytes32 tokenOwnerTag [68..100],
  //   bytes32 zeroSalt [100..132], bytes32 domainSep [132..164], bytes32 routerHash [164..196],
  //   bytes32 beneficiaryHash [196..228], bytes32 depositNonce [228..260], bytes32 depositNf [260..292],
  //   u64 expiryMs [292..300], uint128 amount [300..316],
  //   u32_le proofLen [316..320], bytes zkProof [320..]
  assert.equal("0x" + libFort.bytesToHex(payload.subarray(0, 4)), "0x335580ab");
  assert.equal("0x" + libFort.bytesToHex(payload.subarray(0, 4)), depositCircuit.selector);
  const asset = payload.subarray(4, 36);
  const assetHash = payload.subarray(36, 68);
  const tokenOwnerTag = payload.subarray(68, 100);
  const zeroSalt = payload.subarray(100, 132);
  const domainSep = payload.subarray(132, 164);
  const routerHash = payload.subarray(164, 196);
  const beneficiaryHash = payload.subarray(196, 228);
  const depositNonce = payload.subarray(228, 260);
  const depositNf = payload.subarray(260, 292);
  const expiryMs = readU64Le(payload, 292);
  const amount = readU128Le(payload, 300);
  const proofLen = new DataView(payload.buffer, payload.byteOffset + 316, 4).getUint32(0, true);
  assert.equal(320 + proofLen, payload.length, "trailing u32-len zkProof must match payload end");
  const zkProof = payload.subarray(320, 320 + proofLen);

  // Check contract's own on-chain assertions:
  assert.deepEqual(assetHash, libFort.zkPoseidon2HashBytes(asset));
  assert.deepEqual(routerHash, libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR)));
  assert.deepEqual(domainSep, l2Prover.computeFortSwapV087DomainSeparator(ROUTER_ADDR, 4314n, GENESIS_HASH));

  // Public blocks strictly in circuit.public_bindings order (including HashedBytes32("asset")!):
  const pubBlocks = [
    assetHash,
    zeroSalt,
    tokenOwnerTag,
    depositNf,
    domainSep,
    depositNonce,
    libFort.zkPoseidon2HashBytes(asset), // HashedBytes32("asset") (`Grok FORLICA-005`)
    routerHash,
    beneficiaryHash,
    libFort.zkU128ToLimbs5Pad8(expiryMs),
    libFort.zkU128ToLimbs5Pad8(amount),
  ];

  if (opts.chainId) {
    assert.equal(
      new TextDecoder().decode(zkProof.subarray(0, 8)),
      "FTL2PF02",
      "Protocol V15 L2 proof must carry FTL2PF02 magic"
    );
    const routerAddrBytes = libFort.decodeFortAddress(ROUTER_ADDR);
    const chainIdLe = new Uint8Array(8);
    new DataView(chainIdLe.buffer).setBigUint64(0, BigInt(opts.chainId), true);
    const stmtV2 = concatBytes(
      new TextEncoder().encode("FTL2ST02"),
      chainIdLe,
      routerAddrBytes,
      libFort.hexToBytes(depositCircuit.descriptor_hex),
      ...pubBlocks
    );
    const verified = coldVerifyL2V2(
      depositCircuit.verifier_id_hex,
      zkProof,
      stmtV2,
      opts.chainId,
      routerAddrBytes
    );
    assert.ok(verified.proofWeight >= 1, "Plonky3 FTL2PF02 STARK proof must verify against FTL2ST02");
    // Cross-chain replay MUST fail cold verification!
    assert.throws(
      () => coldVerifyL2V2(depositCircuit.verifier_id_hex, zkProof, stmtV2, opts.chainId + 1, routerAddrBytes),
      /chain_id/i
    );
  } else {
    const stmtV1 = concatBytes(
      new TextEncoder().encode("FTL2ST01"),
      libFort.hexToBytes(depositCircuit.descriptor_hex),
      ...pubBlocks
    );
    const verified = libFort.zkVerifyFip114L2(depositCircuit.verifier_id_hex, zkProof, stmtV1);
    assert.ok(verified.proofWeight >= 1, "Plonky3 STARK proof must verify against calldata statement");
  }
  return {
    asset,
    assetHash,
    tokenOwnerTag,
    zeroSalt,
    domainSep,
    routerHash,
    beneficiaryHash,
    depositNonce,
    depositNf,
    expiryMs,
    amount,
  };
}

test("B1: documented SKILL.md verified_l2_call args-mode depositFRC20WithTagProof (v0.8.7 0x335580ab FTL2ST02) matches calldata & passes cold STARK verification", async () => {
  const nonceBytes = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("ci-deposit-nonce-1"));
  const nonceHex = "0x" + libFort.bytesToHex(nonceBytes);
  const assetHashHex = "0x" + libFort.bytesToHex(libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(TOKEN_ADDR)));
  const routerHashHex = "0x" + libFort.bytesToHex(libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR)));
  const expiryMs = "1893456000000";

  const built = await l2Prover.proveAndBuildVerifiedL2Payload({
    circuit: depositCircuit,
    abi: routerAbi,
    contractAddress: ROUTER_ADDR,
    chainId: 4314,
    statementVersion: 2,
    params: {
      contractAddress: ROUTER_ADDR,
      functionName: "depositFRC20WithTagProof",
      scoped: true,
      args: {
        asset: TOKEN_ADDR,
        depositNonce: nonceHex,
      },
      privateDigests: { spendSk: "$wallet.spendSk" },
      publicBytes32: {
        assetHash: assetHashHex,
        tokenOwnerTag: `$wallet.scopedTag:${TOKEN_ADDR}`,
        zeroSalt: ZERO_HEX,
        domainSep: `$wallet.domainSeparator:${ROUTER_ADDR}`,
        routerHash: routerHashHex,
        beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
        depositNf: `$wallet.poseidon2(0x46545201, $wallet.domainSeparator:${ROUTER_ADDR}, $wallet.spendSk, ${nonceHex})`,
      },
      publicU64s: { expiryMs },
      publicU128s: { amount: "2000000000" },
    },
    ctx: makeCtx(),
  });

  const decoded = verifyDepositCalldataAndProofOnchainParity(built.payload, { chainId: 4314 });
  assert.equal(decoded.amount, 2000000000n);
  assert.equal(decoded.expiryMs, 1893456000000n);
  assert.equal("0x" + libFort.bytesToHex(decoded.depositNf), built.publicInputs.depositNf);
  assert.equal("0x" + libFort.bytesToHex(decoded.tokenOwnerTag), built.publicInputs.tokenOwnerTag);
  assert.equal(
    "0x" + libFort.bytesToHex(decoded.beneficiaryHash),
    built.publicInputs.beneficiaryHash
  );
  assert.equal(built.verifierIdHex, depositCircuit.verifier_id_hex);
});

test("B1: legacy calldata_prefix_hex + calldata_slots matches args-mode byte-for-byte, and mismatched calldata throws", async () => {
  const nonceBytes = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("ci-deposit-nonce-2"));
  const nonceHex = "0x" + libFort.bytesToHex(nonceBytes);
  const assetBytes = libFort.decodeFortAddress(TOKEN_ADDR);
  const assetHash = libFort.zkPoseidon2HashBytes(assetBytes);
  const routerHash = libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR));
  const domainSep = l2Prover.computeFortSwapV087DomainSeparator(ROUTER_ADDR, 4314n, GENESIS_HASH);
  const expiryMs = 1893456000000n;
  const expiryBytes = new Uint8Array(8);
  new DataView(expiryBytes.buffer).setBigUint64(0, expiryMs, true);
  const zero32 = new Uint8Array(32);

  // Prefix with zero placeholders at tokenOwnerTag (68), beneficiaryHash (196), depositNf (260)
  const prefix = concatBytes(
    libFort.hexToBytes(depositCircuit.selector),
    assetBytes,
    assetHash,
    zero32,
    zero32,
    domainSep,
    routerHash,
    zero32,
    nonceBytes,
    zero32,
    expiryBytes,
    libFort.u128le(5000000000n)
  );
  const prefixHex = "0x" + libFort.bytesToHex(prefix);

  // With calldata_slots: patches all three derived slots and passes FTL2ST02 STARK verification!
  const patched = await l2Prover.proveAndBuildVerifiedL2Payload({
    circuit: depositCircuit,
    abi: routerAbi,
    contractAddress: ROUTER_ADDR,
    chainId: 4314,
    statementVersion: 2,
    params: {
      contractAddress: ROUTER_ADDR,
      functionName: "depositFRC20WithTagProof",
      calldataPrefixHex: prefixHex,
      calldataSlots: [
        { byte_offset: 68, public_input: "tokenOwnerTag" },
        { byte_offset: 196, public_input: "beneficiaryHash" },
        { byte_offset: 260, public_input: "depositNf" },
      ],
      privateDigests: { spendSk: "$wallet.spendSk" },
      publicBytes32: {
        asset: "0x" + libFort.bytesToHex(assetBytes),
        assetHash: "0x" + libFort.bytesToHex(assetHash),
        tokenOwnerTag: `$wallet.scopedTag:${TOKEN_ADDR}`,
        zeroSalt: ZERO_HEX,
        domainSep: "0x" + libFort.bytesToHex(domainSep),
        routerHash: "0x" + libFort.bytesToHex(routerHash),
        beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
        depositNonce: nonceHex,
        depositNf: `$wallet.poseidon2(0x46545201, 0x${libFort.bytesToHex(domainSep)}, $wallet.spendSk, ${nonceHex})`,
      },
      publicU64s: { expiryMs: expiryMs.toString() },
      publicU128s: { amount: "5000000000" },
    },
    ctx: makeCtx(),
  });
  verifyDepositCalldataAndProofOnchainParity(patched.payload, { chainId: 4314 });

  // WITHOUT calldata_slots: zero bytes disagree with proved public inputs -> MUST THROW!
  await assert.rejects(
    () =>
      l2Prover.proveAndBuildVerifiedL2Payload({
        circuit: depositCircuit,
        abi: routerAbi,
        contractAddress: ROUTER_ADDR,
        chainId: 4314,
        statementVersion: 2,
        params: {
          contractAddress: ROUTER_ADDR,
          functionName: "depositFRC20WithTagProof",
          calldataPrefixHex: prefixHex,
          privateDigests: { spendSk: "$wallet.spendSk" },
          publicBytes32: {
            asset: "0x" + libFort.bytesToHex(assetBytes),
            assetHash: "0x" + libFort.bytesToHex(assetHash),
            tokenOwnerTag: `$wallet.scopedTag:${TOKEN_ADDR}`,
            zeroSalt: ZERO_HEX,
            domainSep: "0x" + libFort.bytesToHex(domainSep),
            routerHash: "0x" + libFort.bytesToHex(routerHash),
            beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
            depositNonce: nonceHex,
            depositNf: `$wallet.poseidon2(0x46545201, 0x${libFort.bytesToHex(domainSep)}, $wallet.spendSk, ${nonceHex})`,
          },
          publicU64s: { expiryMs: expiryMs.toString() },
          publicU128s: { amount: "5000000000" },
        },
        ctx: makeCtx(),
      }),
    /Calldata mismatch/
  );

  // Undeclared public input name -> MUST THROW!
  await assert.rejects(
    () =>
      l2Prover.proveAndBuildVerifiedL2Payload({
        circuit: depositCircuit,
        abi: routerAbi,
        contractAddress: ROUTER_ADDR,
        params: {
          contractAddress: ROUTER_ADDR,
          functionName: "depositFRC20WithTagProof",
          args: { asset: TOKEN_ADDR, depositNonce: nonceHex },
          privateDigests: { spendSk: "$wallet.spendSk" },
          publicBytes32: {
            nonExistentInput: ZERO_HEX,
          },
        },
        ctx: makeCtx(),
      }),
    /Undeclared public circuit input/
  );
});

test("B1: derivation language supports $wallet.hash, $wallet.compress, u128:, nesting depth >= 6, and enforces strict secret domain allowlist", async () => {
  const ctx = {
    ...makeCtx("https://fortswap-test-d7df33.grexie.dev"),
    targetContractAddress: ROUTER_ADDR,
    allowGlobalSpendSk: true,
  };
  const vs = await ctx.resolveDomainSeparator(VAULT_ADDR);
  const vsHex = "0x" + libFort.bytesToHex(vs);
  const tweak = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("tweak-1"));
  const blind = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("blind-1"));

  // Audited Router deposit nullifier domain (0x46545201) with consented $wallet.spendSk in private_digests or contract-bound context works!
  const routerNf = await l2Prover.resolveWalletDigestExpr(
    `$wallet.poseidon2(0x46545201, $wallet.spendSk, 0x${libFort.bytesToHex(tweak)})`,
    { ...ctx, verifiedRouterDepositBinding: true },
    false
  );
  assert.deepEqual(routerNf, libFort.zkPoseidon2Sponge(0x46545201, [SPEND_SK, tweak]));

  // Contract-scoped $wallet.contractSpendSk works across arbitrary contract domains without global spendSk (`Grok WALLET-001`)
  const scopedDerived = await l2Prover.resolveWalletDigestExpr(
    `$wallet.poseidon2(0x46549999, $wallet.contractSpendSk, u128:500, 0x${libFort.bytesToHex(blind)})`,
    { ...ctx, allowGlobalSpendSk: false },
    false
  );
  assert.equal(scopedDerived.length, 32);

  // WALLET-006 / Grok WALLET-001: foreign Vault note nullifier domain (0x46545302) & $wallet.ownerPk MUST be rejected!
  const forbiddenVaultExpr = `$wallet.poseidon2(0x46545302, ${vsHex}, $wallet.spendSk, $wallet.poseidon2(0x46545301, ${vsHex}, $wallet.hash(${TOKEN_ADDR}), $wallet.poseidon2(0x46543401, $wallet.ownerPk, 0x${libFort.bytesToHex(tweak)}), u128:500, 0x${libFort.bytesToHex(blind)}))`;
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr(forbiddenVaultExpr, ctx, false),
    /Security block/
  );

  // $wallet.compress(a, b)
  const compRes = await l2Prover.resolveWalletDigestExpr(
    `$wallet.compress($wallet.hash(${TOKEN_ADDR}), $wallet.hash(${ROUTER_ADDR}))`,
    ctx,
    false
  );
  assert.deepEqual(
    compRes,
    libFort.zkPoseidon2Compress(
      libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(TOKEN_ADDR)),
      libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR))
    )
  );

  // Depth 6 nested hash chain works
  const depth6 = `$wallet.hash($wallet.hash($wallet.hash($wallet.hash($wallet.hash($wallet.hash(${TOKEN_ADDR}))))))`;
  const d6Out = await l2Prover.resolveWalletDigestExpr(depth6, ctx, false);
  assert.equal(d6Out.length, 32);

  // Guard rail 1: reserved DOM_CALLER_TAG (0x46540107) MUST be refused!
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46540107, $wallet.spendSk, ${vsHex})`,
        ctx,
        false
      ),
    /0x46540107/
  );

  // Guard rail 2: 1-operand DOM_SPEND_PK (0x46540101) MUST be refused!
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr(`$wallet.poseidon2(0x46540101, $wallet.spendSk)`, ctx, false),
    /0x46540101/
  );

  // Guard rail 3: DOM_WALLET_CLAIM_SECRET (0x46545343) MUST be refused!
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545343, $wallet.spendSk, ${vsHex})`,
        ctx,
        false
      ),
    /0x46545343/
  );

  // Guard rail 4: raw secrets forbidden as top-level public inputs AND inside $wallet.hash/$wallet.compress
  for (const forbidden of [
    "$wallet.spendSk",
    "$wallet.ownerPk",
    "$wallet.claimSecret:swap-1",
    "$wallet.hash($wallet.spendSk)",
    `$wallet.compress($wallet.spendSk, ${vsHex})`,
  ]) {
    await assert.rejects(
      () => l2Prover.resolveWalletDigestExpr(forbidden, ctx, false),
      /Security block/
    );
  }

  // Guard rail 5: spend-authority warning triggers when public_bytes32 touches spendSk, ownerPk, or claimSecret
  const checkSpend = l2Prover.inspectL2RequestForSpendAuthority({
    public_bytes32: { nf: "$wallet.poseidon2(0x46545201, $wallet.spendSk, 0x00)" },
  });
  assert.equal(checkSpend.touchesSpendAuthority, true);
  assert.equal(checkSpend.usesGlobalSpendSk, true);
  assert.equal(
    l2Prover.inspectL2RequestForSpendAuthority({
      public_bytes32: { nf: "$wallet.poseidon2(0x46545307, 0x00, $wallet.claimSecret:x, 0x00)" },
    }).touchesSpendAuthority,
    true
  );
});

test("B2, B3 & B8: origin-namespaced claim commitments, FSV\\x01 vault note seal/open, and derived_slots/payout_slots validation", async () => {
  // B2: origin namespacing prevents two dApps from colliding on claim_label="swap-42"
  const cA = await l2Prover.resolveWalletDigestExpr(
    `$wallet.claimCommitment:${VAULT_ADDR}:swap-42`,
    makeCtx("https://dapp-a.example"),
    false
  );
  const cB = await l2Prover.resolveWalletDigestExpr(
    `$wallet.claimCommitment:${VAULT_ADDR}:swap-42`,
    makeCtx("https://dapp-b.example"),
    false
  );
  assert.notEqual(libFort.bytesToHex(cA), libFort.bytesToHex(cB));

  // B3: FSV\x01 Vault note 1,236-byte ML-KEM-768 seal & open round-trip
  const fortAcct = fortitudeCrypto.deriveFortitudeFromMaster32(SPEND_KEY);
  const tweak = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("v-tweak"));
  const blind = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("v-blind"));
  const env0 = fortswapVault.sealVaultNoteEnvelope({
    viewingEk: fortAcct.viewingEk,
    assetBytes: libFort.decodeFortAddress(TOKEN_ADDR),
    tweak,
    blinding: blind,
    value: 1234567890123456789n,
  });
  assert.equal(env0.length, 1236);
  const opened = fortswapVault.tryOpenVaultNoteEnvelopes(fortAcct.viewingDk, env0);
  assert.equal(opened.length, 1);
  assert.equal(opened[0].value, 1234567890123456789n);
  assert.deepEqual(opened[0].assetBytes, libFort.decodeFortAddress(TOKEN_ADDR));

  // B8 & B2: wcGuard validates derived_slots (32B) and payout_slots (1332B) bounds & rejects overlaps
  const fort4314 = networks.DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
  const dummyCalldata = "0xdeadbeef" + "00".repeat(32 + 1332);
  const okRes = wcGuard.validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: {
      chain_id: 4314,
      genesis_hash: fort4314.genesisHash,
      to: ROUTER_ADDR,
      data: dummyCalldata,
      value: "0",
      derived_slots: [
        { byte_offset: 4, claim: { contract_address: VAULT_ADDR, claim_label: "swap-42" } },
      ],
      payout_slots: [
        { byte_offset: 36, encoding: "fip115_sealed", amount_base_units: "1000000000000000000" },
      ],
    },
    allNetworks: networks.DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: fort4314.genesisHash },
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.derivedSlots?.length, 1);
  assert.equal(okRes.payoutSlots?.length, 1);
  assert.equal(okRes.payoutSlots?.[0].amount_base_units, 1000000000000000000n);

  // Overlapping slots MUST be rejected
  const overlapRes = wcGuard.validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    sessionChains: ["fortitude:4314"],
    txObj: {
      chain_id: 4314,
      genesis_hash: fort4314.genesisHash,
      to: ROUTER_ADDR,
      data: dummyCalldata,
      value: "0",
      derived_slots: [
        { byte_offset: 4, claim: { contract_address: VAULT_ADDR, claim_label: "swap-42" } },
      ],
      payout_slots: [
        { byte_offset: 20, encoding: "fip115_sealed", amount_base_units: "1000000000000000000" },
      ],
    },
    allNetworks: networks.DEFAULT_NETWORKS,
    activeNetwork: fort4314,
    liveStatus: { chain_id: 4314, genesis_hash: fort4314.genesisHash },
  });
  assert.equal(overlapRes.ok, false);
  assert.match(overlapRes.error, /overlaps/);
});
