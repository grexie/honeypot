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
await libFort.initFortZk(fs.readFileSync(wasmPath));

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

function makeCtx(origin = null) {
  return {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    deriveScopedTag: async (addr) => libFort.zkCallerTag(SPEND_KEY, libFort.decodeFortAddress(addr)),
    resolveDomainSeparator: async (addr) =>
      libFort.computeFrcDomainSeparator(libFort.decodeFortAddress(addr), 4314n),
    origin,
  };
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
 * Reconstructs the EXACT on-chain FTL2ST01 statement envelope strictly from decoded calldata bytes
 * and cold-verifies the trailing FTL2PF01 STARK proof against the pinned verifier_id_hex.
 */
function verifyDepositCalldataAndProofOnchainParity(payload) {
  // ABI layout for depositFRC20WithTagProof(
  //   tag32 asset [4..36], bytes32 assetHash [36..68], bytes32 tokenOwnerTag [68..100],
  //   bytes32 zeroSalt [100..132], bytes32 routerHash [132..164], bytes32 beneficiaryHash [164..196],
  //   bytes32 depositNonce [196..228], bytes32 depositNf [228..260], uint128 amount [260..276],
  //   u32_le proofLen [276..280], bytes zkProof [280..]
  // )
  assert.equal("0x" + libFort.bytesToHex(payload.subarray(0, 4)), depositCircuit.selector);
  const asset = payload.subarray(4, 36);
  const assetHash = payload.subarray(36, 68);
  const tokenOwnerTag = payload.subarray(68, 100);
  const zeroSalt = payload.subarray(100, 132);
  const routerHash = payload.subarray(132, 164);
  const beneficiaryHash = payload.subarray(164, 196);
  const depositNonce = payload.subarray(196, 228);
  const depositNf = payload.subarray(228, 260);
  const amount = readU128Le(payload, 260);
  const proofLen = new DataView(payload.buffer, payload.byteOffset + 276, 4).getUint32(0, true);
  assert.equal(280 + proofLen, payload.length, "trailing u32-len zkProof must match payload end");
  const zkProof = payload.subarray(280, 280 + proofLen);

  // Check contract's own on-chain assertions:
  assert.deepEqual(assetHash, libFort.zkPoseidon2HashBytes(asset));
  assert.deepEqual(routerHash, libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR)));

  // Assemble FTL2ST01 strictly from calldata bytes in circuit.public_bindings order!
  const stmt = concatBytes(
    new TextEncoder().encode("FTL2ST01"),
    libFort.hexToBytes(depositCircuit.descriptor_hex),
    assetHash,
    zeroSalt,
    tokenOwnerTag,
    depositNf,
    depositNonce,
    routerHash,
    beneficiaryHash,
    libFort.zkU128ToLimbs5Pad8(amount)
  );
  const verified = libFort.zkVerifyFip114L2(depositCircuit.verifier_id_hex, zkProof, stmt);
  assert.ok(verified.proofWeight >= 1, "Plonky3 STARK proof must verify against calldata statement");
  return {
    asset,
    assetHash,
    tokenOwnerTag,
    zeroSalt,
    routerHash,
    beneficiaryHash,
    depositNonce,
    depositNf,
    amount,
  };
}

test("B1: documented SKILL.md verified_l2_call args-mode depositFRC20WithTagProof matches calldata & passes cold STARK verification", async () => {
  const nonceBytes = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("ci-deposit-nonce-1"));
  const nonceHex = "0x" + libFort.bytesToHex(nonceBytes);
  const assetHashHex = "0x" + libFort.bytesToHex(libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(TOKEN_ADDR)));
  const routerHashHex = "0x" + libFort.bytesToHex(libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(ROUTER_ADDR)));

  const built = await l2Prover.proveAndBuildVerifiedL2Payload({
    circuit: depositCircuit,
    abi: routerAbi,
    contractAddress: ROUTER_ADDR,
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
        routerHash: routerHashHex,
        beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
        depositNf: `$wallet.poseidon2(0x46545201, $wallet.spendSk, ${nonceHex})`,
      },
      publicU128s: { amount: "2000000000" },
    },
    ctx: makeCtx(),
  });

  const decoded = verifyDepositCalldataAndProofOnchainParity(built.payload);
  assert.equal(decoded.amount, 2000000000n);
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
  const zero32 = new Uint8Array(32);

  // Prefix with zero placeholders at tokenOwnerTag (68), beneficiaryHash (164), depositNf (228)
  const prefix = concatBytes(
    libFort.hexToBytes(depositCircuit.selector),
    assetBytes,
    assetHash,
    zero32,
    zero32,
    routerHash,
    zero32,
    nonceBytes,
    zero32,
    libFort.u128le(5000000000n)
  );
  const prefixHex = "0x" + libFort.bytesToHex(prefix);

  // With calldata_slots: patches all three derived slots and passes STARK verification!
  const patched = await l2Prover.proveAndBuildVerifiedL2Payload({
    circuit: depositCircuit,
    abi: routerAbi,
    contractAddress: ROUTER_ADDR,
    params: {
      contractAddress: ROUTER_ADDR,
      functionName: "depositFRC20WithTagProof",
      calldataPrefixHex: prefixHex,
      calldataSlots: [
        { byte_offset: 68, public_input: "tokenOwnerTag" },
        { byte_offset: 164, public_input: "beneficiaryHash" },
        { byte_offset: 228, public_input: "depositNf" },
      ],
      privateDigests: { spendSk: "$wallet.spendSk" },
      publicBytes32: {
        assetHash: "0x" + libFort.bytesToHex(assetHash),
        tokenOwnerTag: `$wallet.scopedTag:${TOKEN_ADDR}`,
        zeroSalt: ZERO_HEX,
        routerHash: "0x" + libFort.bytesToHex(routerHash),
        beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
        depositNonce: nonceHex,
        depositNf: `$wallet.poseidon2(0x46545201, $wallet.spendSk, ${nonceHex})`,
      },
      publicU128s: { amount: "5000000000" },
    },
    ctx: makeCtx(),
  });
  verifyDepositCalldataAndProofOnchainParity(patched.payload);

  // WITHOUT calldata_slots: zero bytes disagree with proved public inputs -> MUST THROW!
  await assert.rejects(
    () =>
      l2Prover.proveAndBuildVerifiedL2Payload({
        circuit: depositCircuit,
        abi: routerAbi,
        contractAddress: ROUTER_ADDR,
        params: {
          contractAddress: ROUTER_ADDR,
          functionName: "depositFRC20WithTagProof",
          calldataPrefixHex: prefixHex,
          privateDigests: { spendSk: "$wallet.spendSk" },
          publicBytes32: {
            assetHash: "0x" + libFort.bytesToHex(assetHash),
            tokenOwnerTag: `$wallet.scopedTag:${TOKEN_ADDR}`,
            zeroSalt: ZERO_HEX,
            routerHash: "0x" + libFort.bytesToHex(routerHash),
            beneficiaryHash: `$wallet.hash($wallet.scopedTag:${ROUTER_ADDR})`,
            depositNonce: nonceHex,
            depositNf: `$wallet.poseidon2(0x46545201, $wallet.spendSk, ${nonceHex})`,
          },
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

test("B1: derivation language supports $wallet.hash, $wallet.compress, u128:, nesting depth >= 6, and denies reserved domains", async () => {
  const ctx = makeCtx("https://fortswap-test-d7df33.grexie.dev");
  const vs = await ctx.resolveDomainSeparator(VAULT_ADDR);
  const vsHex = "0x" + libFort.bytesToHex(vs);
  const tweak = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("tweak-1"));
  const blind = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("blind-1"));

  // Deep nesting (depth 4..6): Vault note nullifier P(0x46545302, vs, spendSk, P(0x46545301, vs, $wallet.hash(token), P(0x46543401, $wallet.ownerPk, tweak), u128:500, blind))
  const expr = `$wallet.poseidon2(0x46545302, ${vsHex}, $wallet.spendSk, $wallet.poseidon2(0x46545301, ${vsHex}, $wallet.hash(${TOKEN_ADDR}), $wallet.poseidon2(0x46543401, $wallet.ownerPk, 0x${libFort.bytesToHex(tweak)}), u128:500, 0x${libFort.bytesToHex(blind)}))`;
  const derivedNf = await l2Prover.resolveWalletDigestExpr(expr, ctx, false);

  // Independently compute expected Vault note commitment & nullifier
  const assetHash = libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(TOKEN_ADDR));
  const stealth = libFort.deriveFrcStealthOwner(OWNER_PK, tweak);
  const cm = libFort.zkPoseidon2Sponge(0x46545301, [
    vs,
    assetHash,
    stealth,
    libFort.zkU128ToLimbs5Pad8(500n),
    blind,
  ]);
  const expectedNf = libFort.zkPoseidon2Sponge(0x46545302, [vs, SPEND_SK, cm]);
  assert.deepEqual(derivedNf, expectedNf);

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

  // Guard rail 4: raw secrets forbidden as top-level public inputs
  for (const forbidden of ["$wallet.spendSk", "$wallet.ownerPk", "$wallet.claimSecret:swap-1"]) {
    await assert.rejects(
      () => l2Prover.resolveWalletDigestExpr(forbidden, ctx, false),
      /Security block/
    );
  }

  // Guard rail 5: spend-authority warning triggers when public_bytes32 touches spendSk, ownerPk, or claimSecret
  assert.equal(
    l2Prover.inspectL2RequestForSpendAuthority({
      public_bytes32: { nf: "$wallet.poseidon2(0x46545201, $wallet.spendSk, 0x00)" },
    }).touchesSpendAuthority,
    true
  );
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
