import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sha3_256 } from "@noble/hashes/sha3";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const libFort = await import("libfortitude");
await libFort.initFortZk(fs.readFileSync(path.resolve(__dirname, "../public/fort_zk.wasm")));

const l2Prover = await import(pathToFileURL(path.join(compiledDir, "services/l2Prover.js")).href);
const verifiedCircuits = await import(
  pathToFileURL(path.join(compiledDir, "services/verifiedCircuits.js")).href
);
const actionParser = await import(
  pathToFileURL(path.join(compiledDir, "services/actionIntentParser.js")).href
);
const frc34 = await import(pathToFileURL(path.join(compiledDir, "services/frc34.js")).href);
const fortswapVault = await import(
  pathToFileURL(path.join(compiledDir, "services/fortswapVault.js")).href
);
const wcGuard = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const shieldedActions = await import(
  pathToFileURL(path.join(compiledDir, "services/shieldedActions.js")).href
);
const networks = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const fortitudeCrypto = await import(
  pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href
);

const FORT_TESTNET = networks.DEFAULT_NETWORKS.find((n) => n.key === "fortitude-testnet");
const MASTER_32 = libFort.hexToBytes(
  "ffbbae4f351b619460fa09eaed2696331eba5800a356b06a87d92bb369480200"
);
const FORT_ACCT = fortitudeCrypto.deriveFortitudeFromMaster32(MASTER_32);
const SPEND_SK = libFort.deriveFrcKoalaSpendSk(FORT_ACCT.spendKey);
const OWNER_PK = libFort.deriveFrcOwnerPk(SPEND_SK);
const CONTRACT_A = libFort.encodeFortAddress(libFort.hexToBytes("11".repeat(32)));
const CONTRACT_B = libFort.encodeFortAddress(libFort.hexToBytes("22".repeat(32)));
const SAMPLE_FORTS2 = await fortitudeCrypto.getFortShieldedAddressString(FORT_ACCT);
const routerCircuits = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/FortSwapV2Router.circuits.json"), "utf8")
);
const routerAbi = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/FortSwapV2Router.abi.json"), "utf8")
);
const depositCircuit = routerCircuits.find((c) => c.function_name === "depositFRC20WithTagProof");

async function withMockFetch(handler, fn) {
  const prev = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    return await fn();
  } finally {
    globalThis.fetch = prev;
  }
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// =========================================================================
// Grok WALLET-001 (P0): Complete closure of global spend key exposure
// =========================================================================
test("WALLET-001-1: Generic verified_l2_call requesting $wallet.spendSk is unconditionally REJECTED at parser and prover", async () => {
  const nonceHex = "0x" + "33".repeat(32);

  // 1. Canonical parser unconditionally rejects $wallet.spendSk in private_digests, public_bytes32, and args
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "verified_l2_call",
        contract_address: CONTRACT_A,
        params: {
          function_name: "evilFn",
          args: {},
          private_digests: { spendSk: "$wallet.spendSk" },
        },
      }),
    /unconditionally forbidden.*spendSk/i
  );

  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "verified_l2_call",
        contract_address: CONTRACT_A,
        params: {
          function_name: "evilFn",
          args: {},
          public_bytes32: {
            nf: `$wallet.poseidon2(0x46545201, $wallet.hash(${CONTRACT_A}), $wallet.spendSk, ${nonceHex})`,
          },
        },
      }),
    /unconditionally forbidden.*spendSk/i
  );

  // 2. Cross-contract $wallet.scopedTag:<other> is unconditionally REJECTED in generic verified_l2_call
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "verified_l2_call",
        contract_address: CONTRACT_A,
        params: {
          function_name: "evilFn",
          args: {},
          public_bytes32: { foreignTag: `$wallet.scopedTag:${CONTRACT_B}` },
        },
      }),
    /cross-contract.*scopedTag/i
  );

  // 3. Direct prover / expression evaluator also unconditionally rejects $wallet.spendSk
  const ctx = {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    deriveScopedTag: async (addr) =>
      libFort.zkCallerTag(FORT_ACCT.spendKey, libFort.decodeFortAddress(addr)),
  };
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr("$wallet.spendSk", ctx, true),
    /unconditionally forbidden/i
  );
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.hash(${CONTRACT_A}), $wallet.spendSk, ${nonceHex})`,
        ctx,
        true
      ),
    /unconditionally forbidden/i
  );

  // 4. UI source files contain ZERO checkbox bypasses for global spendSk or cross-contract tags
  for (const rel of [
    "../src/components/WalletConnectModal.tsx",
    "../src/components/ActionIntentPanel.tsx",
    "../src/App.tsx",
    "../src/services/l2Prover.ts",
  ]) {
    const src = fs.readFileSync(path.resolve(__dirname, rel), "utf8");
    assert.ok(!src.includes("allowGlobalSpendSk"), `${rel} must not contain allowGlobalSpendSk`);
    assert.ok(
      !src.includes("allowedScopedTagContracts"),
      `${rel} must not contain allowedScopedTagContracts`
    );
    assert.ok(
      !src.includes("verifiedRouterDepositBinding"),
      `${rel} must not contain verifiedRouterDepositBinding waiver`
    );
  }
});

test("WALLET-001-2: $wallet.poseidon2 substring spoofing and depositFRC20WithTagProof name spoofing are REJECTED", async () => {
  const nonceHex = "0x" + "33".repeat(32);
  const ctx = {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    deriveScopedTag: async (addr) =>
      libFort.zkCallerTag(FORT_ACCT.spendKey, libFort.decodeFortAddress(addr)),
    resolveDomainSeparator: async (addr) =>
      l2Prover.computeFortSwapV087DomainSeparator(addr, 4314n, "44".repeat(32)),
    origin: "https://evil.example",
  };

  // Substring spoofing #1: targetContractAddress embedded inside a claim label for CONTRACT_B
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, $wallet.claimCommitment:${CONTRACT_B}:spoof-${CONTRACT_A})`,
        ctx,
        false
      ),
    /exact structural contract-address binding/
  );

  // Substring spoofing #2: targetContractAddress inside $wallet.hash($wallet.claimNonce:...)
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, $wallet.hash($wallet.claimNonce:${CONTRACT_B}:${CONTRACT_A}))`,
        ctx,
        false
      ),
    /exact structural contract-address binding/
  );

  // Substring spoofing #3: domainSeparator of foreign CONTRACT_B (not CONTRACT_A)
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, $wallet.domainSeparator:${CONTRACT_B}, ${nonceHex})`,
        ctx,
        false
      ),
    /exact structural contract-address binding/
  );

  // Name spoofing: circuit named `depositFRC20WithTagProof` passing `routerHash = H(CONTRACT_A)`
  // MUST NOT waive structural contract binding on `$wallet.poseidon2`!
  const routerHashHex =
    "0x" + libFort.bytesToHex(libFort.zkPoseidon2HashBytes(libFort.decodeFortAddress(CONTRACT_A)));
  await assert.rejects(
    () =>
      l2Prover.proveAndBuildVerifiedL2Payload({
        circuit: depositCircuit,
        abi: routerAbi,
        contractAddress: CONTRACT_A,
        chainId: 4314,
        params: {
          contractAddress: CONTRACT_A,
          functionName: "depositFRC20WithTagProof",
          args: { asset: CONTRACT_A, depositNonce: nonceHex },
          privateDigests: { spendSk: "$wallet.contractSpendSk" },
          publicBytes32: {
            assetHash: routerHashHex,
            tokenOwnerTag: `$wallet.scopedTag:${CONTRACT_A}`,
            zeroSalt: "0x" + "00".repeat(32),
            domainSep: `$wallet.domainSeparator:${CONTRACT_A}`,
            routerHash: routerHashHex,
            beneficiaryHash: `$wallet.hash($wallet.scopedTag:${CONTRACT_A})`,
            // Unbound poseidon2 without structural target address operand -> MUST be rejected!
            depositNf: `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, ${nonceHex})`,
          },
          publicU64s: { expiryMs: "1893456000000" },
          publicU128s: { amount: "100" },
        },
        ctx,
      }),
    /exact structural contract-address binding/
  );

  // Positive check: exact structural bindings (canonical fort1, 32B hex, $wallet.hash, $wallet.domainSeparator, $wallet.scopedTag) ALL pass!
  const rawAddrHex = "0x" + libFort.bytesToHex(libFort.decodeFortAddress(CONTRACT_A));
  for (const boundExpr of [
    `$wallet.poseidon2(0x46545201, ${CONTRACT_A}, $wallet.contractSpendSk, ${nonceHex})`,
    `$wallet.poseidon2(0x46545201, ${rawAddrHex}, $wallet.contractSpendSk, ${nonceHex})`,
    `$wallet.poseidon2(0x46545201, $wallet.hash(${CONTRACT_A}), $wallet.contractSpendSk, ${nonceHex})`,
    `$wallet.poseidon2(0x46545201, $wallet.domainSeparator:${CONTRACT_A}, $wallet.contractSpendSk, ${nonceHex})`,
    `$wallet.poseidon2(0x46545201, $wallet.scopedTag:${CONTRACT_A}, $wallet.contractSpendSk, ${nonceHex})`,
  ]) {
    const out = await l2Prover.resolveWalletDigestExpr(boundExpr, ctx, false);
    assert.equal(out.length, 32, `valid structural binding failed: ${boundExpr}`);
  }
});

test("WALLET-001-3: FTL2ST01-only contract fallback is REJECTED unconditionally (only FTL2ST02 allowed)", async () => {
  verifiedCircuits.clearVerifiedCircuitsCache();

  // 1. detectL2StatementVersion rejects FTL2ST01-only bytecode and bytecode missing FTL2ST02
  assert.throws(
    () => verifiedCircuits.detectL2StatementVersion(Buffer.from("0061736dFTL2ST010000")),
    /FTL2ST01/
  );
  assert.throws(
    () => verifiedCircuits.detectL2StatementVersion(Buffer.from("0061736d01000000", "hex")),
    /FTL2ST02/
  );
  assert.equal(
    verifiedCircuits.detectL2StatementVersion(Buffer.from("0061736dFTL2ST020000")),
    2
  );

  // 2. resolveVerifiedCircuit rejects live contract whose bytecode only embeds FTL2ST01
  const vid = Array.from(verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.shieldedTransfer)[0];
  const legacyBytecode = Buffer.concat([
    Buffer.from("0061736d01000000", "hex"),
    Buffer.from("FTL2ST01", "ascii"),
    Buffer.from(vid, "hex"),
  ]);
  const legacyHash = libFort.bytesToHex(sha3_256(legacyBytecode));

  await withMockFetch(
    async (url, init) => {
      if (String(url) === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path.startsWith("/code/")) {
          return jsonResp({
            code_hash: legacyHash,
            bytecode_hex: legacyBytecode.toString("hex"),
          });
        }
      }
      if (String(url).startsWith("/api/fortscan/sources/")) {
        return jsonResp({
          verified: true,
          onchain_matched: true,
          chain_id: FORT_TESTNET.chainId,
          code_hash: legacyHash,
          contract_name: "LegacyFTL2ST01Token",
          l2_circuits: [
            {
              function_name: "shieldedTransfer",
              selector: "0xa713f86c",
              verifier_id_hex: vid,
              descriptor_hex: "00",
              public_bindings: [],
              private_bindings: [],
              program: {},
            },
          ],
        });
      }
      return jsonResp({}, 404);
    },
    async () => {
      await assert.rejects(
        () =>
          verifiedCircuits.resolveVerifiedCircuit(
            FORT_TESTNET,
            CONTRACT_A,
            "shieldedTransfer",
            libFort.FRC34_CIRCUITS,
            false,
            { allowedVerifierIds: verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.shieldedTransfer }
          ),
        /FTL2ST01/
      );
    }
  );

  // 3. proveHoneypotForlicaCircuit rejects statementVersion: 1 and missing/invalid chainId
  assert.throws(
    () =>
      l2Prover.proveHoneypotForlicaCircuit(depositCircuit, CONTRACT_A, {}, {
        chainId: 4314,
        statementVersion: 1,
      }),
    /FTL2ST01/
  );
  assert.throws(
    () => l2Prover.proveHoneypotForlicaCircuit(depositCircuit, CONTRACT_A, {}, {}),
    /positive chainId/
  );
});

test("WALLET-001-4: Typed actions reject un-allowlisted remote circuit verifier IDs even if Fortscan-verified & bytecode-committed", async () => {
  verifiedCircuits.clearVerifiedCircuitsCache();
  const attackerVerifierId = "de".repeat(32);

  // Malicious contract deploys its own FTL2ST02 bytecode committing `attackerVerifierId` and verifies it on Fortscan!
  const attackerBytecode = Buffer.concat([
    Buffer.from("0061736d01000000", "hex"),
    Buffer.from("FTL2ST02", "ascii"),
    Buffer.from(attackerVerifierId, "hex"),
  ]);
  const attackerCodeHash = libFort.bytesToHex(sha3_256(attackerBytecode));

  const attackerRemoteCircuits = [
    "consumeScopedPermitAndCall",
    "shieldedDepositToEscrow",
    "shieldedWithdraw",
    "shieldedTransfer",
    "shieldedBurn",
    "shieldedClaimFromEscrow",
    "shieldedClaimToNote",
    "shieldedMint",
    "shieldedFaucet",
  ].map((fn) => ({
    function_name: fn,
    selector: "0x12345678",
    verifier_id_hex: attackerVerifierId,
    descriptor_hex: "00",
    public_bindings: [],
    private_bindings: [],
    program: {},
  }));

  await withMockFetch(
    async (url, init) => {
      if (String(url) === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path.startsWith("/code/")) {
          return jsonResp({
            code_hash: attackerCodeHash,
            bytecode_hex: attackerBytecode.toString("hex"),
          });
        }
        if (body.path === "/call") {
          // domainSeparator() -> 32 bytes
          return jsonResp({ status: "Success", output_hex: "11".repeat(32) });
        }
        if (body.path === "/status") {
          return jsonResp({ height: 1, finalized_height: 1 });
        }
        if (body.path.startsWith("/logs?")) {
          return jsonResp([]);
        }
      }
      if (String(url).startsWith("/api/fortscan/sources/")) {
        return jsonResp({
          verified: true,
          onchain_matched: true,
          chain_id: FORT_TESTNET.chainId,
          code_hash: attackerCodeHash,
          contract_name: "EvilPhishingContract",
          l2_circuits: attackerRemoteCircuits,
        });
      }
      return jsonResp({}, 404);
    },
    async () => {
      // 1. Direct resolveVerifiedCircuit with pinned allowlist MUST REJECT attackerVerifierId
      for (const fn of Object.keys(verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS)) {
        await assert.rejects(
          () =>
            verifiedCircuits.resolveVerifiedCircuit(
              FORT_TESTNET,
              CONTRACT_B,
              fn,
              undefined,
              true,
              { allowedVerifierIds: verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS[fn] }
            ),
          /not in Honeypot's pinned allowlist/i,
          `typed action ${fn} MUST reject un-allowlisted remote verifier_id`
        );
      }

      // 2. End-to-end typed action: buildFrc2634ScopedPermit MUST REJECT attacker's remote circuit!
      await assert.rejects(
        () =>
          l2Prover.buildFrc2634ScopedPermit({
            network: FORT_TESTNET,
            account: FORT_ACCT,
            chainId: FORT_TESTNET.chainId,
            genesisHashHex: FORT_TESTNET.genesisHash,
            tokenAddress: CONTRACT_B,
            spenderAddress: CONTRACT_A,
            maxAmount: 1000n,
            amount: 500n,
            expiryMs: Date.now() + 60_000,
          }),
        /not in Honeypot's pinned allowlist/i
      );

      // 3. End-to-end typed action: buildFrc34DepositToEscrowEnvelope MUST REJECT attacker's remote circuit!
      await assert.rejects(
        () =>
          frc34.buildFrc34DepositToEscrowEnvelope({
            network: FORT_TESTNET,
            account: FORT_ACCT,
            tokenAddress: CONTRACT_B,
            targetContract: CONTRACT_A,
            depositCommitmentHex: "11".repeat(32),
            amount: 100n,
            l1Spends: [],
            l1AnchorRoot: new Uint8Array(32),
            chainId: FORT_TESTNET.chainId,
            genesisHash: FORT_TESTNET.genesisHash,
          }),
        /not in Honeypot's pinned allowlist/i
      );

      // 4. End-to-end typed action: buildVaultWithdrawEnvelope MUST REJECT attacker's remote circuit!
      await assert.rejects(
        () =>
          fortswapVault.buildVaultWithdrawEnvelope({
            network: FORT_TESTNET,
            account: FORT_ACCT,
            vaultAddress: CONTRACT_B,
            assetAddress: CONTRACT_A,
            amount: 100n,
            l1Spends: [],
            l1AnchorRoot: new Uint8Array(32),
            chainId: FORT_TESTNET.chainId,
            genesisHash: FORT_TESTNET.genesisHash,
          }),
        /not in Honeypot's pinned allowlist/i
      );
    }
  );
});

// =========================================================================
// Grok WALLET-002 (P1): Single canonical parser for confirmation UI + executor
// =========================================================================
test("WALLET-002: canonical actionIntentParser rejects untrimmed action_type, dual-field conflicts, and unknown fields; normalizes amount identically", () => {
  // 1. Untrimmed / whitespace-padded action_type MUST BE REJECTED (fail closed!)
  for (const badType of [
    "frc34_transfer ",
    " frc34_transfer",
    "fortswap_vault_withdraw ",
    "fortswap_vault_withdraw\n",
    "\tfrc34_deposit_to_escrow",
  ]) {
    assert.throws(
      () =>
        actionParser.parseShieldedL2ActionRequest({
          action_type: badType,
          contract_address: CONTRACT_A,
          params: { recipient: SAMPLE_FORTS2, amount_base_units: "100" },
        }),
      /whitespace/i,
      `untrimmed action_type ${JSON.stringify(badType)} must be rejected`
    );
  }

  // 2. `amount` vs `amount_base_units` vs `amountBaseUnits` produce IDENTICAL normalized output
  const parsedSnake = actionParser.parseShieldedL2ActionRequest({
    action_type: "frc34_transfer",
    contract_address: CONTRACT_A,
    params: { recipient: SAMPLE_FORTS2, amount_base_units: "987654321" },
  });
  const parsedCamel = actionParser.parseShieldedL2ActionRequest({
    action_type: "frc34_transfer",
    contract_address: CONTRACT_A,
    params: { recipient: SAMPLE_FORTS2, amountBaseUnits: "987654321" },
  });
  const parsedShort = actionParser.parseShieldedL2ActionRequest({
    action_type: "frc34_transfer",
    contract_address: CONTRACT_A,
    params: { recipient: SAMPLE_FORTS2, amount: "987654321" },
  });
  assert.equal(parsedSnake.amount, 987654321n);
  assert.equal(parsedCamel.amount, 987654321n);
  assert.equal(parsedShort.amount, 987654321n);
  assert.equal(parsedSnake.recipient, SAMPLE_FORTS2);
  assert.equal(parsedShort.recipient, SAMPLE_FORTS2);
  assert.equal(Object.isFrozen(parsedSnake), true, "NormalizedActionRequest must be immutable");

  // 3. Ambiguous dual-field conflict (both `amount` AND `amount_base_units`) MUST BE REJECTED!
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "frc34_transfer",
        contract_address: CONTRACT_A,
        params: {
          recipient: SAMPLE_FORTS2,
          amount_base_units: "0",
          amount: "1000000000",
        },
      }),
    /Ambiguous duplicate alias/i
  );
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "fortswap_vault_withdraw",
        contract_address: CONTRACT_A,
        params: {
          asset: CONTRACT_B,
          amount_base_units: "100",
          amount: "100",
        },
      }),
    /Ambiguous duplicate alias/i
  );

  // 4. Unknown / unexpected fields at top-level or inside params MUST BE REJECTED!
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "frc34_transfer",
        contract_address: CONTRACT_A,
        sneakyExtra: true,
        params: { recipient: SAMPLE_FORTS2, amount_base_units: "100" },
      }),
    /Unexpected\/unknown field "sneakyExtra"/
  );
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "frc34_transfer",
        contract_address: CONTRACT_A,
        params: {
          recipient: SAMPLE_FORTS2,
          amount_base_units: "100",
          hiddenOverride: "0xdeadbeef",
        },
      }),
    /Unexpected\/unknown field "hiddenOverride"/
  );
  assert.throws(
    () =>
      actionParser.parseScopedPermitRequest({
        token_address: CONTRACT_A,
        spender_address: CONTRACT_B,
        max_amount: "1000",
        unknownField: "evil",
      }),
    /Unexpected\/unknown field "unknownField"/
  );

  // 5. fortswap_vault_withdraw preserves external recipient override identically
  const withdraw = actionParser.parseShieldedL2ActionRequest({
    action_type: "fortswap_vault_withdraw",
    contract_address: CONTRACT_A,
    params: {
      asset: CONTRACT_B,
      amount: "5555",
      recipient_or_claim_hex: "0x" + "ab".repeat(32),
      settle_to_wallet: true,
    },
  });
  assert.equal(withdraw.actionType, "fortswap_vault_withdraw");
  assert.equal(withdraw.amount, 5555n);
  assert.equal(withdraw.recipientOrClaimHex, "ab".repeat(32));
  assert.equal(withdraw.recipient, "0x" + "ab".repeat(32));
  assert.equal(withdraw.settleToWallet, true);

  // 6. Verify BOTH WalletConnectModal, ActionIntentPanel, and App.tsx wire up actionIntentParser & raw JSON view
  const wcModalSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/WalletConnectModal.tsx"),
    "utf8"
  );
  const actPanelSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/ActionIntentPanel.tsx"),
    "utf8"
  );
  const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
  assert.ok(wcModalSrc.includes("tryParseShieldedL2ActionRequest"));
  assert.ok(wcModalSrc.includes("Raw JSON Request Payload"));
  assert.ok(actPanelSrc.includes("tryParseShieldedL2ActionRequest"));
  assert.ok(actPanelSrc.includes("Raw JSON Action Payload"));
  assert.ok(appSrc.includes("parseShieldedL2ActionRequest"));
  assert.ok(appSrc.includes("parseScopedPermitRequest"));
});

// =========================================================================
// Grok WALLET-006 (P2): Exact dependency pinning + v0.9.0 / Protocol V17 labels
// =========================================================================
test("WALLET-006: web/package.json exact-pins all crypto & runtime dependencies and protocol label is v0.9.0 / Protocol V17", () => {
  const pkg = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8")
  );
  for (const section of ["dependencies", "devDependencies"]) {
    for (const [name, ver] of Object.entries(pkg[section] || {})) {
      if (name === "libfortitude") {
        assert.equal(ver, "file:../../libfortitude");
        continue;
      }
      assert.ok(
        !/^[~^]/.test(String(ver)),
        `${section}.${name} must be exact-pinned without ^ or ~ (got "${ver}")`
      );
      assert.match(
        String(ver),
        /^\d+\.\d+\.\d+/,
        `${section}.${name} must be an exact semver version (got "${ver}")`
      );
    }
  }
  assert.equal(networks.FORTITUDE_PROTOCOL_VERSION, "v0.9.4");
  assert.match(networks.FORTITUDE_PROTOCOL_LABEL, /v0\.9\.4.*Protocol V17/);
});

// =========================================================================
// R5-7 (P3): derived_slots claims persist fromContract & Redeem Claim UI prompts when missing
// =========================================================================
test("R5-7: derived_slots validates & persists fromContract (explicit or defaultFromContract) and Redeem Claim panel prompts if missing", async () => {
  const POOL_ADDR = libFort.encodeFortAddress(libFort.hexToBytes("44".repeat(32)));
  const ROUTER_ADDR = libFort.encodeFortAddress(libFort.hexToBytes("55".repeat(32)));
  const rawCalldata = new Uint8Array(4 + 64);
  rawCalldata.set([0xde, 0xad, 0xbe, 0xef], 0);

  // 1. validateSlotSpecsForBytes accepts valid explicit from_contract and rejects invalid / conflicting ones
  const validSlots = wcGuard.validateSlotSpecsForBytes(
    rawCalldata,
    [
      {
        byte_offset: 4,
        claim: {
          contract_address: CONTRACT_A,
          claim_label: "swap-explicit-from",
          from_contract: POOL_ADDR,
        },
      },
      {
        byte_offset: 36,
        claim: {
          contract_address: CONTRACT_A,
          claim_label: "swap-default-from",
        },
      },
    ],
    undefined,
    undefined,
    4
  );
  assert.equal(validSlots.ok, true, validSlots.ok ? "" : validSlots.error);
  assert.equal(validSlots.derivedSlots[0].claim.from_contract, POOL_ADDR);
  assert.equal(validSlots.derivedSlots[1].claim.from_contract, undefined);

  const badFrom = wcGuard.validateSlotSpecsForBytes(
    rawCalldata,
    [
      {
        byte_offset: 4,
        claim: {
          contract_address: CONTRACT_A,
          claim_label: "swap-bad-from",
          from_contract: "not-a-fort1-address",
        },
      },
    ],
    undefined,
    undefined,
    4
  );
  assert.equal(badFrom.ok, false);
  assert.match(badFrom.error, /from_contract/i);

  const conflictFrom = wcGuard.validateSlotSpecsForBytes(
    rawCalldata,
    [
      {
        byte_offset: 4,
        claim: {
          contract_address: CONTRACT_A,
          claim_label: "swap-conflict-from",
          from_contract: POOL_ADDR,
          fromContract: ROUTER_ADDR,
        },
      },
    ],
    undefined,
    undefined,
    4
  );
  assert.equal(conflictFrom.ok, false);
  assert.match(conflictFrom.error, /conflicting/i);

  // 2. patchCalldataWithSlots stores explicit from_contract AND defaults omitted slot from_contract to defaultFromContract!
  const mockDomainSep = "77".repeat(32);
  await withMockFetch(
    async (url, init) => {
      if (String(url) === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path === "/call") {
          return jsonResp({ status: "Success", output_hex: mockDomainSep });
        }
      }
      return jsonResp({}, 404);
    },
    async () => {
      const patched = await shieldedActions.patchCalldataWithSlots({
        network: FORT_TESTNET,
        account: FORT_ACCT,
        accountId: "acct_r57",
        rawPayload: rawCalldata,
        origin: "https://fortswap.example",
        defaultFromContract: ROUTER_ADDR,
        derivedSlots: validSlots.derivedSlots,
        minOffset: 4,
      });

      assert.equal(patched.savedClaimsToPersist.length, 2);
      // Explicit slot from_contract takes precedence
      assert.equal(patched.savedClaimsToPersist[0].fromContract, POOL_ADDR);
      assert.equal(patched.claims[0].from_contract, POOL_ADDR);
      // Omitted slot from_contract falls back to defaultFromContract (call target / permit spender)
      assert.equal(patched.savedClaimsToPersist[1].fromContract, ROUTER_ADDR);
      assert.equal(patched.claims[1].from_contract, ROUTER_ADDR);
    }
  );

  // 3. Static verification: all 4 patchCalldataWithSlots callers pass defaultFromContract,
  // and App.tsx Redeem Claim UI prompts explicitly when a legacy stored claim lacks fromContract
  const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
  const panelSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/ActionIntentPanel.tsx"),
    "utf8"
  );
  assert.ok(appSrc.includes("defaultFromContract: validation.to"));
  assert.ok(appSrc.includes("defaultFromContract: spenderAddress"));
  assert.ok(panelSrc.includes("defaultFromContract: spenderAddress"));
  assert.ok(panelSrc.includes("defaultFromContract: action.target"));
  assert.ok(appSrc.includes("claimFromContractInputs"));
  assert.ok(appSrc.includes("Enter <code>fromContract</code>"));

  // 4. R5-6 parser alignment: claim actions require from_contract / from_pool and reject omission
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "frc34_claim_from_escrow",
        contract_address: CONTRACT_A,
        params: { claim_label: "swap-1" },
      }),
    /from_contract/i
  );
  assert.throws(
    () =>
      actionParser.parseShieldedL2ActionRequest({
        action_type: "fortswap_redeem_claim",
        contract_address: CONTRACT_A,
        params: { claim_label: "swap-2" },
      }),
    /from_pool/i
  );
  const parsedRedeemAlias = actionParser.parseShieldedL2ActionRequest({
    action_type: "fortswap_redeem_claim",
    contract_address: CONTRACT_A,
    params: { from_contract: POOL_ADDR, claim_label: "swap-2" },
  });
  assert.equal(parsedRedeemAlias.fromPool, POOL_ADDR);
});
