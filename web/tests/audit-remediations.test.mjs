import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { encodeFunctionData, parseAbi } from "viem";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const libFort = await import("libfortitude");
await libFort.initFortZk(fs.readFileSync(path.resolve(__dirname, "../public/fort_zk.wasm")));

const l2Prover = await import(pathToFileURL(path.join(compiledDir, "services/l2Prover.js")).href);
const shieldedActions = await import(
  pathToFileURL(path.join(compiledDir, "services/shieldedActions.js")).href
);
const wcGuard = await import(pathToFileURL(path.join(compiledDir, "services/wcGuard.js")).href);
const calldataDecoders = await import(
  pathToFileURL(path.join(compiledDir, "services/calldataDecoders.js")).href
);
const deployCallback = await import(
  pathToFileURL(path.join(compiledDir, "services/deployCallback.js")).href
);
const verifiedCircuits = await import(
  pathToFileURL(path.join(compiledDir, "services/verifiedCircuits.js")).href
);
const oracleBridge = await import(
  pathToFileURL(path.join(compiledDir, "services/oracleBridge.js")).href
);
const swapBridge = await import(
  pathToFileURL(path.join(compiledDir, "services/swapBridge.js")).href
);
const rpc = await import(pathToFileURL(path.join(compiledDir, "services/rpc.js")).href);
const frc34 = await import(pathToFileURL(path.join(compiledDir, "services/frc34.js")).href);
const fortswapVault = await import(
  pathToFileURL(path.join(compiledDir, "services/fortswapVault.js")).href
);
const noteSyncCache = await import(
  pathToFileURL(path.join(compiledDir, "services/noteSyncCache.js")).href
);
const networks = await import(pathToFileURL(path.join(compiledDir, "services/networks.js")).href);
const wcCrypto = await import(pathToFileURL(path.join(compiledDir, "crypto/wcCrypto.js")).href);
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

function buildEncryptedL1Note(
  account,
  valueBigInt,
  assetIdBytes,
  blindingBytes,
  memoText = "",
  chainId = undefined
) {
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(account.viewingEk);
  const te = new TextEncoder();
  const algByte = Uint8Array.of(2);
  const pt = new Uint8Array(144);
  let v = valueBigInt;
  for (let i = 0; i < 16; i++) {
    pt[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  pt.set(assetIdBytes, 16);
  pt.set(blindingBytes, 48);
  const memoBytes = te.encode(memoText).subarray(0, 64);
  pt.set(memoBytes, 80);

  const spendPk = libFort.zkDeriveSpendPk(account.spendKey);
  const stealthPkHash = libFort.zkDeriveStealthPkHash(spendPk, sharedSecret, blindingBytes);
  const commitment = libFort.zkNoteCommitment(valueBigInt, stealthPkHash, assetIdBytes, blindingBytes);

  let etag;
  let ks;
  let mac;
  let ct;
  if (chainId !== undefined) {
    const cid = new Uint8Array(8);
    new DataView(cid.buffer).setBigUint64(0, BigInt(chainId), true);
    etag = sha3_256(
      Buffer.concat([te.encode("fort:etag:v4:"), algByte, sharedSecret, cid, commitment, kemCt])
    ).subarray(0, 4);
    ks = shake256(
      Buffer.concat([te.encode("fort:enc:v4:"), algByte, sharedSecret, cid, commitment, kemCt]),
      { dkLen: 144 }
    );
    ct = new Uint8Array(144);
    for (let i = 0; i < 144; i++) ct[i] = pt[i] ^ ks[i];
    mac = sha3_256(
      Buffer.concat([te.encode("fort:mac:v4:"), algByte, sharedSecret, cid, commitment, kemCt, ct])
    );
  } else {
    etag = sha3_256(Buffer.concat([te.encode("fort:etag:v3:"), algByte, sharedSecret, kemCt])).subarray(0, 4);
    ks = shake256(Buffer.concat([te.encode("fort:enc:v3:"), algByte, sharedSecret, kemCt]), { dkLen: 144 });
    ct = new Uint8Array(144);
    for (let i = 0; i < 144; i++) ct[i] = pt[i] ^ ks[i];
    mac = sha3_256(Buffer.concat([te.encode("fort:mac:v3:"), algByte, sharedSecret, kemCt, ct]));
  }

  return {
    commitment,
    commitmentHex: libFort.bytesToHex(commitment),
    wire: {
      outputIndex: 0,
      kemAlg: 2,
      kemCiphertextHex: libFort.bytesToHex(kemCt),
      ephemeralTagHex: libFort.bytesToHex(etag),
      ciphertextHex: libFort.bytesToHex(ct),
      macHex: libFort.bytesToHex(mac),
      commitmentHex: libFort.bytesToHex(commitment),
    },
    noteRecord: {
      leaf_index: 0,
      commitment: libFort.bytesToHex(commitment),
      encrypted_note: {
        kem_alg: 2,
        kem_ciphertext: Array.from(kemCt),
        ephemeral_tag: Array.from(etag),
        ciphertext: Array.from(ct),
        mac: Array.from(mac),
      },
    },
  };
}

// =========================================================================
// WALLET-001: waitForFortitudeTxReceipt fails fast on 400/403/disallowed
// =========================================================================
test("WALLET-001: waitForFortitudeTxReceipt fails fast on 400 disallowed and on-chain failure", async () => {
  const txHash = "a".repeat(64);
  const t0 = Date.now();
  await withMockFetch(
    async () => jsonResp({ error: "disallowed fortitude path" }, 400),
    async () => {
      await assert.rejects(
        () => rpc.waitForFortitudeTxReceipt(FORT_TESTNET, txHash, 30_000, 1_000),
        /disallowed|400/i
      );
    }
  );
  assert.ok(Date.now() - t0 < 2_000, "must fail fast on 400 instead of polling until timeout");

  await withMockFetch(
    async () => jsonResp({ status: "failed", error: "revert: insufficient balance" }, 200),
    async () => {
      await assert.rejects(
        () => rpc.waitForFortitudeTxReceipt(FORT_TESTNET, txHash, 10_000, 50),
        /failed/i
      );
    }
  );

  await withMockFetch(
    async () =>
      jsonResp(
        { status: "finalized", block_height: 123, receipt: { success: true, block_height: 123 } },
        200
      ),
    async () => {
      const receipt = await rpc.waitForFortitudeTxReceipt(FORT_TESTNET, txHash, 10_000, 50);
      assert.equal(receipt.blockHeight, 123);
      assert.equal(receipt.success, true);
    }
  );
});

// =========================================================================
// WALLET-002: FRC-34 note sealing uses canonical KoalaBear digests only
// =========================================================================
test("WALLET-002: frc34.ts eliminates raw non-canonical randomBytes32 in all note/transfer paths", () => {
  const frc34Src = fs.readFileSync(
    path.resolve(__dirname, "../src/services/frc34.ts"),
    "utf8"
  );
  assert.ok(
    !frc34Src.includes("randomBytes32"),
    "frc34.ts must use randomCanonicalDigest() instead of raw randomBytes32()"
  );
  assert.ok(
    frc34Src.includes("randomCanonicalDigest()"),
    "frc34.ts must call randomCanonicalDigest()"
  );
});

// =========================================================================
// WALLET-003: Oracle Bridge write-call assembly, selector check, & activity scope
// =========================================================================
test("WALLET-003: assembleAndValidateWriteCall prepends verified selector and rejects spoofing/l2CircuitId", () => {
  const sig = "transfer(tag32,uint256)";
  const selHex = libFort.bytesToHex(libFort.fip4Selector(sig));
  const argsHex = "aa".repeat(32) + "01" + "00".repeat(31);

  const ok = oracleBridge.assembleAndValidateWriteCall({
    writeSessionId: "ws_1",
    contractAddress: CONTRACT_A,
    methodSignature: sig,
    selectorHex: "0x" + selHex,
    calldataHex: "0x" + argsHex,
    attachedFortBaseUnits: "1000000",
  });
  assert.equal(ok.selectorHex, selHex);
  assert.equal(ok.attachedValue, 1_000_000n);
  assert.equal(ok.fullCalldataBytes.length, 4 + 64);
  assert.equal(libFort.bytesToHex(ok.fullCalldataBytes.subarray(0, 4)), selHex);

  // Spoofed selector mismatch MUST be rejected
  assert.throws(
    () =>
      oracleBridge.assembleAndValidateWriteCall({
        writeSessionId: "ws_1",
        contractAddress: CONTRACT_A,
        methodSignature: sig,
        selectorHex: "0xdeadbeef",
        calldataHex: "0x" + argsHex,
      }),
    /does not match/i
  );

  // Unsupported l2CircuitId MUST be rejected
  assert.throws(
    () =>
      oracleBridge.assembleAndValidateWriteCall({
        writeSessionId: "ws_1",
        contractAddress: CONTRACT_A,
        methodSignature: sig,
        selectorHex: selHex,
        calldataHex: argsHex,
        l2CircuitId: "custom_circuit_v1",
      }),
    /l2CircuitId/i
  );

  // Malformed attachedFortBaseUnits MUST be rejected
  assert.throws(
    () =>
      oracleBridge.assembleAndValidateWriteCall({
        writeSessionId: "ws_1",
        contractAddress: CONTRACT_A,
        methodSignature: sig,
        selectorHex: selHex,
        calldataHex: argsHex,
        attachedFortBaseUnits: "-10",
      }),
    /non-negative/i
  );

  // validateContractActivityScope enforces contract allowlist & log cap
  assert.doesNotThrow(() =>
    oracleBridge.validateContractActivityScope(
      {
        contractAddress: CONTRACT_A,
        logs: Array.from({ length: 10 }, () => ({ blockHeight: 150 })),
      },
      { contractAddresses: [CONTRACT_A], minBlockHeight: 100, maxBlockHeight: 200 }
    )
  );

  assert.throws(
    () =>
      oracleBridge.validateContractActivityScope(
        {
          contractAddress: CONTRACT_B,
          logs: [],
        },
        { contractAddresses: [CONTRACT_A], minBlockHeight: 100, maxBlockHeight: 200 }
      ),
    /outside the approved view session/i
  );

  assert.throws(
    () =>
      oracleBridge.validateContractActivityScope(
        {
          contractAddress: CONTRACT_A,
          logs: Array.from({ length: 65 }, () => ({ blockHeight: 150 })),
        },
        { contractAddresses: [CONTRACT_A], minBlockHeight: 100, maxBlockHeight: 200 }
      ),
    /exceeds max/i
  );
});

// =========================================================================
// WALLET-005 & R4-5 & R4-6: Origin claim isolation + permit slot bounds
// =========================================================================
test("WALLET-005 / R4-5 / R4-6: namespaceClaimLabel blocks origin: spoofing and validateSlotSpecsForBytes supports permit minOffset=0", () => {
  assert.throws(
    () => l2Prover.namespaceClaimLabel("origin:https://victim.example|swap-1", "https://evil.example"),
    /origin:/
  );
  assert.throws(
    () => l2Prover.namespaceClaimLabel("swap|injected", "https://evil.example"),
    /\|/
  );
  assert.equal(
    l2Prover.namespaceClaimLabel("origin:https://a.example|swap-1", null, {
      allowInternalPreScoped: true,
    }),
    "origin:https://a.example|swap-1"
  );

  // R4-5: derived_slots with origin: prefix MUST be rejected
  const cbBuf = new Uint8Array(32 + 1813);
  const badOriginSlot = wcGuard.validateSlotSpecsForBytes(
    cbBuf,
    [{ byte_offset: 0, claim: { contract_address: CONTRACT_A, claim_label: "origin:https://victim|x" } }],
    undefined,
    undefined,
    0
  );
  assert.equal(badOriginSlot.ok, false);

  // R4-6: permit callback_data_hex allows byte_offset=0 for derived_slots + adjacent 1332B payout_slots
  const permitSlotsOk = wcGuard.validateSlotSpecsForBytes(
    cbBuf,
    [{ byte_offset: 0, claim: { contract_address: CONTRACT_A, claim_label: "swap-out-1" } }],
    [{ byte_offset: 32, encoding: "fip115_sealed", amount_base_units: "500000000" }],
    undefined,
    0
  );
  assert.equal(permitSlotsOk.ok, true);
  assert.equal(permitSlotsOk.derivedSlots?.length, 1);
  assert.equal(permitSlotsOk.payoutSlots?.length, 1);

  // Standard contract calldata (minOffset=4) MUST reject byte_offset=0 (protects 4-byte FIP-4 selector)
  const txSlotZero = wcGuard.validateSlotSpecsForBytes(
    cbBuf,
    [{ byte_offset: 0, claim: { contract_address: CONTRACT_A, claim_label: "swap-out-1" } }],
    undefined,
    undefined,
    4
  );
  assert.equal(txSlotZero.ok, false);
});

// =========================================================================
// WALLET-006 / Grok WALLET-001 / Grok WALLET-003: Unconditional global spendSk block, (chainId, contract) contractSpendSk isolation, cross-contract tag block & bytecode pinning
// =========================================================================
test("WALLET-006 / Grok WALLET-001: global spendSk unconditionally blocked, (chainId, contract) contractSpendSk isolation, and cross-contract tag unconditionally blocked", async () => {
  const nonceHex = "0x" + "11".repeat(32);
  const baseCtx = {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    deriveScopedTag: async (addr) =>
      libFort.zkCallerTag(FORT_ACCT.spendKey, libFort.decodeFortAddress(addr)),
  };

  // Global $wallet.spendSk is UNCONDITIONALLY blocked (even in private_digests or $wallet.poseidon2!)
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr("$wallet.spendSk", baseCtx, true),
    /unconditionally forbidden/
  );
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.spendSk, ${nonceHex})`,
        baseCtx,
        false
      ),
    /unconditionally forbidden/
  );

  // Contract-scoped $wallet.contractSpendSk succeeds and differs across BOTH contractAddress AND chainId!
  const kA = await l2Prover.resolveWalletDigestExpr("$wallet.contractSpendSk", baseCtx, true);
  const kB = await l2Prover.resolveWalletDigestExpr(
    "$wallet.contractSpendSk",
    { ...baseCtx, targetContractAddress: CONTRACT_B },
    true
  );
  const kOtherChain = await l2Prover.resolveWalletDigestExpr(
    "$wallet.contractSpendSk",
    { ...baseCtx, chainId: 4134 },
    true
  );
  assert.equal(kA.length, 32);
  assert.notEqual(libFort.bytesToHex(kA), libFort.bytesToHex(kB));
  assert.notEqual(libFort.bytesToHex(kA), libFort.bytesToHex(kOtherChain));

  // Cross-contract $wallet.scopedTag:<other> is UNCONDITIONALLY blocked in generic verified L2 calls!
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr(`$wallet.scopedTag:${CONTRACT_B}`, baseCtx, false),
    /cross-contract.*forbidden/i
  );

  // Self-contract tag always allowed
  const selfTag = await l2Prover.resolveWalletDigestExpr(
    `$wallet.scopedTag:${CONTRACT_A}`,
    baseCtx,
    false
  );
  assert.equal(selfTag.length, 32);

  // extractCrossContractTagTargets finds foreign targets only
  const targets = l2Prover.extractCrossContractTagTargets(
    {
      public_bytes32: {
        selfTag: `$wallet.scopedTag:${CONTRACT_A}`,
        foreignTag: `$wallet.scopedTag:${CONTRACT_B}`,
      },
    },
    CONTRACT_A
  );
  assert.deepEqual(targets, [CONTRACT_B.toLowerCase()]);
});

test("WALLET-006 / Grok WALLET-003: verifiedCircuits prefers bundled pinned circuit and gates remote circuits on live bytecode verifier_id", async () => {
  verifiedCircuits.clearVerifiedCircuitsCache();

  const bundledVerifierId = "11".repeat(32);
  const rogueVerifierId = "99".repeat(32);
  const committedRemoteId = "22".repeat(32);

  // Construct live contract bytecode containing FTL2ST02 + bundledVerifierId + committedRemoteId (NOT rogueVerifierId)
  const bytecode = Buffer.concat([
    Buffer.from("0061736d01000000", "hex"),
    Buffer.from("FTL2ST02", "ascii"),
    Buffer.from(bundledVerifierId, "hex"),
    Buffer.from("deadbeef", "hex"),
    Buffer.from(committedRemoteId, "hex"),
  ]);
  const liveCodeHash = libFort.bytesToHex(sha3_256(bytecode));

  assert.equal(verifiedCircuits.isVerifierIdCommittedInBytecode(bytecode, bundledVerifierId), true);
  assert.equal(verifiedCircuits.isVerifierIdCommittedInBytecode(bytecode, rogueVerifierId), false);

  const bundledCircuit = {
    function_name: "transfer",
    selector: "0x12345678",
    verifier_id_hex: bundledVerifierId,
    descriptor_hex: "00",
    public_bindings: [],
    private_bindings: [],
    program: {},
  };
  const rogueFortscanCircuit = {
    function_name: "transfer",
    selector: "0x12345678",
    verifier_id_hex: rogueVerifierId,
    descriptor_hex: "ff",
    public_bindings: [],
    private_bindings: [],
    program: {},
  };
  const validRemoteCircuit = {
    function_name: "customAction",
    selector: "0xabcdef01",
    verifier_id_hex: committedRemoteId,
    descriptor_hex: "01",
    public_bindings: [],
    private_bindings: [],
    program: {},
  };

  await withMockFetch(
    async (url, init) => {
      const u = String(url);
      if (u === "/api/fortitude") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.path.startsWith("/code/")) {
          return jsonResp({
            code_hash: liveCodeHash,
            bytecode_hex: bytecode.toString("hex"),
          });
        }
      }
      if (u.startsWith("/api/fortscan/sources/")) {
        return jsonResp({
          verified: true,
          onchain_matched: true,
          chain_id: FORT_TESTNET.chainId,
          code_hash: liveCodeHash,
          contract_name: "MockContract",
          l2_circuits: [rogueFortscanCircuit, validRemoteCircuit],
        });
      }
      return jsonResp({}, 404);
    },
    async () => {
      // 1. Standard function with bundled circuit committed in bytecode -> MUST pick bundled over rogue Fortscan!
      const resBundled = await verifiedCircuits.resolveVerifiedCircuit(
        FORT_TESTNET,
        CONTRACT_A,
        "transfer",
        [bundledCircuit],
        false
      );
      assert.equal(resBundled.source, "bundled");
      assert.equal(resBundled.circuit.verifier_id_hex, bundledVerifierId);

      // 2. Remote circuit whose verifier_id IS committed in bytecode -> accepted!
      const resRemote = await verifiedCircuits.resolveVerifiedCircuit(
        FORT_TESTNET,
        CONTRACT_A,
        "customAction",
        undefined,
        true
      );
      assert.equal(resRemote.source, "fortscan-verified");
      assert.equal(resRemote.circuit.verifier_id_hex, committedRemoteId);

      // 3. Rogue Fortscan circuit NOT committed in bytecode -> REJECTED when no bundled circuit!
      await assert.rejects(
        () =>
          verifiedCircuits.resolveVerifiedCircuit(
            FORT_TESTNET,
            CONTRACT_A,
            "transfer",
            undefined,
            true
          ),
        /No bytecode-committed verified FIP-114 L2 circuit/
      );
    }
  );

  // 4. Compromised RPC returning bytecode whose SHA3-256 != reported code_hash -> MUST throw!
  verifiedCircuits.clearVerifiedCircuitsCache();
  await withMockFetch(
    async (url) => {
      if (String(url) === "/api/fortitude") {
        return jsonResp({
          code_hash: "ff".repeat(32),
          bytecode_hex: bytecode.toString("hex"),
        });
      }
      return jsonResp({}, 404);
    },
    async () => {
      await assert.rejects(
        () =>
          verifiedCircuits.resolveVerifiedCircuit(
            FORT_TESTNET,
            CONTRACT_B,
            "customAction",
            undefined,
            true
          ),
        /disagrees with reported code_hash/
      );
    }
  );
});

// =========================================================================
// WALLET-008: Trailing-byte calldata decoding, permit opHash check, FORTDEP1 fee
// =========================================================================
test("WALLET-008: calldataDecoders catch trailing-byte evasion on approve & setApprovalForAll", () => {
  const spender = "0000000000000000000000001234567890abcdef1234567890abcdef12345678";
  const maxU256 = "f".repeat(64);
  // Append 1 rogue 0x00 trailing byte to unlimited ERC-20 approve
  const evmApproveWithTrail = `0x095ea7b3${spender}${maxU256}00`;
  const decEvm = calldataDecoders.decodeEvmCalldata(evmApproveWithTrail);
  assert.ok(decEvm, "must still decode approve with trailing byte");
  assert.equal(decEvm.action, "approve");
  assert.equal(decEvm.isHighRisk, true);
  assert.equal(decEvm.trailingBytes, 1);
  assert.match(decEvm.riskMessage, /unlimited/i);
  assert.match(decEvm.riskMessage, /trailing byte/i);

  // Append 4 trailing bytes to setApprovalForAll(op, true)
  const boolTrue = "0".repeat(63) + "1";
  const setAllWithTrail = `0xa22cb465${spender}${boolTrue}deadbeef`;
  const decAll = calldataDecoders.decodeEvmCalldata(setAllWithTrail);
  assert.ok(decAll);
  assert.equal(decAll.action, "setApprovalForAll");
  assert.equal(decAll.isHighRisk, true);
  assert.equal(decAll.trailingBytes, 4);

  // Append 1 trailing byte to FRC-20 unlimited approve
  const frcSel = libFort.bytesToHex(libFort.fip4Selector("approve(tag32,uint256)"));
  const frcApproveWithTrail = `0x${frcSel}${"aa".repeat(32)}${"ff".repeat(32)}00`;
  const decFrc = calldataDecoders.decodeFrc20Calldata(frcApproveWithTrail);
  assert.ok(decFrc);
  assert.equal(decFrc.action, "FRC-20 approve()");
  assert.equal(decFrc.isUnlimited, true);
  assert.equal(decFrc.trailingBytes, 1);
});

test("WALLET-008: buildFrc2634ScopedPermit rejects mismatched operationHashHex vs callbackDataHex", async () => {
  await assert.rejects(
    () =>
      l2Prover.buildFrc2634ScopedPermit({
        network: FORT_TESTNET,
        account: FORT_ACCT,
        chainId: FORT_TESTNET.chainId,
        genesisHashHex: FORT_TESTNET.genesisHash,
        tokenAddress: CONTRACT_A,
        spenderAddress: CONTRACT_B,
        maxAmount: 1000n,
        amount: 500n,
        expiryMs: Date.now() + 60_000,
        callbackDataHex: "0x" + "11".repeat(32),
        operationHashHex: "0x" + "ff".repeat(32),
      }),
    /does not match Poseidon2\(callback_data_hex\)/
  );
});

test("WALLET-008: buildFortShieldedDeploy creatorOnlyInit charges fee for full FORTDEP1 (+40B) wrapped payload", () => {
  const rawWasm = new Uint8Array(200).fill(0x41);
  const feeWrapped = fortitudeCrypto.fortShieldedDeployFee(rawWasm.length + 40);
  const feeRaw = fortitudeCrypto.fortShieldedDeployFee(rawWasm.length);
  assert.ok(feeWrapped > feeRaw, "FORTDEP1 +40B wrapper must increase deploy fee");

  const blind = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("dep-blind"));
  const builtNote = buildEncryptedL1Note(
    FORT_ACCT,
    feeWrapped + 1_000_000n,
    new Uint8Array(32),
    blind
  );
  const owned = fortitudeCrypto.scanFortOwnedNotes(FORT_ACCT, [builtNote.noteRecord]);
  assert.equal(owned.length, 1);
  const tree = libFort.computeLocalNoteMerklePath([builtNote.commitment], 0);
  const deployRes = fortitudeCrypto.buildFortShieldedDeploy({
    account: FORT_ACCT,
    spends: [{ note: owned[0], merklePath: tree.path }],
    bytecode: rawWasm,
    creatorOnlyInit: true,
    anchorRoot: tree.noteRoot,
    chainId: FORT_TESTNET.chainId,
    genesisHash: FORT_TESTNET.genesisHash,
  });
  const bodyShielded = deployRes.tx.body.kind.Shielded;
  assert.equal(BigInt(deployRes.fee), feeWrapped);
  assert.equal(BigInt(bodyShielded.fee), feeWrapped);
  assert.equal(bodyShielded.payload.length, rawWasm.length + 40);
});

// =========================================================================
// WALLET-014 / Grok WALLET-004 / WALLET-015 / WALLET-017:
// Zero /nullifier/<nf> probes, epoch 0->1 note retention, zero isNullified probes
// =========================================================================
test("WALLET-014 / Grok WALLET-004 / WALLET-015: getFortitudeUnspentNotes issues ZERO /nullifier/ queries and retains epoch-0 notes across rollover", async () => {
  noteSyncCache.clearVolatileNoteSyncCache();
  const epoch0Note = buildEncryptedL1Note(
    FORT_ACCT,
    42_000_000n,
    new Uint8Array(32),
    libFort.zkPoseidon2HashBytes(new TextEncoder().encode("epoch0-blind"))
  );
  const pathsCalled = [];

  await withMockFetch(
    async (url, init) => {
      assert.equal(String(url), "/api/fortitude");
      const body = JSON.parse(String(init?.body ?? "{}"));
      const p = String(body.path);
      pathsCalled.push(p);

      if (p === "/status") {
        return jsonResp({ height: 5, finalized_height: 5, note_tree_epoch: 1 });
      }
      if (p === "/finality/latest") {
        return jsonResp({ height: 5, note_epoch: 1, note_count: 0 });
      }
      if (p.startsWith("/notes/epoch/0")) {
        const cursor = Number(new URL("http://x" + p).searchParams.get("cursor") ?? "0");
        const notes = cursor === 0 ? [epoch0Note.noteRecord] : [];
        return jsonResp({ epoch: 0, from: cursor, limit: 256, next_cursor: 1, has_more: false, notes });
      }
      if (p.startsWith("/notes?")) {
        return jsonResp({ epoch: 1, from: 0, limit: 256, next_cursor: 0, has_more: false, notes: [] });
      }
      if (p.startsWith("/blocks?")) {
        return jsonResp({ blocks: [{ height: 1, transactions: [] }, { height: 5, transactions: [] }] });
      }
      if (p.startsWith("/nullifier/")) {
        throw new Error(`PRIVACY VIOLATION: per-nullifier probe called (${p})!`);
      }
      return jsonResp({}, 404);
    },
    async () => {
      const res = await rpc.getFortitudeUnspentNotes(FORT_TESTNET, FORT_ACCT);
      assert.equal(res.notes.length, 1, "epoch-0 owned note MUST survive rollover to epoch 1");
      assert.equal(res.notes[0].value, 42_000_000n);
      assert.ok(
        pathsCalled.some((p) => p.startsWith("/blocks?") && p.includes("witnesses=false")),
        "must sync public nullifiers in bulk via /blocks?...&witnesses=false"
      );
      assert.ok(
        pathsCalled.some((p) => p.startsWith("/notes/epoch/0")),
        "must scan prior epoch via /notes/epoch/0"
      );
      assert.ok(
        !pathsCalled.some((p) => p.startsWith("/nullifier/")),
        "must NEVER issue per-nullifier /nullifier/<nf> RPC probes"
      );
    }
  );
});

test("WALLET-014 / WALLET-017: syncFrc34AccountState issues ZERO isNullified calls and uses /block/<h>/receipts on dense blocks", async () => {
  frc34.clearVolatileFrc34Cache();
  const pathsCalled = [];
  const simSelectors = [];
  const isNullifiedSel = libFort.bytesToHex(libFort.fip4Selector("isNullified(bytes32)"));
  const nextLeafSel = libFort.bytesToHex(libFort.fip4Selector("nextLeafIndex()"));

  // Build 2000 dummy logs on height 10 to trigger dense-block /block/10/receipts fallback!
  const denseLogs = Array.from({ length: 2000 }, (_, i) => ({
    height: 10,
    tx_index: i,
    log_index: 0,
    contract: CONTRACT_A,
    topic0: "00".repeat(32),
    data_hex: "",
  }));

  await withMockFetch(
    async (url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const p = String(body.path);
      pathsCalled.push(p);
      if (p === "/status") {
        return jsonResp({ height: 10, finalized_height: 10 });
      }
      if (p.startsWith("/logs?")) {
        return jsonResp(denseLogs);
      }
      if (p === "/block/10/receipts") {
        return jsonResp({ receipts: [] });
      }
      if (p === "/call") {
        const dataHex = String(body.body?.data_hex ?? "").replace(/^0x/i, "").toLowerCase();
        const sel = dataHex.slice(0, 8);
        simSelectors.push(sel);
        if (sel === nextLeafSel) {
          return jsonResp({ status: "Success", output_hex: "00".repeat(8) });
        }
        // domainSeparator() -> 32 bytes
        return jsonResp({ status: "Success", output_hex: "11".repeat(32) });
      }
      return jsonResp({}, 404);
    },
    async () => {
      const state = await frc34.syncFrc34AccountState(FORT_TESTNET, CONTRACT_A, FORT_ACCT);
      assert.equal(state.ownedNotes.length, 0);
      assert.ok(
        !simSelectors.includes(isNullifiedSel),
        "syncFrc34AccountState MUST NOT call isNullified(nf) RPC"
      );
      assert.ok(
        pathsCalled.includes("/block/10/receipts"),
        "dense 2000-log block MUST trigger /block/10/receipts fallback"
      );
    }
  );
});

// =========================================================================
// WALLET-016 / PQ-008: Hybrid Post-Quantum X25519 + ML-KEM-1024 WalletConnect E2E
// =========================================================================
test("WALLET-016 / PQ-008: Hybrid X25519 + ML-KEM-1024 handshake derives identical session keys and binds transcript", async () => {
  const dappX = wcCrypto.generateX25519Keypair();
  const walletX = wcCrypto.generateX25519Keypair();
  const dappPq = wcCrypto.generateMlKem1024Keypair();

  const walletRes = await wcCrypto.deriveHybridSessionKeyAsWallet(
    walletX.privateKeyHex,
    dappX.publicKeyHex,
    dappPq.publicKeyHex
  );
  const dappRes = await wcCrypto.deriveHybridSessionKeyAsDapp(
    dappX.privateKeyHex,
    walletX.publicKeyHex,
    dappPq.secretKeyHex,
    walletRes.mlKemCiphertextHex,
    dappPq.publicKeyHex
  );

  assert.equal(walletRes.e2eSuite, "x25519-mlkem1024");
  assert.equal(dappRes.e2eSuite, "x25519-mlkem1024");
  assert.equal(walletRes.sessionKeyHex, dappRes.sessionKeyHex);
  assert.equal(walletRes.sessionTopic, dappRes.sessionTopic);
  assert.equal(walletRes.safetyCode, dappRes.safetyCode);

  const enc = await wcCrypto.e2eEncrypt(
    walletRes.sessionKeyHex,
    { ok: true, msg: "pq-secure" },
    `${walletRes.sessionTopic}:wallet`
  );
  const dec = await wcCrypto.e2eDecrypt(
    dappRes.sessionKeyHex,
    enc,
    `${dappRes.sessionTopic}:wallet`
  );
  assert.deepEqual(dec, { ok: true, msg: "pq-secure" });

  // Corrupted ML-KEM ciphertext MUST derive a different key (proving PQ secret genuinely contributes!)
  const tamperedCt =
    (walletRes.mlKemCiphertextHex.startsWith("00") ? "ff" : "00") +
    walletRes.mlKemCiphertextHex.slice(2);
  const tamperedRes = await wcCrypto.deriveHybridSessionKeyAsDapp(
    dappX.privateKeyHex,
    walletX.publicKeyHex,
    dappPq.secretKeyHex,
    tamperedCt,
    dappPq.publicKeyHex
  );
  assert.notEqual(tamperedRes.sessionKeyHex, walletRes.sessionKeyHex);
});

// =========================================================================
// INTERCHAIN-001: LI.FI Diamond calldata decoding & anti-blind-signing
// =========================================================================
test("INTERCHAIN-001: validateLifiDiamondCalldata accepts matching swap/bridge and blocks hijacked receiver, slippage, chain, or unknown selector", () => {
  const user = "0x1111111111111111111111111111111111111111";
  const attacker = "0x9999999999999999999999999999999999999999";
  const usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const weth = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
  const abi = parseAbi([
    "function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData) payable",
    "function startBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
  ]);

  const futureDeadline = Math.floor(Date.now() / 1000) + 3600;
  const uniswapRouter02 = "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45";
  const goodSwapData = encodeFunctionData({
    abi,
    functionName: "swapTokensGeneric",
    args: [
      "0x" + "01".repeat(32),
      "honeypot",
      "0x0000000000000000000000000000000000000000",
      user,
      500_000n,
      [
        {
          callTo: uniswapRouter02,
          approveTo: uniswapRouter02,
          sendingAssetId: usdc,
          receivingAssetId: weth,
          fromAmount: 1_000_000n,
          callData: "0x12345678",
          requiresDeposit: true,
        },
      ],
    ],
  });

  const okSwap = swapBridge.validateLifiDiamondCalldata({
    data: goodSwapData,
    isSwap: true,
    expectedFromAddress: user,
    expectedFromTokenAddr: usdc,
    expectedToTokenAddr: weth,
    expectedFromAmount: 1_000_000n,
    expectedToAmountMin: 500_000n,
    expectedToChainId: 1,
  });
  assert.equal(okSwap.functionName, "swapTokensGeneric");
  assert.equal(okSwap.receiver, user);

  // Hijacked receiver MUST be rejected
  const hijackedSwap = encodeFunctionData({
    abi,
    functionName: "swapTokensGeneric",
    args: [
      "0x" + "01".repeat(32),
      "honeypot",
      "0x0000000000000000000000000000000000000000",
      attacker,
      500_000n,
      [
        {
          callTo: uniswapRouter02,
          approveTo: uniswapRouter02,
          sendingAssetId: usdc,
          receivingAssetId: weth,
          fromAmount: 1_000_000n,
          callData: "0x12345678",
          requiresDeposit: true,
        },
      ],
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: hijackedSwap,
        isSwap: true,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: weth,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 500_000n,
        expectedToChainId: 1,
      }),
    /receiver/i
  );

  // Valid AcrossV3 bridge passes; hasDestinationCall=true rejected
  const makeBridge = (destChainId, hasDestCall) =>
    encodeFunctionData({
      abi,
      functionName: "startBridgeTokensViaAcrossV3",
      args: [
        {
          transactionId: "0x" + "02".repeat(32),
          bridge: "across",
          integrator: "honeypot",
          referrer: "0x0000000000000000000000000000000000000000",
          sendingAssetId: usdc,
          receiver: user,
          minAmount: 1_000_000n,
          destinationChainId: BigInt(destChainId),
          hasSourceSwaps: false,
          hasDestinationCall: hasDestCall,
        },
        {
          receiverAddress: user,
          refundAddress: user,
          receivingAssetId: usdc,
          outputAmount: 995_000n,
          outputAmountPercent: 0n,
          exclusiveRelayer: "0x0000000000000000000000000000000000000000",
          quoteTimestamp: futureDeadline - 3600,
          fillDeadline: futureDeadline,
          exclusivityDeadline: 0,
          message: "0x",
        },
      ],
    });

  const okBridge = swapBridge.validateLifiDiamondCalldata({
    data: makeBridge(8453, false),
    isSwap: false,
    expectedFromAddress: user,
    expectedFromTokenAddr: usdc,
    expectedToTokenAddr: usdc,
    expectedFromAmount: 1_000_000n,
    expectedToAmountMin: 990_000n,
    expectedToChainId: 8453,
    expectedFromChainId: 1,
  });
  assert.equal(okBridge.functionName, "startBridgeTokensViaAcrossV3");

  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeBridge(8453, true),
        isSwap: false,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: usdc,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 990_000n,
        expectedToChainId: 8453,
      }),
    /hasDestinationCall/i
  );

  // Unknown selector MUST be rejected (anti-blind-signing)
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: "0xdeadbeef" + "00".repeat(32),
        isSwap: true,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: weth,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 500_000n,
        expectedToChainId: 1,
      }),
    /unverified LI\.FI Diamond calldata/i
  );
});

// =========================================================================
// INTERCHAIN-002: Audit receipt cryptographic commitment + Merkle verification
// =========================================================================
test("INTERCHAIN-002: verifyAndBuildAuditReceipt verifies commitment & Merkle root and rejects tampering", async () => {
  const blind = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("audit-blind-1"));
  const note = buildEncryptedL1Note(
    FORT_ACCT,
    7_777_000n,
    new Uint8Array(32),
    blind,
    "audit-memo",
    FORT_TESTNET.chainId
  );
  const merkle = libFort.computeLocalNoteMerklePath([note.commitment], 0);

  const bundle = await oracleBridge.verifyAndBuildAuditReceipt({
    account: FORT_ACCT,
    chainId: FORT_TESTNET.chainId,
    txHash: "0x" + "cc".repeat(32),
    blockHeight: 55,
    leafIndex: 0,
    note: note.wire,
    commitments: [note.commitment],
    verifiedNoteRoot: merkle.noteRoot,
  });
  assert.equal(bundle.version, "fort-audit-receipt-v1");
  assert.equal(bundle.valueBaseUnits, "7777000");
  assert.equal(bundle.commitmentHex, note.commitmentHex);
  assert.equal(bundle.memoUtf8, "audit-memo");

  // Tampered wire commitmentHex MUST be rejected!
  await assert.rejects(
    () =>
      oracleBridge.verifyAndBuildAuditReceipt({
        account: FORT_ACCT,
        chainId: FORT_TESTNET.chainId,
        txHash: "0x" + "cc".repeat(32),
        blockHeight: 55,
        leafIndex: 0,
        note: { ...note.wire, commitmentHex: "ff".repeat(32) },
        commitments: [note.commitment],
        verifiedNoteRoot: merkle.noteRoot,
      }),
    /does not match wire commitment|does not belong to the active Fortitude account/i
  );

  // Tampered verifiedNoteRoot MUST be rejected!
  const fakeRoot = new Uint8Array(32).fill(0xee);
  await assert.rejects(
    () =>
      oracleBridge.verifyAndBuildAuditReceipt({
        account: FORT_ACCT,
        chainId: FORT_TESTNET.chainId,
        txHash: "0x" + "cc".repeat(32),
        blockHeight: 55,
        leafIndex: 0,
        note: note.wire,
        commitments: [note.commitment],
        verifiedNoteRoot: fakeRoot,
      }),
    /Merkle/i
  );
});

// =========================================================================
// PASS 1 RE-AUDIT REGRESSION TESTS (FORTSCAN-003, B1..B5, M1..M7)
// =========================================================================

test("FORTSCAN-003: deployCallback extracts #cb= secret, scrubs hash, survives StrictMode double-invoke, and attaches X-Callback-Secret header", () => {
  const sec = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const r1 = deployCallback.extractCallbackSecretFromHash(`#cb=${sec}`);
  assert.equal(r1.secret, sec);
  assert.equal(r1.cleanHash, "");

  const r2 = deployCallback.extractCallbackSecretFromHash(`#step=2&cb=${encodeURIComponent(sec)}&tab=init`);
  assert.equal(r2.secret, sec);
  assert.equal(r2.cleanHash, "#step=2&tab=init");

  const r3 = deployCallback.extractCallbackSecretFromHash("#cb=short");
  assert.equal(r3.secret, null);
  assert.equal(r3.cleanHash, "");

  // Pass 2 StrictMode regression: simulate render #1 scrubbing `location.hash` via `replaceState`,
  // followed by render #2 when `location.hash` is already empty — secret MUST still be returned!
  deployCallback.clearCallbackSecretCacheForTests();
  const fakeLoc = {
    pathname: "/deploy",
    search: "?intent=dep_strictmode_1",
    hash: `#cb=${sec}&view=deploy`,
  };
  let replacedUrl = "";
  const fakeHist = {
    replaceState: (_data, _unused, url) => {
      replacedUrl = String(url ?? "");
      const hashIdx = replacedUrl.indexOf("#");
      fakeLoc.hash = hashIdx >= 0 ? replacedUrl.slice(hashIdx) : "";
    },
  };
  const firstCall = deployCallback.consumeCallbackSecretFromLocation("intent:dep_strictmode_1", fakeLoc, fakeHist);
  assert.equal(firstCall, sec);
  assert.equal(fakeLoc.hash, "#view=deploy", "must scrub cb= while preserving other hash params");
  assert.equal(replacedUrl, "/deploy?intent=dep_strictmode_1#view=deploy");

  // Second call (StrictMode remount / re-render with empty/scrubbed hash) MUST preserve the secret!
  const secondCall = deployCallback.consumeCallbackSecretFromLocation("intent:dep_strictmode_1", fakeLoc, fakeHist);
  assert.equal(secondCall, sec, "StrictMode second invocation must still return cached callback secret");
  // Distinct intent key MUST NOT inherit another intent's secret
  const otherIntent = deployCallback.consumeCallbackSecretFromLocation("intent:dep_other", fakeLoc, fakeHist);
  assert.equal(otherIntent, null);

  const hdrsWith = deployCallback.buildDeployCallbackHeaders(secondCall);
  assert.equal(hdrsWith["X-Callback-Secret"], sec);
  assert.equal(hdrsWith["content-type"], "application/json");

  const hdrsWithout = deployCallback.buildDeployCallbackHeaders(null);
  assert.equal("X-Callback-Secret" in hdrsWithout, false);
});

test("B1 (INTERCHAIN-001): validateLifiDiamondCalldata validates ALL bridge facet structs and rejects Mayan / tampered receivers / low minAmount / Pass 2 gaps", async () => {
  const user = "0x1111111111111111111111111111111111111111";
  const attacker = "0x9999999999999999999999999999999999999999";
  const usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"; // Ethereum canonical USDC
  const baseUsdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"; // Base canonical USDC
  const weth = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
  const worthlessToken = "0xdead00000000000000000000000000000000beef";
  const userB32 = "0x" + "00".repeat(12) + user.slice(2);
  const attackerB32 = "0x" + "00".repeat(12) + attacker.slice(2);

  const facetAbi = parseAbi([
    "function startBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
    "function swapAndStartBridgeTokensViaAcrossV3((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (address receiverAddress, address refundAddress, address receivingAssetId, uint256 outputAmount, uint64 outputAmountPercent, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message) _acrossData) payable",
    "function startBridgeTokensViaStargate((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes32 assetId, (uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) sendParams, (uint256 nativeFee, uint256 lzTokenFee) fee, address refundAddress) _stargateData) payable",
    "function swapAndStartBridgeTokensViaStargate((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (bytes32 assetId, (uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) sendParams, (uint256 nativeFee, uint256 lzTokenFee) fee, address refundAddress) _stargateData) payable",
    "function swapAndStartBridgeTokensViaHop((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData, (uint256 bonderFee, uint256 amountOutMin, uint256 deadline, uint256 destinationAmountOutMin, uint256 destinationDeadline, address hopBridge, address relayer, uint256 relayerFee, uint256 nativeFee) _hopData) payable",
    "function startBridgeTokensViaCctp((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (uint32 dstDomain, uint256 maxFee, uint32 minFinalityThreshold, bytes32 nonEVMReceiver) _cctpData) payable",
    "function startBridgeTokensViaDeBridgeDln((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes receivingAssetId, uint256 minAmountOut, bytes receiver) _deBridgeDlnData) payable",
    "function startBridgeTokensViaMayan((bytes32 transactionId, string bridge, string integrator, address referrer, address sendingAssetId, address receiver, uint256 minAmount, uint256 destinationChainId, bool hasSourceSwaps, bool hasDestinationCall) _bridgeData, (bytes32 nonEVMReceiver, address mayanProtocol, bytes protocolData) _mayanData) payable",
  ]);

  const baseBridgeData = {
    transactionId: "0x" + "02".repeat(32),
    bridge: "across",
    integrator: "honeypot",
    referrer: "0x0000000000000000000000000000000000000000",
    sendingAssetId: usdc,
    receiver: user,
    minAmount: 1_000_000n,
    destinationChainId: 8453n,
    hasSourceSwaps: false,
    hasDestinationCall: false,
  };
  const nowSecB1 = Math.floor(Date.now() / 1000);
  const baseAcross = {
    receiverAddress: user,
    refundAddress: user,
    receivingAssetId: baseUsdc,
    outputAmount: 995_000n,
    outputAmountPercent: 995_000_000_000_000_000n,
    exclusiveRelayer: "0x0000000000000000000000000000000000000000",
    quoteTimestamp: nowSecB1,
    fillDeadline: nowSecB1 + 3600,
    exclusivityDeadline: 0,
    message: "0x",
  };
  const checkBridge = (data, overrides = {}) =>
    swapBridge.validateLifiDiamondCalldata({
      data,
      isSwap: false,
      expectedFromAddress: user,
      expectedFromTokenAddr: usdc,
      expectedToTokenAddr: baseUsdc,
      expectedFromAmount: 1_000_000n,
      expectedToAmountMin: 990_000n,
      expectedToChainId: 8453,
      expectedFromChainId: 1,
      ...overrides,
    });

  // 1. Tampered AcrossV3 receiverAddress -> REJECTED!
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "startBridgeTokensViaAcrossV3",
          args: [baseBridgeData, { ...baseAcross, receiverAddress: attacker }],
        })
      ),
    /AcrossV3 receiverAddress/
  );
  // 2. Tampered AcrossV3 refundAddress, receivingAssetId, outputAmount, non-empty message -> REJECTED!
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "startBridgeTokensViaAcrossV3",
          args: [baseBridgeData, { ...baseAcross, refundAddress: attacker }],
        })
      ),
    /AcrossV3 refundAddress/
  );
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "startBridgeTokensViaAcrossV3",
          args: [baseBridgeData, { ...baseAcross, receivingAssetId: weth }],
        })
      ),
    /AcrossV3 receivingAssetId/
  );
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "startBridgeTokensViaAcrossV3",
          args: [baseBridgeData, { ...baseAcross, outputAmount: 100n }],
        })
      ),
    /AcrossV3 outputAmount/
  );
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "startBridgeTokensViaAcrossV3",
          args: [baseBridgeData, { ...baseAcross, message: "0xdeadbeef" }],
        })
      ),
    /AcrossV3 destination message/
  );

  // 3. swapAndStartBridgeTokensViaAcrossV3: low minAmount AND tampered outputAmountPercent=1n -> REJECTED!
  const swapLegUsdc = {
    callTo: "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap SwapRouter02
    approveTo: "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
    sendingAssetId: weth,
    receivingAssetId: usdc,
    fromAmount: 1_000_000n,
    callData: "0x04e45aaf00000000",
    requiresDeposit: true,
  };
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "swapAndStartBridgeTokensViaAcrossV3",
          args: [
            { ...baseBridgeData, minAmount: 1n, hasSourceSwaps: true },
            [swapLegUsdc],
            baseAcross,
          ],
        }),
        { expectedFromTokenAddr: weth }
      ),
    /minAmount.*below quoted minimum/
  );
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "swapAndStartBridgeTokensViaAcrossV3",
          args: [
            { ...baseBridgeData, hasSourceSwaps: true },
            [swapLegUsdc],
            { ...baseAcross, outputAmountPercent: 1n },
          ],
        }),
        { expectedFromTokenAddr: weth }
      ),
    /AcrossV3 outputAmountPercent/
  );
  // Valid swapAndStartBridgeTokensViaAcrossV3 with 99.5% outputAmountPercent passes!
  assert.equal(
    checkBridge(
      encodeFunctionData({
        abi: facetAbi,
        functionName: "swapAndStartBridgeTokensViaAcrossV3",
        args: [
          { ...baseBridgeData, hasSourceSwaps: true },
          [swapLegUsdc],
          baseAcross,
        ],
      }),
      { expectedFromTokenAddr: weth }
    ).functionName,
    "swapAndStartBridgeTokensViaAcrossV3"
  );

  // 4. Stargate: valid passes; tampered sendParams.to / minAmountLD / wrong dstEid / worthless bridged asset -> REJECTED!
  const makeStargate = (toB32, minLD, dstEid = 30184) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "startBridgeTokensViaStargate",
      args: [
        baseBridgeData,
        {
          assetId: "0x" + "00".repeat(32),
          sendParams: {
            dstEid,
            to: toB32,
            amountLD: 1_000_000n,
            minAmountLD: minLD,
            extraOptions: "0x",
            composeMsg: "0x",
            oftCmd: "0x",
          },
          fee: { nativeFee: 1000n, lzTokenFee: 0n },
          refundAddress: user,
        },
      ],
    });
  assert.equal(checkBridge(makeStargate(userB32, 995_000n)).functionName, "startBridgeTokensViaStargate");
  assert.throws(() => checkBridge(makeStargate(attackerB32, 995_000n)), /Stargate sendParams\.to/);
  assert.throws(() => checkBridge(makeStargate(userB32, 100n)), /Stargate minAmountLD/);
  assert.throws(() => checkBridge(makeStargate(userB32, 995_000n, 30110)), /Stargate sendParams\.dstEid/);

  // Pass 2 B1: swapAndStartBridgeTokensViaStargate swapping into worthless/mismatched token -> REJECTED!
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "swapAndStartBridgeTokensViaStargate",
          args: [
            { ...baseBridgeData, sendingAssetId: worthlessToken, hasSourceSwaps: true },
            [{ ...swapLegUsdc, receivingAssetId: worthlessToken }],
            {
              assetId: "0x" + "00".repeat(32),
              sendParams: {
                dstEid: 30184,
                to: userB32,
                amountLD: 1_000_000n,
                minAmountLD: 995_000n,
                extraOptions: "0x",
                composeMsg: "0x",
                oftCmd: "0x",
              },
              fee: { nativeFee: 1000n, lzTokenFee: 0n },
              refundAddress: user,
            },
          ],
        }),
        { expectedFromTokenAddr: weth }
      ),
    /Stargate bridged asset/
  );
  // Swap leg receivingAssetId disagrees with bridgeData.sendingAssetId -> REJECTED!
  assert.throws(
    () =>
      checkBridge(
        encodeFunctionData({
          abi: facetAbi,
          functionName: "swapAndStartBridgeTokensViaStargate",
          args: [
            { ...baseBridgeData, sendingAssetId: usdc, hasSourceSwaps: true },
            [{ ...swapLegUsdc, receivingAssetId: worthlessToken }],
            {
              assetId: "0x" + "00".repeat(32),
              sendParams: {
                dstEid: 30184,
                to: userB32,
                amountLD: 1_000_000n,
                minAmountLD: 995_000n,
                extraOptions: "0x",
                composeMsg: "0x",
                oftCmd: "0x",
              },
              fee: { nativeFee: 1000n, lzTokenFee: 0n },
              refundAddress: user,
            },
          ],
        }),
        { expectedFromTokenAddr: weth }
      ),
    /source-swap receivingAssetId/
  );

  // Pass 2 B1: Hop amountOutMin=0n with hasSourceSwap=true AND excessive bonderFee -> REJECTED!
  const makeSwapHop = (amountOutMin, bonderFee = 2_000n, relayerFee = 0n) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "swapAndStartBridgeTokensViaHop",
      args: [
        { ...baseBridgeData, hasSourceSwaps: true },
        [swapLegUsdc],
        {
          bonderFee,
          amountOutMin,
          deadline: BigInt(nowSecB1 + 3600),
          destinationAmountOutMin: 995_000n,
          destinationDeadline: BigInt(nowSecB1 + 7200),
          hopBridge: "0x3666f603cc164936c1b87e207f36beba4ac5f18a", // Canonical Hop L1 USDC Bridge
          relayer: "0x0000000000000000000000000000000000000000",
          relayerFee,
          nativeFee: 0n,
        },
      ],
    });
  assert.equal(
    checkBridge(makeSwapHop(995_000n, 5_000n), { expectedFromTokenAddr: weth }).functionName,
    "swapAndStartBridgeTokensViaHop"
  );
  assert.throws(
    () => checkBridge(makeSwapHop(0n, 5_000n), { expectedFromTokenAddr: weth }),
    /Hop amountOutMin/
  );
  assert.throws(
    () => checkBridge(makeSwapHop(995_000n, 50_000n), { expectedFromTokenAddr: weth }),
    /Hop fees/
  );

  // Pass 2 B1: CCTP valid passes (dstDomain=6 for Base); wrong dstDomain or non-USDC -> REJECTED!
  const makeCctp = (dstDomain, sendingAsset = usdc) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "startBridgeTokensViaCctp",
      args: [
        { ...baseBridgeData, sendingAssetId: sendingAsset },
        {
          dstDomain,
          maxFee: 2_000n,
          minFinalityThreshold: 1000,
          nonEVMReceiver: "0x" + "00".repeat(32),
        },
      ],
    });
  assert.equal(checkBridge(makeCctp(6)).functionName, "startBridgeTokensViaCctp");
  assert.throws(() => checkBridge(makeCctp(3)), /CCTP dstDomain/);
  assert.throws(
    () => checkBridge(makeCctp(6, weth), { expectedFromTokenAddr: weth }),
    /CCTP sendingAssetId/
  );

  // 5. deBridge DLN: valid passes; tampered receiver / minAmountOut -> REJECTED!
  const makeDln = (rec, minOut) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "startBridgeTokensViaDeBridgeDln",
      args: [
        baseBridgeData,
        {
          receivingAssetId: baseUsdc,
          minAmountOut: minOut,
          receiver: rec,
        },
      ],
    });
  assert.equal(checkBridge(makeDln(user, 995_000n)).functionName, "startBridgeTokensViaDeBridgeDln");
  assert.throws(() => checkBridge(makeDln(attacker, 995_000n)), /deBridge DLN receiver/);
  assert.throws(() => checkBridge(makeDln(user, 100n)), /deBridge DLN minAmountOut/);

  // 6. Opaque Mayan facet -> REJECTED!
  const mayanData = encodeFunctionData({
    abi: facetAbi,
    functionName: "startBridgeTokensViaMayan",
    args: [
      baseBridgeData,
      {
        nonEVMReceiver: "0x" + "00".repeat(32),
        mayanProtocol: user,
        protocolData: "0x1234",
      },
    ],
  });
  assert.throws(() => checkBridge(mayanData), /unverified LI\.FI Diamond calldata/);

  // 7. Pass 3 BSC decimal-scaling regression: BSC 18-dec USDC <-> Base 6-dec USDC!
  const bscUsdc = "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d";
  const bscWeth = "0x2170ed0880ac9a755fd29b2688956bd959f933f8";
  const makeBscToBaseStargate = (minAmt, sgMinLD) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "swapAndStartBridgeTokensViaStargate",
      args: [
        {
          ...baseBridgeData,
          sendingAssetId: bscUsdc,
          minAmount: minAmt,
          destinationChainId: 8453n,
          hasSourceSwaps: true,
        },
        [
          {
            callTo: "0x13f4ea83d0bd40e75c8222d548643674974568dd", // PancakeSwap SmartRouter (BSC)
            approveTo: "0x13f4ea83d0bd40e75c8222d548643674974568dd",
            sendingAssetId: bscWeth,
            receivingAssetId: bscUsdc,
            fromAmount: 1_000_000_000_000_000_000n,
            callData: "0x04e45aaf00000000",
            requiresDeposit: true,
          },
        ],
        {
          assetId: "0x" + "00".repeat(32),
          sendParams: {
            dstEid: 30184, // Base
            to: userB32,
            amountLD: minAmt,
            minAmountLD: sgMinLD,
            extraOptions: "0x",
            composeMsg: "0x",
            oftCmd: "0x",
          },
          fee: { nativeFee: 1000n, lzTokenFee: 0n },
          refundAddress: user,
        },
      ],
    });

  // Unscaled 600_000_000n on BSC 18-dec (12 orders of magnitude too small!) -> REJECTED!
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeBscToBaseStargate(600_000_000n, 600_000_000n),
        isSwap: false,
        expectedFromAddress: user,
        expectedFromTokenAddr: bscWeth,
        expectedToTokenAddr: baseUsdc,
        expectedFromAmount: 1_000_000_000_000_000_000n,
        expectedToAmountMin: 594_000_000n, // 594 USDC in Base 6-dec
        expectedFromChainId: 56,
        expectedToChainId: 8453,
      }),
    /minAmount.*below quoted minimum/
  );
  // Properly 18-dec scaled 600_000_000n * 10^12 -> PASSES!
  const scaled600Bsc = 600_000_000n * 10n ** 12n;
  assert.equal(
    swapBridge.validateLifiDiamondCalldata({
      data: makeBscToBaseStargate(scaled600Bsc, 595_000_000n * 10n ** 12n),
      isSwap: false,
      expectedFromAddress: user,
      expectedFromTokenAddr: bscWeth,
      expectedToTokenAddr: baseUsdc,
      expectedFromAmount: 1_000_000_000_000_000_000n,
      expectedToAmountMin: 594_000_000n,
      expectedFromChainId: 56,
      expectedToChainId: 8453,
    }).functionName,
    "swapAndStartBridgeTokensViaStargate"
  );
  // Reverse direction: Base 6-dec USDC -> BSC 18-dec USDC (dstEid 30102):
  const makeBaseToBscStargate = (minAmt, sgMinLD) =>
    encodeFunctionData({
      abi: facetAbi,
      functionName: "startBridgeTokensViaStargate",
      args: [
        {
          ...baseBridgeData,
          sendingAssetId: baseUsdc,
          minAmount: minAmt,
          destinationChainId: 56n,
          hasSourceSwaps: false,
        },
        {
          assetId: "0x" + "00".repeat(32),
          sendParams: {
            dstEid: 30102, // BSC
            to: userB32,
            amountLD: minAmt,
            minAmountLD: sgMinLD,
            extraOptions: "0x",
            composeMsg: "0x",
            oftCmd: "0x",
          },
          fee: { nativeFee: 1000n, lzTokenFee: 0n },
          refundAddress: user,
        },
      ],
    });
  assert.equal(
    swapBridge.validateLifiDiamondCalldata({
      data: makeBaseToBscStargate(600_000_000n, 595_000_000n),
      isSwap: false,
      expectedFromAddress: user,
      expectedFromTokenAddr: baseUsdc,
      expectedToTokenAddr: bscUsdc,
      expectedFromAmount: 600_000_000n,
      expectedToAmountMin: 594_000_000n * 10n ** 12n, // 594 USDC in BSC 18-dec
      expectedFromChainId: 8453,
      expectedToChainId: 56,
    }).functionName,
    "startBridgeTokensViaStargate"
  );
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: makeBaseToBscStargate(600_000_000n, 100n),
        isSwap: false,
        expectedFromAddress: user,
        expectedFromTokenAddr: baseUsdc,
        expectedToTokenAddr: bscUsdc,
        expectedFromAmount: 600_000_000n,
        expectedToAmountMin: 594_000_000n * 10n ** 12n,
        expectedFromChainId: 8453,
        expectedToChainId: 56,
      }),
    /Stargate minAmountLD/
  );

  // 8. fetchSwapOrBridgeQuote rejects response omitting action.toAddress
  const ethNet = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 1);
  const baseNet = networks.DEFAULT_NETWORKS.find((n) => n.chainId === 8453);
  await withMockFetch(
    async () =>
      jsonResp({
        action: {}, // missing toAddress!
        estimate: { fromAmount: "1000000", toAmount: "995000", toAmountMin: "990000" },
        transactionRequest: {
          to: "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
          data: makeDln(user, 995_000n),
          value: "0x0",
          chainId: 1,
        },
      }),
    async () => {
      await assert.rejects(
        () =>
          swapBridge.fetchSwapOrBridgeQuote({
            fromNetwork: ethNet,
            toNetwork: baseNet,
            fromToken: { address: usdc, symbol: "USDC", name: "USDC", decimals: 6, kind: "erc20" },
            toToken: { address: baseUsdc, symbol: "USDC", name: "USDC", decimals: 6, kind: "erc20" },
            fromAmountRaw: 1_000_000n,
            fromAddress: user,
            slippagePct: 0.5,
          }),
        /action\.toAddress/
      );
    }
  );
});

test("B2 (WALLET-005 / R4-5): pre-scoped Saved Claim redemption works with allowInternalPreScoped (including >128-char scoped labels) while untrusted origin: stays blocked", async () => {
  // Wallet-internal Saved Claim redemption with allowInternalPreScoped: true succeeds
  assert.equal(
    l2Prover.namespaceClaimLabel("origin:https://dapp.example|claim1", null, {
      allowInternalPreScoped: true,
    }),
    "origin:https://dapp.example|claim1"
  );
  // Pass 2 B2: 100-char claim label scoped under `mcp:hcid_...` exceeds 128 chars total (~138 chars)
  // and MUST succeed with `allowInternalPreScoped: true` (never stranded!)
  const longRawLabel = "swap_order_" + "a".repeat(89); // 100 chars
  assert.equal(longRawLabel.length, 100);
  const longScopedMcp = l2Prover.namespaceClaimLabel(longRawLabel, "mcp:hcid_1234567890abcdef123456");
  assert.ok(longScopedMcp.length > 128 && longScopedMcp.length <= 256);
  assert.equal(
    l2Prover.namespaceClaimLabel(longScopedMcp, null, { allowInternalPreScoped: true }),
    longScopedMcp
  );
  // Still reject absurdly huge pre-scoped labels > 256 chars
  assert.throws(
    () =>
      l2Prover.namespaceClaimLabel("origin:mcp:hcid_abc|" + "x".repeat(250), null, {
        allowInternalPreScoped: true,
      }),
    /256/
  );
  // Untrusted caller without allowInternalPreScoped MUST be rejected
  assert.throws(
    () => l2Prover.namespaceClaimLabel("origin:https://dapp.example|claim1", "https://evil.example"),
    /origin:/
  );
  // MCP origins isolate distinct clients and never collide with internal `vault-exit:`
  const mcpA = l2Prover.namespaceClaimLabel("swap-1", "mcp:hcid_client_a");
  const mcpB = l2Prover.namespaceClaimLabel("swap-1", "mcp:hcid_client_b");
  assert.notEqual(mcpA, mcpB);
  assert.ok(mcpA.startsWith("origin:mcp:hcid_client_a|"));

  // executeResumableVaultRedeemClaim rejects untrusted origin: without allowInternalPreScoped
  await assert.rejects(
    () =>
      shieldedActions.executeResumableVaultRedeemClaim({
        network: FORT_TESTNET,
        account: FORT_ACCT,
        accountId: "primary24:0",
        chainId: FORT_TESTNET.chainId,
        genesisHash: FORT_TESTNET.genesisHash,
        vaultAddress: CONTRACT_A,
        claimLabel: "origin:https://victim.example|claim1",
        origin: "https://evil.example",
        onPersistExit: async () => {},
      }),
    /origin:/
  );
});

test("B3 (WALLET-017): dense block parses fort-node top-level data.decoded_logs and nextLeafIndex uses cache.tree.leaves.length", async () => {
  frc34.clearVolatileFrc34Cache();
  let logsFetchCount = 0;
  let onchainNextLeaf = 2;
  const nextLeafSel = libFort.bytesToHex(libFort.fip4Selector("nextLeafIndex()"));

  // Construct valid ShieldedMint event args (146 bytes: minter(32) + cm0(32) + cm1(32) + mintNf(32) + pad(16) + bytesLen(2)=0)
  const mintArgs = new Uint8Array(146);
  mintArgs.fill(0x22, 32, 64); // cm0
  mintArgs.fill(0x33, 64, 96); // cm1
  const mintArgsHex = libFort.bytesToHex(mintArgs);

  const denseFiller = Array.from({ length: 2000 }, (_, i) => ({
    block_height: 10,
    tx_index: i,
    log_index: 0,
    contract: CONTRACT_A,
    event_name: "OtherEvent",
    data_hex: "",
  }));

  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const p = String(body.path);
      if (p === "/status") return jsonResp({ height: 10, finalized_height: 10 });
      if (p.startsWith("/logs?")) {
        logsFetchCount++;
        return jsonResp(denseFiller);
      }
      if (p === "/block/10/receipts") {
        // Real fort-node format: top-level `decoded_logs`!
        return jsonResp({
          height: 10,
          receipts: [],
          decoded_logs: [
            {
              address: CONTRACT_B,
              event_name: "ShieldedMint",
              args_hex: mintArgsHex,
              tx_index: 0,
              log_index: 0,
            },
            {
              address: CONTRACT_A,
              event_name: "ShieldedMint",
              args_hex: mintArgsHex,
              tx_index: 1,
              log_index: 1,
            },
          ],
        });
      }
      if (p === "/call") {
        const sel = String(body.body?.data_hex ?? "").replace(/^0x/i, "").toLowerCase().slice(0, 8);
        if (sel === nextLeafSel) {
          const b = new Uint8Array(8);
          b[0] = onchainNextLeaf;
          return jsonResp({ status: "Success", output_hex: libFort.bytesToHex(b) });
        }
        return jsonResp({ status: "Success", output_hex: "11".repeat(32) });
      }
      return jsonResp({}, 404);
    },
    async () => {
      // 1. When onchain nextLeafIndex === 2 (matches 2 inserted leaves from top-level decoded_logs), NO resync wipe!
      const st1 = await frc34.syncFrc34AccountState(FORT_TESTNET, CONTRACT_A, FORT_ACCT);
      assert.equal(st1.tree.leaves.length, 2, "must insert 2 leaves from top-level data.decoded_logs for CONTRACT_A only");
      assert.equal(logsFetchCount, 1, "must NOT wipe cache when onchain nextLeafIndex === tree.leaves.length");

      // 2. When onchain nextLeafIndex jumps ahead (5 > 2), self-heal resync MUST trigger!
      onchainNextLeaf = 5;
      await frc34.syncFrc34AccountState(FORT_TESTNET, CONTRACT_A, FORT_ACCT);
      assert.ok(logsFetchCount >= 2, "must trigger self-heal resync when onchain nextLeafIndex > tree.leaves.length");
    }
  );
});

test("B5 (WALLET-006 / Grok WALLET-001): fail-closed global spendSk & cross-tag bans, structural contract binding in poseidon2, Mode 1 selector check", async () => {
  // Canonical KoalaBear digest distinct from CONTRACT_A (0x11..11) and CONTRACT_B (0x22..22)
  const nonceHex = "0x" + "33".repeat(32);

  const ctxBase = {
    spendSk: SPEND_SK,
    ownerPk: OWNER_PK,
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    deriveScopedTag: async (addr) =>
      libFort.zkCallerTag(FORT_ACCT.spendKey, libFort.decodeFortAddress(addr)),
  };

  // 1. Global $wallet.spendSk is unconditionally rejected!
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr("$wallet.spendSk", ctxBase, true),
    /unconditionally forbidden/
  );
  // 2. Cross-contract $wallet.scopedTag is unconditionally rejected!
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr(`$wallet.scopedTag:${CONTRACT_B}`, ctxBase, false),
    /cross-contract.*forbidden/i
  );

  // 3. Whitespace after `$wallet.scopedTag:` MUST still be detected by extractCrossContractTagTargets!
  const foundWithSpace = l2Prover.extractCrossContractTagTargets(
    { public_bytes32: { foreign: `$wallet.scopedTag:   ${CONTRACT_B}` } },
    CONTRACT_A
  );
  assert.deepEqual(foundWithSpace, [CONTRACT_B.toLowerCase()]);

  // 4. 0x46545201 with $wallet.contractSpendSk WITHOUT structural contract binding -> REJECTED!
  await assert.rejects(
    () =>
      l2Prover.resolveWalletDigestExpr(
        `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, ${nonceHex})`,
        ctxBase,
        false
      ),
    /exact structural contract-address binding/
  );
  // Same expression with exact structural $wallet.hash(CONTRACT_A) -> ALLOWED!
  const boundRes = await l2Prover.resolveWalletDigestExpr(
    `$wallet.poseidon2(0x46545201, $wallet.contractSpendSk, $wallet.hash(${CONTRACT_A}), ${nonceHex})`,
    ctxBase,
    false
  );
  assert.equal(boundRes.length, 32);

  // 5. Mode 1 ABI encoding rejects ABI entry whose selector disagrees with circuit.selector!
  const routerCircuits = JSON.parse(
    fs.readFileSync(path.join(__dirname, "fixtures/FortSwapV2Router.circuits.json"), "utf8")
  );
  const depCircuit = routerCircuits.find((c) => c.function_name === "depositFRC20WithTagProof");
  const spoofedAbi = {
    entries: [
      {
        name: "depositFRC20WithTagProof",
        selector: "0xdeadbeef", // mismatched!
        inputs: [{ name: "zkProof", type: "bytes" }],
      },
    ],
  };
  await assert.rejects(
    () =>
      l2Prover.proveAndBuildVerifiedL2Payload({
        circuit: depCircuit,
        abi: spoofedAbi,
        contractAddress: CONTRACT_A,
        chainId: 4314,
        params: {
          contractAddress: CONTRACT_A,
          functionName: "depositFRC20WithTagProof",
          privateDigests: {},
          publicBytes32: {},
        },
        ctx: ctxBase,
      }),
    /Verified ABI entry matching selector|does not match/i
  );
});

test("M1 & M2 (WALLET-014 / WALLET-015): syncPublicSpentNullifiers exceeds 50k blocks and multi-epoch spends reject mixing / resolve retained roots", async () => {
  noteSyncCache.clearAllNoteSyncCachesForTests();
  const targetNf = "aa".repeat(32);
  let maxToRequested = 0;

  // M1: Sync past 50,000 blocks (50,500) without truncating!
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const u = new URL("http://x" + body.path);
      const fromH = Number(u.searchParams.get("from"));
      const toH = Number(u.searchParams.get("to"));
      if (toH > maxToRequested) maxToRequested = toH;
      const blocks =
        fromH <= 50_500 && toH >= 50_500
          ? [{ height: 50_500, txs: [{ body: { kind: { Shielded: { nullifiers: [targetNf] } } } }] }]
          : [];
      return jsonResp({ blocks });
    },
    async () => {
      const nfs = await rpc.syncPublicSpentNullifiers(FORT_TESTNET, 50_500);
      assert.equal(maxToRequested, 50_500);
      assert.equal(nfs.has(targetNf), true, "nullifier at block 50,500 MUST be synced without 50k truncation");
    }
  );

  // Adaptive bisection: when a 10-block batch returns HTTP 413 ("response too large"), bisect down to smaller chunks cleanly!
  const bisectNet = { ...FORT_TESTNET, genesisHash: "0x" + "cc".repeat(32) };
  const bisectNf = "bb".repeat(32);
  let sawBisectedChunk = false;
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const u = new URL("http://x" + body.path);
      const fromH = Number(u.searchParams.get("from"));
      const toH = Number(u.searchParams.get("to"));
      const span = toH - fromH + 1;
      if (span > 2 && fromH <= 15 && toH >= 15) {
        return jsonResp({ error: "response too large" }, 413);
      }
      if (span <= 2 && fromH <= 15 && toH >= 15) sawBisectedChunk = true;
      const blocks =
        fromH <= 15 && toH >= 15
          ? [{ height: 15, txs: [{ body: { kind: { Shielded: { nullifiers: [bisectNf] } } } }] }]
          : [];
      return jsonResp({ blocks });
    },
    async () => {
      const nfs = await rpc.syncPublicSpentNullifiers(bisectNet, 25);
      assert.equal(sawBisectedChunk, true, "syncPublicSpentNullifiers must adaptively bisect HTTP 413 batches");
      assert.equal(nfs.has(bisectNf), true, "nullifier inside oversized batch range must still be synced");
    }
  );

  // M2: selectFortNotesForSpend refuses to mix notes from epoch 0 and epoch 1
  const nEp0 = { leaf_index: 0, value: 600n, epoch: 0, commitment: new Uint8Array(32), nullifier_hex: "01".repeat(32) };
  const nEp1 = { leaf_index: 0, value: 600n, epoch: 1, commitment: new Uint8Array(32), nullifier_hex: "02".repeat(32) };
  assert.throws(() => rpc.selectFortNotesForSpend([nEp0, nEp1], 1000n), /single-epoch/);

  // Auto-consolidation planner handles 3+ same-epoch notes AND cross-epoch notes cleanly
  const FORT = 10n ** 18n;
  const FEE = 10n ** 15n; // 0.001 FORT
  const plan4 = rpc.planFortNoteConsolidation(
    [
      { value: 10n * FORT, epoch: 0 },
      { value: 10n * FORT, epoch: 0 },
      { value: 10n * FORT, epoch: 0 },
      { value: 10n * FORT, epoch: 0 },
    ],
    30n * FORT + FEE,
    FEE
  );
  assert.equal(plan4.feasible, true);
  assert.equal(plan4.steps.length, 2, "4x 10 FORT notes consolidate in 2 merges to cover 30.001 FORT");
  const planCrossEpoch = rpc.planFortNoteConsolidation(
    [
      { value: 20n * FORT, epoch: 0 },
      { value: 20n * FORT, epoch: 1 },
    ],
    30n * FORT + FEE,
    FEE
  );
  assert.equal(planCrossEpoch.feasible, true);
  assert.equal(planCrossEpoch.steps.length, 1);
  assert.equal(planCrossEpoch.steps[0].kind, "migrate_epoch");
  const planInsufficient = rpc.planFortNoteConsolidation(
    [
      { value: 10n * FORT, epoch: 0 },
      { value: 10n * FORT, epoch: 0 },
    ],
    30n * FORT + FEE,
    FEE
  );
  assert.equal(planInsufficient.feasible, false);
  assert.equal(planInsufficient.reason, "insufficient_total");

  // fetchFortConsistentMerklePaths explicitly rejects mixed-epoch chosenNotes
  await assert.rejects(
    () => rpc.fetchFortConsistentMerklePaths(FORT_TESTNET, [nEp0, nEp1]),
    /Cannot mix shielded notes from different note-tree epochs/
  );

  // resolveCertifiedRootForEpoch resolves retained historical epoch roots
  const mockCert = {
    note_epoch: 1,
    roots: { note_root: "ff".repeat(32) },
    retained_epoch_note_roots: [{ epoch: 0, note_root: "11".repeat(32) }],
  };
  const r0 = rpc.resolveCertifiedRootForEpoch(mockCert, 0);
  assert.equal(r0?.isHistorical, true);
  assert.equal(r0?.root, "11".repeat(32));
  const r1 = rpc.resolveCertifiedRootForEpoch(mockCert, 1);
  assert.equal(r1?.isHistorical, false);
  assert.equal(r1?.root, "ff".repeat(32));
  assert.equal(rpc.resolveCertifiedRootForEpoch(mockCert, 99), null);
});

test("M6 & M7 (INTERCHAIN-002 / WALLET-016): decryptShieldedContractActivity enforces block scope and sponsor_url aligns with DEFAULT_CSP", async () => {
  // M6: Block-scoped decryptShieldedContractActivity filters out-of-range logs and NEVER leaks full-history balance
  const makeF34Log = (height, val) => {
    const env = frc34.sealFrc34NoteEnvelope({
      viewingEk: FORT_ACCT.viewingEk,
      tweak: libFort.zkPoseidon2HashBytes(new TextEncoder().encode(`t-${height}`)),
      mapId: new Uint8Array(32),
      slotKey: new Uint8Array(32),
      blinding: libFort.zkPoseidon2HashBytes(new TextEncoder().encode(`b-${height}`)),
      value: val,
    });
    return {
      txHash: "0x" + String(height).padStart(64, "0"),
      blockHeight: height,
      logIndex: 0,
      dataHex: libFort.bytesToHex(env),
    };
  };
  const scopedView = await oracleBridge.decryptShieldedContractActivity({
    network: FORT_TESTNET,
    account: FORT_ACCT,
    contractAddress: CONTRACT_A,
    standard: "FRC-34",
    scope: { minBlockHeight: 100, maxBlockHeight: 200 },
    logs: [makeF34Log(50, 999n), makeF34Log(150, 250n), makeF34Log(250, 888n)],
  });
  assert.equal(scopedView.items.length, 1);
  assert.equal(scopedView.items[0].blockHeight, 150);
  assert.equal(scopedView.totalBalanceBaseUnits, "250");

  // M7: Third-party peer sponsor_url (not in DEFAULT_CSP connect-src) MUST be rejected!
  const resThirdPartySponsor = wcGuard.validateFortSignTransactionRequest({
    reqChainId: "fortitude:4314",
    peerUrl: "https://thirdparty-dapp.example",
    txObj: {
      chain_id: 4314,
      genesis_hash: FORT_TESTNET.genesisHash,
      to: CONTRACT_A,
      data: "0x5f9edaee",
      value: "0",
      gas_limit: 1_500_000,
      sponsored: true,
      sponsor_url: "https://thirdparty-dapp.example/api/sponsor",
    },
    allNetworks: networks.DEFAULT_NETWORKS,
    activeNetwork: FORT_TESTNET,
    liveStatus: { chain_id: 4314, genesis_hash: FORT_TESTNET.genesisHash },
  });
  assert.equal(resThirdPartySponsor.ok, false);
});

test("FortSwap v0.8.7 cross-repo sync: selectors, genesisHash domainSeparator, sender-scoped claims, and Mode 5 callback preview", async () => {
  // 1. Exact v0.8.7 selectors verified against fortswap-ri/out/*.abi.json
  assert.equal("0x" + libFort.bytesToHex(libFort.fip4Selector("domainSeparator()")), "0x91e6d412");
  assert.equal("0x" + libFort.bytesToHex(libFort.fip4Selector("claimAmount(tag32,bytes32)")), "0x3440c722");
  assert.equal("0x" + libFort.bytesToHex(libFort.fip4Selector("claimAsset(tag32,bytes32)")), "0x1c7b7d1a");
  assert.equal("0x" + libFort.bytesToHex(libFort.fip4Selector("boundFundingKey(tag32,tag32,bytes32)")), "0x416fb60b");
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "shieldedClaimToNote(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
        )
      ),
    "0xc3599ab3"
  );
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "shieldedWithdraw(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
        )
      ),
    "0x6b50425b"
  );
  assert.equal("0x" + libFort.bytesToHex(libFort.fip4Selector("escrowClaimAmount(tag32,bytes32)")), "0xed8940d1");
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "shieldedClaimFromEscrow(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
        )
      ),
    "0xdf15dee6"
  );
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "depositFRC20WithTagProof(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,u64,uint128,bytes)"
        )
      ),
    "0x335580ab"
  );
  // FortSwapV3ShieldedPositionManager & FortSwapV4Router `rangeData` selectors (`forc 0.8.7`)
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector("shieldedMint(bytes32,bytes32,bytes32,bytes32,uint128,u64,bytes,bytes)")
      ),
    "0xf4ae55f9"
  );
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector("shieldedBurn(bytes32,bytes32,bytes32,bytes32,uint128,uint128,uint128,u64,bytes,bytes)")
      ),
    "0xbe21cf53"
  );
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "shieldedCollect(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
        )
      ),
    "0x7568e952"
  );
  assert.equal(
    "0x" +
      libFort.bytesToHex(
        libFort.fip4Selector(
          "shieldedModifyLiquidity(tag32,tag32,bytes32,bytes32,bytes32,bytes32,uint128,bool,bytes32,uint128,uint128,u64,bytes32,bytes32,bytes,bytes,bytes)"
        )
      ),
    "0x33725d2e"
  );
  // Protocol V15 `FTL2ST02` unconditionally required; legacy `FTL2ST01`-only bytecode MUST be rejected (`Grok WALLET-001`)
  assert.equal(verifiedCircuits.detectL2StatementVersion(new TextEncoder().encode("xxFTL2ST02yy")), 2);
  assert.throws(
    () => verifiedCircuits.detectL2StatementVersion(new TextEncoder().encode("xxFTL2ST01yy")),
    /FTL2ST01/
  );
  assert.equal(verifiedCircuits.detectL2StatementVersion(null), 2);
  // Bundled ScopedPermitFRC20 circuit matches `forc 0.8.7` + `HashedBytes32("spender")`
  const bundledPermit = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../src/services/scopedPermitCircuit.json"), "utf8")
  );
  assert.ok(
    bundledPermit[0].public_bindings.some((b) => b?.HashedBytes32?.param_name === "spender"),
    "bundled ScopedPermitFRC20 circuit must include HashedBytes32('spender')"
  );

  // 2. domainSeparator folds genesisHash
  const ds1 = l2Prover.computeFortSwapV087DomainSeparator(CONTRACT_A, 4314n, "11".repeat(32));
  const ds2 = l2Prover.computeFortSwapV087DomainSeparator(CONTRACT_A, 4314n, "22".repeat(32));
  assert.equal(ds1.length, 32);
  assert.notDeepEqual(ds1, ds2, "domainSeparator must fold genesisHash");

  // 3. Mode 4 & Mode 5 1918-byte callback previews (105B header + 1813B ML-KEM-1024 FIP-115 envelope)
  const make1918 = (mode) => {
    const b = new Uint8Array(1918);
    b[0] = mode;
    b.fill(0xab, 1, 33);
    b[33] = 100; // minOut
    b[65] = 90;  // payout
    return "0x" + libFort.bytesToHex(b);
  };
  const p4 = l2Prover.decodePermitCallbackPreview(make1918(4), "FortSwapV2Router");
  const p5 = l2Prover.decodePermitCallbackPreview(make1918(5), "FortSwapV2Router");
  assert.equal(p4.kind, "v2_swap_for_fort");
  assert.match(p4.summary, /credit tag/i);
  assert.equal(p5.kind, "v2_swap_for_fort");
  assert.match(p5.summary, /Vault claim/i);

  // 4. queryVaultClaimOnchain, queryVaultBoundFundingKey, queryFrc34EscrowClaimAmount send v0.8.7 sender-scoped calldata
  const seenCalls = [];
  const cc = new Uint8Array(32).fill(0x55);
  const intentH = new Uint8Array(32).fill(0x77);
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const dataHex = String(body.body?.data_hex ?? "");
      seenCalls.push(dataHex);
      const sel = dataHex.slice(0, 8);
      if (sel === "3440c722" || sel === "ed8940d1") {
        return jsonResp({ status: "Success", output_hex: libFort.bytesToHex(libFort.u128le(12345n)) });
      }
      if (sel === "1c7b7d1a") {
        return jsonResp({ status: "Success", output_hex: libFort.bytesToHex(libFort.decodeFortAddress(CONTRACT_B)) });
      }
      if (sel === "416fb60b") {
        return jsonResp({ status: "Success", output_hex: "88".repeat(32) });
      }
      return jsonResp({}, 404);
    },
    async () => {
      const vClaim = await fortswapVault.queryVaultClaimOnchain(FORT_TESTNET, CONTRACT_A, CONTRACT_B, cc);
      assert.equal(vClaim.amount, 12345n);
      assert.equal(vClaim.assetAddress, CONTRACT_B);

      const bfk = await fortswapVault.queryVaultBoundFundingKey(FORT_TESTNET, CONTRACT_A, CONTRACT_B, CONTRACT_A, intentH);
      assert.equal(libFort.bytesToHex(bfk), "88".repeat(32));

      const eAmt = await fortswapVault.queryFrc34EscrowClaimAmount(FORT_TESTNET, CONTRACT_B, CONTRACT_A, cc);
      assert.equal(eAmt, 12345n);
    }
  );
  // Every sender-scoped claim query includes 4B selector + 32B fromPool/fromContract + 32B claimCommitment = 68B (136 hex)
  assert.ok(seenCalls.some((h) => h.startsWith("3440c722") && h.length === 136));
  assert.ok(seenCalls.some((h) => h.startsWith("1c7b7d1a") && h.length === 136));
  assert.ok(seenCalls.some((h) => h.startsWith("ed8940d1") && h.length === 136));
  // boundFundingKey includes 4B selector + 32B pool + 32B asset + 32B intentHash = 100B (200 hex)
  assert.ok(seenCalls.some((h) => h.startsWith("416fb60b") && h.length === 200));

  // 5. Missing fromPool / fromContract fails closed before RPC calls
  await assert.rejects(
    () =>
      fortswapVault.buildVaultClaimToNoteEnvelope({
        network: FORT_TESTNET,
        account: FORT_ACCT,
        vaultAddress: CONTRACT_A,
        fromPool: "",
        claimLabel: "swap-1",
        l1Spends: [],
        l1AnchorRoot: new Uint8Array(32),
        chainId: 4314,
        genesisHash: FORT_TESTNET.genesisHash,
      }),
    /from_pool/
  );
  await assert.rejects(
    () =>
      frc34.buildFrc34ClaimFromEscrowEnvelope({
        network: FORT_TESTNET,
        account: FORT_ACCT,
        tokenAddress: CONTRACT_B,
        fromContract: "",
        claimLabel: "swap-1",
        l1Spends: [],
        l1AnchorRoot: new Uint8Array(32),
        chainId: 4314,
        genesisHash: FORT_TESTNET.genesisHash,
      }),
    /from_contract/
  );
});

test("Lagging RPC replica never poisons public nullifier cursor, and submitFortitudeTx tracks pending spends & resets on double-spend", async () => {
  const lagNet = { ...FORT_TESTNET, genesisHash: "0x" + "dd".repeat(32) };
  const nf31 = "31".repeat(32);
  let block31Calls = 0;

  // 1. Replica lags at height 30 on first call for range [31..31], then catches up on retry
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const u = new URL("http://x" + body.path);
      const fromH = Number(u.searchParams.get("from"));
      const toH = Number(u.searchParams.get("to"));
      if (toH >= 31) block31Calls++;
      const availTip = block31Calls === 1 ? 30 : 31;
      const blocks = [];
      for (let h = fromH; h <= Math.min(toH, availTip); h++) {
        blocks.push({
          header: { height: h },
          txs:
            h === 31
              ? [{ kind: { Shielded: { nullifiers: ["0x" + nf31] } } }]
              : [],
        });
      }
      return jsonResp({ from: fromH, to: toH, count: blocks.length, blocks });
    },
    async () => {
      const nfs = await rpc.syncPublicSpentNullifiers(lagNet, 31);
      assert.equal(nfs.has(nf31), true, "nullifier at block 31 MUST be synced after lagging replica recovers");
      assert.ok(block31Calls >= 2, "must retry lagging block 31 instead of skipping it");
    }
  );

  // 2. If replica stays lagged across retry, durable cursor stops at contiguous height 30 (never skips 31!)
  const lagNet2 = { ...FORT_TESTNET, genesisHash: "0x" + "ee".repeat(32) };
  let replicaHeight = 30;
  const secondSyncFroms = [];
  let recordingSecondSync = false;
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const u = new URL("http://x" + body.path);
      const fromH = Number(u.searchParams.get("from"));
      const toH = Number(u.searchParams.get("to"));
      if (recordingSecondSync) secondSyncFroms.push(fromH);
      const blocks = [];
      for (let h = fromH; h <= Math.min(toH, replicaHeight); h++) {
        blocks.push({
          header: { height: h },
          txs: h === 31 ? [{ kind: { Shielded: { nullifiers: ["0x" + nf31] } } }] : [],
        });
      }
      return jsonResp({ from: fromH, to: toH, count: blocks.length, blocks });
    },
    async () => {
      const nfs1 = await rpc.syncPublicSpentNullifiers(lagNet2, 31);
      assert.equal(nfs1.has(nf31), false);
      // Once replica catches up to 31, the very next sync starts right at from=31 and picks up nf31!
      replicaHeight = 31;
      recordingSecondSync = true;
      const nfs2 = await rpc.syncPublicSpentNullifiers(lagNet2, 31);
      assert.deepEqual(secondSyncFroms, [31], "cursor must resume at block 31 without skipping it");
      assert.equal(nfs2.has(nf31), true, "block 31 nullifier must be picked up on next sync");
    }
  );

  // 3. noteSyncCache pending-submitted tracking + double-spend cache reset inside submitFortitudeTx
  const spentNf = "44".repeat(32);
  noteSyncCache.markSubmittedPublicNullifiers(lagNet.chainId, lagNet.genesisHash, ["0x" + spentNf]);
  assert.equal(
    noteSyncCache.getPendingSubmittedPublicNullifiers(lagNet.chainId, lagNet.genesisHash).has(spentNf),
    true
  );

  await withMockFetch(
    async () => jsonResp({ error: "shielded note double-spend (nullifier already spent)" }, 400),
    async () => {
      await assert.rejects(
        () =>
          rpc.submitFortitudeTx(lagNet, {
            body: { kind: { Shielded: { nullifiers: ["0x" + spentNf] } } },
          }),
        /double-spend/
      );
    }
  );

  // After double-spend error reset, syncPublicSpentNullifiers must rescan cleanly starting from block 1!
  const afterResetFroms = [];
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const u = new URL("http://x" + body.path);
      const fromH = Number(u.searchParams.get("from"));
      const toH = Number(u.searchParams.get("to"));
      afterResetFroms.push(fromH);
      const blocks = [];
      for (let h = fromH; h <= toH; h++) {
        blocks.push({
          header: { height: h },
          txs: h === 31 ? [{ kind: { Shielded: { nullifiers: ["0x" + nf31] } } }] : [],
        });
      }
      return jsonResp({ from: fromH, to: toH, count: blocks.length, blocks });
    },
    async () => {
      const nfs = await rpc.syncPublicSpentNullifiers(lagNet, 31);
      assert.equal(afterResetFroms[0], 1, "double-spend error must reset public nullifier cursor to block 1");
      assert.equal(nfs.has(nf31), true);
    }
  );
});

// =========================================================================
// CAN-088: Wallet RPC balance correlation — Fisher-Yates shuffled sequential
// staggered queries (concurrency = 1), 120-480 ms jitter, & lazy optional guard
// =========================================================================
test("CAN-088: fetchAllTokenBalances shuffles all Fortitude tokens sequentially with 120-480 ms jitter and supports includeOptionalTokens=false", async () => {
  const CAN088_NET = {
    ...FORT_TESTNET,
    chainId: 43140088,
    genesisHash: "88".repeat(32),
  };
  const FRC34_A = libFort.encodeFortAddress(libFort.hexToBytes("a1".repeat(32)));
  const FRC34_B = libFort.encodeFortAddress(libFort.hexToBytes("a2".repeat(32)));
  const FRC20_A = libFort.encodeFortAddress(libFort.hexToBytes("b1".repeat(32)));
  const GRANTS_A = libFort.encodeFortAddress(libFort.hexToBytes("c1".repeat(32)));

  const nextLeafSel = libFort.bytesToHex(libFort.fip4Selector("nextLeafIndex()"));
  const tokens = [
    { chainKey: "fortitude-testnet", address: "native", symbol: "FORT", name: "Fortitude", decimals: 18, kind: "native", color: "#9340ff" },
    { chainKey: "fortitude-testnet", address: FRC34_A, symbol: "sUSDC", name: "Shielded USDC", decimals: 6, kind: "frc34", color: "#2775ca" },
    { chainKey: "fortitude-testnet", address: FRC34_B, symbol: "sETH", name: "Shielded ETH", decimals: 18, kind: "frc34", color: "#627eea" },
    { chainKey: "fortitude-testnet", address: FRC20_A, symbol: "tFRC20", name: "Testnet FRC-20", decimals: 18, kind: "frc20", color: "#c084fc" },
    { chainKey: "fortitude-testnet", address: GRANTS_A, symbol: "REP", name: "Fortitude Grants", decimals: 0, kind: "reputation", color: "#4e2a9e" },
  ];

  // Track concurrency & per-token call order across repeated runs
  const observedOrders = new Set();
  const recordedDelays = [];
  let maxInFlight = 0;

  for (let run = 0; run < 12; run++) {
    const runNet = {
      ...CAN088_NET,
      chainId: 43140100 + run,
      genesisHash: run.toString(16).padStart(2, "0").repeat(32),
    };
    const runOrder = [];
    const seenInRun = new Set();
    let inFlight = 0;
    const runDelays = [];

    await withMockFetch(
      async (_url, init) => {
        inFlight++;
        if (inFlight > maxInFlight) maxInFlight = inFlight;
        // Yield a microtask + short timer tick so any accidental Promise.all burst overlaps!
        await new Promise((r) => setTimeout(r, 2));
        try {
          const body = JSON.parse(String(init?.body ?? "{}"));
          const p = String(body.path);
          if (p === "/status") {
            return jsonResp({ height: 1, finalized_height: 1, note_tree_epoch: 0 });
          }
          if (p === "/finality/latest") {
            if (!seenInRun.has("native")) {
              seenInRun.add("native");
              runOrder.push("native");
            }
            return jsonResp({ height: 1, note_epoch: 0, note_count: 0 });
          }
          if (p.startsWith("/notes?")) {
            if (!seenInRun.has("native")) {
              seenInRun.add("native");
              runOrder.push("native");
            }
            return jsonResp({ epoch: 0, from: 0, limit: 256, next_cursor: 0, has_more: false, notes: [] });
          }
          if (p.startsWith("/blocks?")) {
            return jsonResp({ blocks: [{ height: 1, transactions: [] }] });
          }
          if (p.startsWith("/logs?")) {
            return jsonResp([]);
          }
          if (p === "/call") {
            const to = String(body.body?.to ?? "");
            if (to && !seenInRun.has(to)) {
              seenInRun.add(to);
              runOrder.push(to);
            }
            const dataHex = String(body.body?.data_hex ?? "").replace(/^0x/i, "").toLowerCase();
            if (dataHex.slice(0, 8) === nextLeafSel) {
              return jsonResp({ status: "Success", output_hex: "00".repeat(8) });
            }
            if (to === FRC20_A) {
              // uint256 LE = 777
              const buf = new Uint8Array(32);
              buf[0] = 0x09;
              buf[1] = 0x03; // 777
              return jsonResp({ status: "Success", output_hex: libFort.bytesToHex(buf) });
            }
            if (to === GRANTS_A) {
              // uint128 LE = 42
              const buf = new Uint8Array(16);
              buf[0] = 42;
              return jsonResp({ status: "Success", output_hex: libFort.bytesToHex(buf) });
            }
            return jsonResp({ status: "Success", output_hex: "11".repeat(32) });
          }
          return jsonResp({}, 404);
        } finally {
          inFlight--;
        }
      },
      async () => {
        const res = await rpc.fetchAllTokenBalances(runNet, tokens, undefined, FORT_ACCT, {
          sleepFn: async (ms) => {
            runDelays.push(ms);
            recordedDelays.push(ms);
          },
        });
        assert.deepEqual(res.errors, {});
        assert.equal(res.balances[FRC20_A], 777n);
        assert.equal(res.balances[GRANTS_A], 42n);
        assert.equal(res.balances.native, 0n);
        assert.equal(res.balances[FRC34_A], 0n);
        assert.equal(res.balances[FRC34_B], 0n);
      }
    );

    assert.equal(runOrder.length, 5, "every configured token must be queried exactly once");
    assert.equal(runDelays.length, 4, "must stagger with tokens.length - 1 inter-query delays");
    for (const ms of runDelays) {
      assert.ok(
        ms >= rpc.FORTITUDE_BALANCE_JITTER_MIN_MS && ms <= rpc.FORTITUDE_BALANCE_JITTER_MAX_MS,
        `inter-query jitter ${ms}ms must be within [${rpc.FORTITUDE_BALANCE_JITTER_MIN_MS}, ${rpc.FORTITUDE_BALANCE_JITTER_MAX_MS}]ms`
      );
    }
    observedOrders.add(runOrder.join(","));
  }

  assert.equal(
    maxInFlight,
    1,
    `CAN-088: Fortitude balance queries MUST run strictly sequentially (concurrency = 1), observed ${maxInFlight}`
  );
  assert.ok(
    observedOrders.size > 1,
    `CAN-088: Fisher-Yates shuffle must randomize query order across runs (saw ${observedOrders.size} distinct orderings)`
  );
  assert.ok(
    new Set(recordedDelays).size > 1,
    "CAN-088: CSPRNG inter-query jitter must vary across queries"
  );

  // Fast-path when tokens.length <= 1: ZERO jitter delays!
  const singleDelays = [];
  await withMockFetch(
    async () => jsonResp({ status: "Success", output_hex: "01" + "00".repeat(31) }),
    async () => {
      const res = await rpc.fetchAllTokenBalances(CAN088_NET, [tokens[3]], undefined, FORT_ACCT, {
        sleepFn: async (ms) => {
          singleDelays.push(ms);
        },
      });
      assert.equal(res.balances[FRC20_A], 1n);
    }
  );
  assert.equal(singleDelays.length, 0, "tokens.length <= 1 must fast-path with zero jitter delays");

  // Optional lazy-refresh guard: includeOptionalTokens: false skips FRC-20 / FRC-34 / Grants queries
  const lazyNet = { ...CAN088_NET, chainId: 43140089, genesisHash: "89".repeat(32) };
  const lazyCallContracts = [];
  const lazyDelays = [];
  await withMockFetch(
    async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const p = String(body.path);
      if (p === "/status") return jsonResp({ height: 1, finalized_height: 1, note_tree_epoch: 0 });
      if (p === "/finality/latest") return jsonResp({ height: 1, note_epoch: 0, note_count: 0 });
      if (p.startsWith("/notes?")) return jsonResp({ epoch: 0, from: 0, limit: 256, next_cursor: 0, has_more: false, notes: [] });
      if (p.startsWith("/blocks?")) return jsonResp({ blocks: [{ height: 1, transactions: [] }] });
      if (p === "/call") {
        lazyCallContracts.push(body.body?.to);
        return jsonResp({ status: "Success", output_hex: "00".repeat(32) });
      }
      return jsonResp({}, 404);
    },
    async () => {
      const res = await rpc.fetchAllTokenBalances(lazyNet, tokens, undefined, FORT_ACCT, {
        includeOptionalTokens: false,
        sleepFn: async (ms) => {
          lazyDelays.push(ms);
        },
      });
      assert.deepEqual(res.errors, {});
      assert.equal(res.balances.native, 0n);
      assert.equal(FRC20_A in res.balances, false);
      assert.equal(GRANTS_A in res.balances, false);
      assert.equal(FRC34_A in res.balances, false);
    }
  );
  assert.deepEqual(
    lazyCallContracts,
    [],
    "includeOptionalTokens: false must issue ZERO per-contract /call queries"
  );
  assert.equal(lazyDelays.length, 0, "native-only lazy refresh fast-paths with zero jitter");
});




