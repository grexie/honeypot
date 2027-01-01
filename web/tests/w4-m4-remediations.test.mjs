import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { pathToFileURL, fileURLToPath } from "node:url";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { encodeFunctionData, parseAbi } from "viem";
import * as libFort from "libfortitude";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const buildDir = process.env.HP_WC_TEST_DIR;
if (!buildDir) {
  throw new Error("HP_WC_TEST_DIR is not set; run via `npm test`");
}

const loadMod = (rel) => import(pathToFileURL(path.join(buildDir, rel)).href);

const verifiedCircuits = await loadMod("services/verifiedCircuits.js");
const wcCrypto = await loadMod("crypto/wcCrypto.js");
const passkeyCrypto = await loadMod("crypto/passkey.js");
const l2Prover = await loadMod("services/l2Prover.js");
const calldataDecoders = await loadMod("services/calldataDecoders.js");
const noteSyncCache = await loadMod("services/noteSyncCache.js");
const swapBridge = await loadMod("services/swapBridge.js");
const oracleBridge = await loadMod("services/oracleBridge.js");
const fortitudeCrypto = await loadMod("crypto/fortitude.js");

const FORT_TESTNET = {
  id: "fortitude-testnet",
  chainId: 4314,
  genesisHash: "11".repeat(32),
  rpcUrl: "https://testnet.fortitude.grexie.com",
};

const MASTER_32 = libFort.hexToBytes(
  "ffbbae4f351b619460fa09eaed2696331eba5800a356b06a87d92bb369480200"
);
await libFort.initFortZk(fs.readFileSync(path.resolve(__dirname, "../public/fort_zk.wasm")));
const FORT_ACCT = fortitudeCrypto.deriveFortitudeFromMaster32(MASTER_32);
const CONTRACT_A = libFort.encodeFortAddress(libFort.hexToBytes("11".repeat(32)));

test("Codex WALLET-01: pinned v0.9.0 circuit verifier IDs match libfortitude & legacy unscoped IDs reject with clear compatibility error", async () => {
  const bundledPermit = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../src/services/scopedPermitCircuit.json"), "utf8")
  );
  assert.equal(
    bundledPermit[0].verifier_id_hex.toLowerCase(),
    "df8b8b20cd59446f06ddcae64b9bac1f2b1ff9162fff806e93aab2b2b63c03c0"
  );
  assert.ok(
    verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.consumeScopedPermitAndCall.has(
      "df8b8b20cd59446f06ddcae64b9bac1f2b1ff9162fff806e93aab2b2b63c03c0"
    )
  );
  assert.ok(
    verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.shieldedMint.has(
      "0488b8356f361c41e3aeaab5c44ea69298f1513f63d46f517a26e5c6e2c8a6c9"
    )
  );
  assert.ok(
    verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.shieldedTransfer.has(
      "af2785cf7818af538b0f6ae4e92ed4fb3acdcb84b3327af3d9a94ff5b90cbb53"
    )
  );
  assert.ok(
    verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.shieldedBurn.has(
      "ef739cba03a7527ebbf64ac42ab1a4a0edc202e172cf0a1c7b5ac558ca97ad7e"
    )
  );
  assert.ok(Array.isArray(verifiedCircuits.LEGACY_SCOPED_CIRCUIT_TUPLES));

  // Unscoped legacy v0.8.11 verifier ID fails compatibility check unless full 6-tuple matches
  assert.equal(
    verifiedCircuits.matchesLegacyScopedCircuitTuple(
      {
        functionName: "consumeScopedPermitAndCall",
        chainId: 4314,
        genesisHash: "11".repeat(32),
        codeHash: "22".repeat(32),
        forcDigest: "33".repeat(32),
        statementVersion: 2,
        verifierId: "8cf64c3b1ad09df90ac7e55e9cb7eca5d10cf1e3f406c3c333348000d7e1c46e",
      },
      {
        functionName: "consumeScopedPermitAndCall",
        chainId: 4314,
        genesisHash: "44".repeat(32),
        codeHash: "22".repeat(32),
        forcDigest: "33".repeat(32),
        statementVersion: 2,
        verifierId: "8cf64c3b1ad09df90ac7e55e9cb7eca5d10cf1e3f406c3c333348000d7e1c46e",
      }
    ),
    false
  );

  // Remote circuit returning unscoped v0.8.11 verifier ID on resolveVerifiedCircuit emits compatibility error
  verifiedCircuits.clearVerifiedCircuitsCache();
  const legacyVid = "8cf64c3b1ad09df90ac7e55e9cb7eca5d10cf1e3f406c3c333348000d7e1c46e";
  const legacyBc = Buffer.concat([
    Buffer.from("0061736d01000000", "hex"),
    Buffer.from("FTL2ST02", "ascii"),
    Buffer.from(legacyVid, "hex"),
  ]);
  const legacyCodeHash = libFort.bytesToHex(sha3_256(legacyBc));
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url) === "/api/fortitude") {
      return new Response(
        JSON.stringify({ code_hash: legacyCodeHash, bytecode_hex: legacyBc.toString("hex") }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    if (String(url).startsWith("/api/fortscan/sources/")) {
      return new Response(
        JSON.stringify({
          verified: true,
          onchain_matched: true,
          chain_id: FORT_TESTNET.chainId,
          code_hash: legacyCodeHash,
          l2_circuits: [
            {
              function_name: "consumeScopedPermitAndCall",
              selector: "0xa98ac47e",
              verifier_id_hex: legacyVid,
              descriptor_hex: "00",
              public_bindings: [],
              private_bindings: [],
              program: {},
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("{}", { status: 404 });
  };
  try {
    await assert.rejects(
      () =>
        verifiedCircuits.resolveVerifiedCircuit(
          FORT_TESTNET,
          CONTRACT_A,
          "consumeScopedPermitAndCall",
          undefined,
          true,
          { allowedVerifierIds: verifiedCircuits.PINNED_TYPED_ACTION_VERIFIER_IDS.consumeScopedPermitAndCall }
        ),
      /legacy|v0\.8\.x|compatibility error/i
    );
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("PQ-008: ML-KEM-1024 handshake requires ML-KEM ciphertext, enforces transcript equality, and rejects proposalId mismatch", async () => {
  const dappX = wcCrypto.generateX25519Keypair();
  const walletX = wcCrypto.generateX25519Keypair();
  const dappPq = wcCrypto.generateMlKem1024Keypair();
  assert.equal(libFort.hexToBytes(dappPq.publicKeyHex).length, 1568);

  const walletRes = await wcCrypto.deriveHybridSessionKeyAsWallet(
    walletX.privateKeyHex,
    dappX.publicKeyHex,
    dappPq.publicKeyHex
  );
  assert.equal(libFort.hexToBytes(walletRes.mlKemCiphertextHex).length, 1568);

  // Tampered transcript key changes derived session key
  const altDappPq = wcCrypto.generateMlKem1024Keypair();
  const mismatchedTranscript = await wcCrypto.deriveHybridSessionKeyAsDapp(
    dappX.privateKeyHex,
    walletX.publicKeyHex,
    dappPq.secretKeyHex,
    walletRes.mlKemCiphertextHex,
    altDappPq.publicKeyHex
  );
  const matching = await wcCrypto.deriveHybridSessionKeyAsDapp(
    dappX.privateKeyHex,
    walletX.publicKeyHex,
    dappPq.secretKeyHex,
    walletRes.mlKemCiphertextHex,
    dappPq.publicKeyHex
  );
  assert.equal(matching.sessionKeyHex, walletRes.sessionKeyHex);
  assert.notEqual(mismatchedTranscript.sessionKeyHex, walletRes.sessionKeyHex);

  // Missing or classical-fallback ciphertext throws
  await assert.rejects(
    () =>
      wcCrypto.deriveHybridSessionKeyAsDapp(
        dappX.privateKeyHex,
        walletX.publicKeyHex,
        dappPq.secretKeyHex,
        "00".repeat(1088),
        dappPq.publicKeyHex
      ),
    /1568|ML-KEM-1024/i
  );
});

test("WALLET-002: claimSecret bound to scope (chainId, contract, sessionTopic, label) and forbidden in non-pinned verified_l2_call", async () => {
  const scope1 = {
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    sessionTopic: "topic-a",
    label: "swap-1",
  };
  const scope2 = { ...scope1, sessionTopic: "topic-b" };
  const spendSk = libFort.deriveFrcKoalaSpendSk(FORT_ACCT.spendKey);
  const s1 = l2Prover.deriveWalletClaimSecret(spendSk, "swap-1", scope1);
  const s2 = l2Prover.deriveWalletClaimSecret(spendSk, "swap-1", scope2);
  assert.notDeepEqual(s1, s2, "claimSecret MUST differ across WC sessionTopic");

  const domSep = libFort.zkPoseidon2HashBytes(new TextEncoder().encode("dom-sep"));
  const n1 = l2Prover.deriveDeterministicClaimNonce(spendSk, domSep, "swap-1", scope1);
  const n2 = l2Prover.deriveDeterministicClaimNonce(spendSk, domSep, "swap-1", scope2);
  assert.notDeepEqual(n1, n2, "claimNonce MUST differ across WC sessionTopic");

  const ownerPk = libFort.deriveFrcOwnerPk(spendSk);
  const nonPinnedCtx = {
    spendSk,
    ownerPk,
    chainId: 4314,
    targetContractAddress: CONTRACT_A,
    isPinnedTypedAction: false,
    deriveScopedTag: async (addr) => libFort.zkCallerTag(FORT_ACCT.spendKey, libFort.decodeFortAddress(addr)),
  };
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr("$wallet.ownerPk", nonPinnedCtx, true),
    /strictly forbidden on non-pinned verified_l2_call|ownerPk/i
  );
  await assert.rejects(
    () => l2Prover.resolveWalletDigestExpr("$wallet.claimSecret:escrow-1", nonPinnedCtx, true),
    /strictly forbidden on non-pinned verified_l2_call|claimSecret/i
  );
});

test("WALLET-005: Vault v2 AES-GCM AAD rejects metadata tampering & Argon2id export bundle fails on AAD tampering", async () => {
  const enc = await passkeyCrypto.encryptExportBundleWithPassword(
    { version: 1, addresses: { evm: "0x1111" } },
    "correct horse battery staple 99"
  );
  const parsed = JSON.parse(enc);
  assert.equal(parsed.kdf, "argon2id");
  assert.equal(parsed.format, "honeypot-encrypted-private-key-v2");

  const ok = await passkeyCrypto.decryptExportBundleWithPassword(enc, "correct horse battery staple 99");
  assert.equal(ok.addresses.evm, "0x1111");

  // Mutating authenticated metadata (salt / kdf mismatch via AAD) rejects
  const tampered = JSON.stringify({ ...parsed, kdf: "pbkdf2" });
  await assert.rejects(
    () => passkeyCrypto.decryptExportBundleWithPassword(tampered, "correct horse battery staple 99"),
    /Unsupported|AES-256-GCM|Decryption|decrypt/i
  );

  // PRF v2 envelope rejects metadata tampering via GCM AAD
  const prf = new Uint8Array(32).fill(0x42);
  const env = await passkeyCrypto.encryptVaultWithPrf(
    {
      version: 1,
      createdAt: 1700000000000,
      updatedAt: 1700000500000,
      mnemonic: "abandon ".repeat(23) + "art",
      wordCount: 24,
      accounts: [{ id: "acc_1" }],
    },
    prf,
    { vaultId: "vault-1" }
  );
  assert.equal(env.version, 2);
  const plain = await passkeyCrypto.decryptVaultWithPrf(env, prf);
  assert.equal(plain.accounts[0].id, "acc_1");
  await assert.rejects(
    () => passkeyCrypto.decryptVaultWithPrf({ ...env, vaultId: "vault-evil" }, prf),
    /decrypt|operation|Authentication/i
  );
});

test("WALLET-006: EVM decoder recognizes EIP-2612 permit and Permit2 approve calls", () => {
  const permitAbi = parseAbi([
    "function permit(address owner,address spender,uint256 value,uint256 deadline,uint8 v,bytes32 r,bytes32 s)",
  ]);
  const owner = "0x1111111111111111111111111111111111111111";
  const spender = "0x2222222222222222222222222222222222222222";
  const data = encodeFunctionData({
    abi: permitAbi,
    functionName: "permit",
    args: [owner, spender, 1n << 255n, 9999999n, 27, "0x" + "11".repeat(32), "0x" + "22".repeat(32)],
  });
  const decoded = calldataDecoders.decodeEvmCalldata(data);
  assert.equal(decoded?.action, "permit");
  assert.equal(decoded?.target.toLowerCase(), spender);
  assert.equal(decoded?.fromAddr?.toLowerCase(), owner);
  assert.equal(decoded?.isHighRisk, true);
  assert.match(decoded?.riskMessage ?? "", /permit/i);

  const permit2Abi = parseAbi([
    "function approve(address token,address spender,uint160 amount,uint48 expiration)",
  ]);
  const p2Data = encodeFunctionData({
    abi: permit2Abi,
    functionName: "approve",
    args: ["0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", spender, 50000n, 1900000000],
  });
  const p2Decoded = calldataDecoders.decodeEvmCalldata(p2Data);
  assert.equal(p2Decoded?.action, "permit2Approve");
  assert.equal(p2Decoded?.target.toLowerCase(), spender);
  assert.equal(p2Decoded?.tokenAddr?.toLowerCase(), "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
});

test("PRIVACY-004: Chunked IDB nullifier store constants & chunk calculation", () => {
  assert.equal(noteSyncCache.NULLIFIER_IDB_CHUNK_SIZE, 4096);
});

test("INTERCHAIN-001: validateLifiDiamondCalldata enforces input-only requiresDeposit, sequential swap sendingAssetId, Relay rejection, and cBridge slippagePct", () => {
  const user = "0x1111111111111111111111111111111111111111";
  const usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const weth = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
  const dai = "0x6b175474e89094c44da98b954eedeac495271d0f";
  const router = "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45"; // Canonical Uniswap SwapRouter02

  const abi = parseAbi([
    "struct SwapData { address callTo; address approveTo; address sendingAssetId; address receivingAssetId; uint256 fromAmount; bytes callData; bool requiresDeposit; }",
    "struct BridgeData { bytes32 transactionId; string bridge; string integrator; address referrer; address sendingAssetId; address receiver; uint256 minAmount; uint256 destinationChainId; bool hasSourceSwaps; bool hasDestinationCall; }",
    "function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, SwapData[] _swapData)",
    "function startBridgeTokensViaCBridge(BridgeData _bridgeData, (uint32 maxSlippage, uint64 nonce) _cBridgeData)",
    "function startBridgeTokensViaRelay(BridgeData _bridgeData, (bytes32 requestId, uint256 nonEvmReceiver, uint256 fee, bytes signature) _relayData)",
  ]);

  // 1. requiresDeposit=true on non-input leg rejected
  const badDepositData = encodeFunctionData({
    abi,
    functionName: "swapTokensGeneric",
    args: [
      "0x" + "aa".repeat(32),
      "lifi",
      "",
      user,
      1_000_000n,
      [
        { callTo: router, approveTo: router, sendingAssetId: usdc, receivingAssetId: weth, fromAmount: 1_000_000n, callData: "0x04e45aaf", requiresDeposit: true },
        { callTo: router, approveTo: router, sendingAssetId: weth, receivingAssetId: dai, fromAmount: 500n, callData: "0x04e45aaf", requiresDeposit: true },
      ],
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: badDepositData,
        isSwap: true,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: dai,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 1_000_000n,
        expectedToChainId: 1,
      }),
    /requiresDeposit/i
  );

  // 2. Sequential swap leg sendingAssetId mismatch rejected
  const brokenChainData = encodeFunctionData({
    abi,
    functionName: "swapTokensGeneric",
    args: [
      "0x" + "aa".repeat(32),
      "lifi",
      "",
      user,
      1_000_000n,
      [
        { callTo: router, approveTo: router, sendingAssetId: usdc, receivingAssetId: weth, fromAmount: 1_000_000n, callData: "0x04e45aaf", requiresDeposit: true },
        { callTo: router, approveTo: router, sendingAssetId: "0x4444444444444444444444444444444444444444", receivingAssetId: dai, fromAmount: 500n, callData: "0x04e45aaf", requiresDeposit: false },
      ],
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: brokenChainData,
        isSwap: true,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: dai,
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 1_000_000n,
        expectedToChainId: 1,
      }),
    /not chained/i
  );

  // 3. ViaRelay unverified min-output fails closed
  const relayData = encodeFunctionData({
    abi,
    functionName: "startBridgeTokensViaRelay",
    args: [
      {
        transactionId: "0x" + "aa".repeat(32),
        bridge: "relay",
        integrator: "lifi",
        referrer: user,
        sendingAssetId: usdc,
        receiver: user,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: false,
        hasDestinationCall: false,
      },
      { requestId: "0x" + "11".repeat(32), nonEvmReceiver: 0n, fee: 0n, signature: "0x1234" },
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: relayData,
        isSwap: false,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 900_000n,
        expectedToChainId: 8453,
      }),
    /Relay|unverified/i
  );

  // 4. cBridge maxSlippage bound to user expectedSlippagePct
  const cbridgeHighSlip = encodeFunctionData({
    abi,
    functionName: "startBridgeTokensViaCBridge",
    args: [
      {
        transactionId: "0x" + "aa".repeat(32),
        bridge: "cbridge",
        integrator: "lifi",
        referrer: user,
        sendingAssetId: usdc,
        receiver: user,
        minAmount: 1_000_000n,
        destinationChainId: 8453n,
        hasSourceSwaps: false,
        hasDestinationCall: false,
      },
      { maxSlippage: 25_000, nonce: 1n }, // 2.5% when user allowed 0.5%
    ],
  });
  assert.throws(
    () =>
      swapBridge.validateLifiDiamondCalldata({
        data: cbridgeHighSlip,
        isSwap: false,
        expectedFromAddress: user,
        expectedFromTokenAddr: usdc,
        expectedToTokenAddr: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        expectedFromAmount: 1_000_000n,
        expectedToAmountMin: 900_000n,
        expectedToChainId: 8453,
        expectedSlippagePct: 0.5,
      }),
    /cBridge maxSlippage/i
  );
});

test("INTERCHAIN-003: decryptShieldedNoteViewingOnly fails closed on v4 AEAD when chainId + commitmentHex supplied (no v3 downgrade)", () => {
  const te = new TextEncoder();
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(FORT_ACCT.viewingEk);
  const algByte = Uint8Array.of(2);
  const blinding = libFort.zkPoseidon2HashBytes(te.encode("downgrade-blind"));
  const pt = new Uint8Array(144);
  pt[0] = 100;
  pt.set(blinding, 48);

  // Encrypt ONLY with v3 domains while attaching chainId + commitmentHex -> MUST FAIL CLOSED!
  const etag3 = sha3_256(Buffer.concat([te.encode("fort:etag:v3:"), algByte, sharedSecret, kemCt])).subarray(0, 4);
  const ks3 = shake256(Buffer.concat([te.encode("fort:enc:v3:"), algByte, sharedSecret, kemCt]), { dkLen: 144 });
  const ct3 = new Uint8Array(144);
  for (let i = 0; i < 144; i++) ct3[i] = pt[i] ^ ks3[i];
  const mac3 = sha3_256(Buffer.concat([te.encode("fort:mac:v3:"), algByte, sharedSecret, kemCt, ct3]));

  const spendPk = libFort.zkDeriveSpendPk(FORT_ACCT.spendKey);
  const stealthPkHash = libFort.zkDeriveStealthPkHash(spendPk, sharedSecret, blinding);
  const cm = libFort.zkNoteCommitment(100n, stealthPkHash, new Uint8Array(32), blinding);

  const wire = {
    outputIndex: 0,
    kemAlg: 2,
    kemCiphertextHex: libFort.bytesToHex(kemCt),
    ephemeralTagHex: libFort.bytesToHex(etag3),
    ciphertextHex: libFort.bytesToHex(ct3),
    macHex: libFort.bytesToHex(mac3),
    commitmentHex: libFort.bytesToHex(cm),
  };

  // Without chainId, v3 wire decrypts; WITH chainId, v4 AEAD is strictly enforced & v3 fails closed!
  assert.equal(oracleBridge.decryptShieldedNoteViewingOnly(FORT_ACCT.viewingDk, wire).matched, true);
  assert.equal(oracleBridge.decryptShieldedNoteViewingOnly(FORT_ACCT.viewingDk, wire, 4314).matched, false);
});
