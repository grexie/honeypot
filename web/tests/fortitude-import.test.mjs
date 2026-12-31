import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const fortitude = await import(pathToFileURL(path.join(compiledDir, "crypto/fortitude.js")).href);
const libFort = await import("libfortitude");

const {
  deriveFortitudeFromMaster32,
  detectFortitudeKeyInputFormat,
  encodeFortitudeKeyToken,
  importFortitudeFromKeyInput,
  toLibFortitudeWallet,
} = fortitude;

const wasmPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public/fort_zk.wasm");
await libFort.initFortZk(fs.readFileSync(wasmPath));

// Deterministic synthetic test material (same disposable-vector-0 seeds as Vault cross-vectors; zero real secrets)
const SPEND_KEY_HEX = "ffbbae4f351b619460fa09eaed2696331eba5800a356b06a87d92bb369480200";
const VIEWING_SEED_HEX =
  "3193104c76c4213377ecfd345b79639b56d2f9d7f52c36f81dd0f8f9029244a1afd9948d5ffdacc37f573742ea32c04ae97aea307658b56a3b5c3157a0343462";
const IDENTITY_SEED_HEX = "b4676d285a676f2351e094b04db0f509386ebc47fe6e5d1a88ed640f5aad1d90";
const WANT_IDENTITY_ADDR = "fort1h48hr6696kv00qzxe7rhzxe7vl5ag2c6hpxdgdk372w207vx3eqq626f77";
const WANT_FORTS2 =
  "forts2:dA6sKtWpTxoUB8clONXDWWzNs2wKI7Rrwu33YH9lpQ279VQHWSqBNc3w4mQKSxs4WTBPBX98J5tPYz6xRl0RDCxuJp6eGYSDxHYNBoJWkxWzM27GkM0bBopzBIs2toWnWKYjdmzceWj1A8rMqHxQsI1UIRzSWbaHccaTEU56sQGzBLWG50QXcLQ0sm6ca6bwhpCWcn-AGrZH431JRJK5xz95FsEwISM8MaBzOq5sEX2wXCT0C5PyuwPTsMHwmzWZarOg5MFzQ77yiAyWKqUTAJXINnNuMiK7NzTY12YdqcMPJmc_lhjqbALZUray-SrVIxK_LFTRuRWZC5meeo3KOQCNdr84aqmoaYQV00GIQT_vhbL86LxulbYxLC-Hc5wF_AAook6mUwslATtgemLIx0MCSgDE9qKMZpVFtX7DIUCuGCT8bALaWiN7MUEfXGRiOVO_vJViSUUpgZ9ZWzlJZxNLWUc7eDU-lKZP1Rxd88d0KiapAlPjACi2CrMjrGZughEmyHts8pbg8WIK10rw9hTzC4aHTFg-hk1UmE3I0zW4sGIEQWgN6Qjjljyr92dwKABl0Vn2pFeQ0GZdx5WOsQ7BBpq_ZIftc8Ti1i6xNgswWj9CiRzA9YGmCU1u8ppn-Ejxaa_0c3L112zMCHC8Am0r93ne4AlzOq5G685LU2g68CmB232ZUGd4AbH_GxCtVAEjdF_P5QviOA-8FRClgFGW5kyx7Ma9ybprUpNoCIy0UazwOJpcoCAc5g5QIcFUmIsVx1E_5HeaXFmbKqUpsnJuNrXix2aPObUyWHTnRylG9DsElSzBVc9eqjWRUBAOuDs_9X9jUUaoe6oYEpx-GVSGolVr3IHSkjXtJn6my0rms5_Jxp2kuW6UFqD4igUSxppjU51qKXRPyMDkQpk1FSCdknBANUi00TQP2KXBywvT9xUlRKJ7cKSNiAA_WkJ9W0a00DXboBaKW8VXMolCBrw8CEuIAyxXRGkgRMjqWT5iijFh5Ae7CFLClEvQeRPg1hWWKQjsVVgRt3p-8Che9s_4sjQxp3CVKpWEK4G45ENvS65mcA4_3Kd2FSDZqxn1-WNC0oig5hc-41a2RX9qdkmMMGPIkBzndIEXoS-GtXznEo91eEi1xbuwiHqc_KwRRlDhdTduQpNCI75YxqRjwS7f989VKEeYcHfs2iXP6HZ7ka6qFWQ79WBvjGx5-ziBOFaQ5MAf1FtABJ48aJs3hXEd8UxOLADZpGJfNl87KG96C15DOavf5wsINFdqcRLkMzPi0aSNF58GyLAZ-pAQ2oWDhw_Sy0OdihsXKXAeEF8AqTPNMY6PUysCrKeA0Y8jG6XnXLm7LDFmamHUsAdJZ6HryiGIonuvws-0NVgyYLvmKZfYKqxx2rSy95LMgme_5X04_GSVzIoo24SsrE6hcwwu7Ka1Z3x6MhrdJJROskp_6Ya2yaoXMEugpY8pjDpuoSKv6g8FdDt5AgemK7b0IwKOWTdiOG0wt6f84kNEy3qlBV_KB5Rzh0FmoZD15GidmJt7m5gFaAgv17j8KLLP6DEZy35og4ffqKIXcC6dGy9AZz2SOxN4p50QvTSARCtyW_RcnlTw3XN6z3JgXkGZp-YlN0s";

const spendBytes = libFort.hexToBytes(SPEND_KEY_HEX);
const viewBytes = libFort.hexToBytes(VIEWING_SEED_HEX);
const idBytes = libFort.hexToBytes(IDENTITY_SEED_HEX);

test("imports Vault fortk1: shielded v3 (ML-KEM-1024) token, Vault secret JSON, Vault recovery JSON, and Rust ShieldedWallet JSON with exact forts3: parity", () => {
  const payload = new Uint8Array(1 + 32 + 64 + 32);
  payload[0] = 0x04;
  payload.set(spendBytes, 1);
  payload.set(viewBytes, 33);
  payload.set(idBytes, 97);
  const token = encodeFortitudeKeyToken(payload);
  assert.equal(token.length, 185);
  assert.equal(detectFortitudeKeyInputFormat(token), "Vault / Honeypot Key Token (fortk1:)");

  const fromTok = importFortitudeFromKeyInput(token);
  assert.equal(fromTok.normalizedKeyHex, token);
  assert.equal(fromTok.account.address, WANT_IDENTITY_ADDR);
  assert.equal(fromTok.account.viewingEk.length, 1568);
  const payAddr = libFort.getWalletShieldedAddress(toLibFortitudeWallet(fromTok.account));
  const wantForts3 = libFort.encodeShieldedAddressV3(payAddr);
  assert.equal(wantForts3.startsWith("forts3:"), true);
  assert.equal(wantForts3.length, 2147);

  // Vault FortitudeWalletSecret JSON (v3 ML-KEM-1024)
  const vaultSecretJson = JSON.stringify({
    version: 3,
    alg: "ml-dsa-65",
    kem_alg: "ml-kem-1024",
    spendKey: SPEND_KEY_HEX,
    viewingSeed: VIEWING_SEED_HEX,
    seed: IDENTITY_SEED_HEX,
  });
  assert.equal(detectFortitudeKeyInputFormat(vaultSecretJson), "Vault Fortitude Wallet Secret JSON (ML-KEM-1024)");
  const fromVaultSecret = importFortitudeFromKeyInput(vaultSecretJson);
  assert.equal(fromVaultSecret.normalizedKeyHex, token);
  assert.equal(fromVaultSecret.account.address, WANT_IDENTITY_ADDR);

  // Vault recovery export JSON (v3 ML-KEM-1024)
  const recoveryJson = JSON.stringify({
    format: "fortitude-vault-recovery-v1",
    version: 3,
    walletKind: "shielded",
    name: "Treasury",
    display_id: payAddr.display_id,
    receiving_address: wantForts3,
    viewing_ek: libFort.bytesToHex(fromTok.account.viewingEk),
    vaultSecret: JSON.parse(vaultSecretJson),
    fortCryptoShieldedWallet: {
      spend_key: Array.from(spendBytes),
      viewing_key: {
        seed: Array.from(viewBytes),
        encapsulation_key: Array.from(fromTok.account.viewingEk),
      },
      identity_key: {
        alg: "MlDsa65",
        seed: Array.from(idBytes),
        pubkey: Array.from(fromTok.account.publicKey),
      },
      display_id: payAddr.display_id,
      receiving_address: wantForts3,
    },
  });
  assert.equal(detectFortitudeKeyInputFormat(recoveryJson), "Vault Shielded Recovery JSON (forts3: · ML-KEM-1024)");
  const fromRecovery = importFortitudeFromKeyInput(recoveryJson);
  assert.equal(fromRecovery.normalizedKeyHex, token);
  assert.equal(fromRecovery.account.address, WANT_IDENTITY_ADDR);

  // Rust fort-crypto ShieldedWallet JSON standalone
  const rustJson = JSON.stringify(JSON.parse(recoveryJson).fortCryptoShieldedWallet);
  assert.equal(detectFortitudeKeyInputFormat(rustJson), "Fortitude Rust ShieldedWallet JSON (ML-KEM-1024)");
  const fromRust = importFortitudeFromKeyInput(rustJson);
  assert.equal(fromRust.normalizedKeyHex, token);
});

test("imports Vault legacy signing-only fortk1: token and Rust PqKeypair JSON", () => {
  const payload = new Uint8Array(1 + 32);
  payload[0] = 0x11;
  payload.set(idBytes, 1);
  const legToken = encodeFortitudeKeyToken(payload);
  assert.equal(legToken.length, 57);

  const fromLegTok = importFortitudeFromKeyInput(legToken);
  assert.equal(fromLegTok.account.address, WANT_IDENTITY_ADDR);
  assert.equal(fromLegTok.normalizedKeyHex, legToken);

  const rustKpJson = JSON.stringify({
    alg: "MlDsa65",
    seed: Array.from(idBytes),
    pubkey: Array.from(fromLegTok.account.publicKey),
  });
  const fromRustKp = importFortitudeFromKeyInput(rustKpJson);
  assert.equal(fromRustKp.account.address, WANT_IDENTITY_ADDR);
  assert.equal(fromRustKp.normalizedKeyHex, legToken);
});

test("rejects tampered tokens, legacy ML-KEM-768 forts2: & Goldilocks forts1: exports, and preserves 32-byte master seed compatibility", () => {
  const payload = new Uint8Array(1 + 32 + 64 + 32);
  payload[0] = 0x04;
  payload.set(spendBytes, 1);
  payload.set(viewBytes, 33);
  payload.set(idBytes, 97);
  const token = encodeFortitudeKeyToken(payload);

  const flipped = token.slice(0, 15) + (token[15] === "A" ? "B" : "A") + token.slice(16);
  assert.throws(() => importFortitudeFromKeyInput(flipped), /checksum/i);
  assert.throws(() => importFortitudeFromKeyInput(token + "="), /invalid characters or padding/i);

  // Legacy 0x02 ML-KEM-768 token must be rejected under FIP-118
  const legacyV2Payload = new Uint8Array(1 + 32 + 64 + 32);
  legacyV2Payload[0] = 0x02;
  legacyV2Payload.set(spendBytes, 1);
  legacyV2Payload.set(viewBytes, 33);
  legacyV2Payload.set(idBytes, 97);
  assert.throws(() => importFortitudeFromKeyInput(encodeFortitudeKeyToken(legacyV2Payload)), /Legacy ML-KEM-768/i);

  const legacyV1Recovery = JSON.stringify({
    format: "fortitude-vault-recovery-v1",
    version: 1,
    walletKind: "shielded-legacy",
    vaultSecret: { version: 1, alg: "ml-dsa-65", spendKey: SPEND_KEY_HEX, viewingSeed: VIEWING_SEED_HEX },
  });
  assert.equal(
    detectFortitudeKeyInputFormat(legacyV1Recovery),
    "Legacy ML-KEM-768 / Goldilocks Vault Recovery (unsupported)"
  );
  assert.throws(() => importFortitudeFromKeyInput(legacyV1Recovery), /forts1:\/forts2:/i);

  const legacyV2Recovery = JSON.stringify({
    format: "fortitude-vault-recovery-v1",
    version: 2,
    walletKind: "shielded",
    receiving_address: WANT_FORTS2,
    vaultSecret: { version: 2, alg: "ml-dsa-65", spendKey: SPEND_KEY_HEX, viewingSeed: VIEWING_SEED_HEX },
  });
  assert.equal(
    detectFortitudeKeyInputFormat(legacyV2Recovery),
    "Legacy ML-KEM-768 / Goldilocks Vault Recovery (unsupported)"
  );
  assert.throws(() => importFortitudeFromKeyInput(legacyV2Recovery), /forts1:\/forts2:/i);

  // Existing 32-byte master seed hex compatibility
  const rawSeed = "11".repeat(32);
  assert.equal(detectFortitudeKeyInputFormat(rawSeed), "32-Byte Fortitude Master Seed Hex");
  const fromRaw = importFortitudeFromKeyInput(rawSeed);
  assert.equal(fromRaw.normalizedKeyHex, rawSeed);
  assert.equal(fromRaw.account.address, deriveFortitudeFromMaster32(libFort.hexToBytes(rawSeed), 0).address);
});

test("scanFortOwnedNotes opens both v4 chainId-bound change notes and v3 legacy notes when chainId is passed", () => {
  const account = deriveFortitudeFromMaster32(libFort.hexToBytes("22".repeat(32)), 0);
  const wallet = toLibFortitudeWallet(account);
  const payAddr = libFort.getWalletShieldedAddress(wallet);

  const v4 = libFort.sealShieldedNote(
    payAddr,
    999_999_999_998_000_000_000_000n,
    libFort.NATIVE_FORT_ASSET_ID,
    new TextEncoder().encode("change"),
    4314
  );
  const v3 = libFort.sealShieldedNote(
    payAddr,
    1_000_000_000_000_000_000n,
    libFort.NATIVE_FORT_ASSET_ID,
    new TextEncoder().encode("genesis")
  );

  const records = [
    { leaf_index: 0, commitment: Array.from(v3.note.commitment), encrypted_note: v3.encrypted },
    { leaf_index: 5, commitment: Array.from(v4.note.commitment), encrypted_note: v4.encrypted },
  ];

  // FS-V090-3: Without chainId, well-known chain (4314) v4 change notes are still recovered
  const withoutChain = fortitude.scanFortOwnedNotes(account, records);
  assert.equal(withoutChain.length, 2);
  assert.equal(withoutChain[0].leaf_index, 0);
  assert.equal(withoutChain[1].leaf_index, 5);
  assert.equal(withoutChain[1].value, 999_999_999_998_000_000_000_000n);

  // With chainId = 4314, both v3 genesis and v4 change notes open cleanly
  const withChain = fortitude.scanFortOwnedNotes(account, records, 4314);
  assert.equal(withChain.length, 2);
  assert.equal(withChain[0].value, 1_000_000_000_000_000_000n);
  assert.equal(withChain[1].leaf_index, 5);
  assert.equal(withChain[1].value, 999_999_999_998_000_000_000_000n);

  // Wrong chainId must NOT open the 4314 v4 note (cross-chain domain separation)
  const wrongChain = fortitude.scanFortOwnedNotes(account, [records[1]], 4134);
  assert.equal(wrongChain.length, 0);
});
