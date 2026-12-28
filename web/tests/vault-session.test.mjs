import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import test from "node:test";
import {
  decryptVaultWithPassphrase,
  decryptVaultWithPrf,
  encryptVaultWithPassphrase,
  encryptVaultWithPrf,
  toBase64Url,
  unwrapSessionSecrets,
  wrapSessionSecrets,
} from "../src/crypto/passkey.js";
import { reconcileVaultRecords } from "../src/services/vaultApi.js";

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

function samplePayload() {
  return {
    version: 1,
    createdAt: 1700000000000,
    updatedAt: 1700000500000,
    mnemonic:
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    wordCount: 24,
    legacyMnemonics: [],
    accounts: [
      { index: 0, label: "Primary Vault", source: "primary24" },
      { index: 1, label: "Treasury Ops", source: "primary24" },
    ],
    importedKeys: [
      {
        id: "fort_1",
        label: "Grexie Treasury",
        kind: "fortitude",
        privateKeyHex: "fortk1:" + "A".repeat(170),
        importedAt: 1700000100000,
      },
      {
        id: "evm_1",
        label: "EVM Deployer",
        kind: "evm",
        privateKeyHex: "0x" + "11".repeat(32),
        importedAt: 1700000200000,
      },
    ],
    importedWallets: [
      {
        id: "seed_1",
        label: "Hardware Backup",
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        wordCount: 12,
        importedAt: 1700000300000,
        accountIndices: [0],
      },
    ],
    activeAccountId: "imp_fort:fort_1",
    activeChainKey: "fort-testnet",
    showTestnets: true,
    customTokens: [
      {
        chainKey: "fort-testnet",
        symbol: "MYTOK",
        name: "My Custom Token",
        decimals: 18,
        address: "fort1" + "q".repeat(58),
        standard: "FRC20",
      },
    ],
    customNetworks: [],
    activity: Array.from({ length: 20 }, (_, i) => ({
      id: `tx_${i}`,
      ts: 1700000400000 + i * 1000,
      chainKey: "fort-testnet",
      chainName: "Fortitude",
      type: "send",
      summary: `Sent ${i + 1} FORT to shielded recipient`,
      amount: String(i + 1),
      symbol: "FORT",
      to: "forts2:abc123",
      from: "fort1sender",
      txHash: "0x" + "ab".repeat(32),
      status: "confirmed",
    })),
  };
}

test("PRF vault encryption uses gzip compression, stays compact, and round-trips all imported data", async () => {
  const prf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(prf);
  const payload = samplePayload();

  const envelope = await encryptVaultWithPrf(payload, prf);
  assert.equal(envelope.encoding, "gzip");
  const rawJsonLen = new TextEncoder().encode(JSON.stringify(payload)).length;
  const serializedEnvLen = JSON.stringify(envelope).length;
  assert.ok(
    serializedEnvLen < rawJsonLen * 0.65,
    `expected gzipped envelope (${serializedEnvLen}B) to be much smaller than raw JSON (${rawJsonLen}B)`
  );

  const decrypted = await decryptVaultWithPrf(envelope, prf);
  assert.deepEqual(decrypted, payload);
  assert.equal(decrypted.activeAccountId, "imp_fort:fort_1");
  assert.equal(decrypted.importedKeys.length, 2);
  assert.equal(decrypted.customTokens.length, 1);

  const wrongPrf = prf.slice();
  wrongPrf[0] ^= 0xff;
  await assert.rejects(() => decryptVaultWithPrf(envelope, wrongPrf));
});

test("Passphrase vault encryption uses gzip compression and round-trips", async () => {
  const payload = samplePayload();
  const envelope = await encryptVaultWithPassphrase(payload, "correct-horse-battery-staple");
  assert.equal(envelope.encoding, "gzip");
  const decrypted = await decryptVaultWithPassphrase(envelope, "correct-horse-battery-staple");
  assert.deepEqual(decrypted, payload);
  await assert.rejects(() => decryptVaultWithPassphrase(envelope, "wrong-passphrase"));
});

test("Legacy uncompressed envelopes (encoding omitted) still decrypt seamlessly", async () => {
  const prf = new Uint8Array(32).fill(7);
  const payload = samplePayload();
  const salt = new Uint8Array(16).fill(3);
  const iv = new Uint8Array(12).fill(9);
  const hkdfBase = await globalThis.crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: new TextEncoder().encode("honeypot:vault:enc:v1"),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  const pt = new TextEncoder().encode(JSON.stringify(payload));
  const ct = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, pt);
  const legacyEnv = {
    version: 1,
    scheme: "webauthn-prf-aes256gcm",
    saltB64: toBase64Url(salt),
    ivB64: toBase64Url(iv),
    ciphertextB64: toBase64Url(new Uint8Array(ct)),
  };

  const decrypted = await decryptVaultWithPrf(legacyEnv, prf);
  assert.deepEqual(decrypted, payload);
});

test("Split-key session wrapping binds wrapSecret + sessionToken + sessionId and hides raw keys", async () => {
  const wrapSecret = "aa".repeat(32);
  const sessionToken = "bb".repeat(32);
  const sessionId = "cc".repeat(16);
  const secrets = {
    prfSecretB64: toBase64Url(new Uint8Array(32).fill(0x42)),
    authToken: "dd".repeat(32),
    authHash: "ee".repeat(32),
  };

  const wrapped = await wrapSessionSecrets(secrets, wrapSecret, sessionToken, sessionId);
  const serialized = JSON.stringify(wrapped);
  assert.ok(!serialized.includes(secrets.prfSecretB64), "raw prfSecret must never appear in wrapped session");
  assert.ok(!serialized.includes(secrets.authToken), "raw authToken must never appear in wrapped session");

  const unwrapped = await unwrapSessionSecrets(wrapped, wrapSecret, sessionToken, sessionId);
  assert.deepEqual(unwrapped, secrets);

  await assert.rejects(() => unwrapSessionSecrets(wrapped, "ff".repeat(32), sessionToken, sessionId));
  await assert.rejects(() => unwrapSessionSecrets(wrapped, wrapSecret, "ff".repeat(32), sessionId));
  await assert.rejects(() => unwrapSessionSecrets(wrapped, wrapSecret, sessionToken, "ff".repeat(16)));
});

test("reconcileVaultRecords keeps newer local state and never clobbers with stale cloud", () => {
  const envA = { version: 1, scheme: "webauthn-prf-aes256gcm", saltB64: "a", ivB64: "b", ciphertextB64: "c" };
  const envB = { version: 1, scheme: "webauthn-prf-aes256gcm", saltB64: "d", ivB64: "e", ciphertextB64: "f" };
  const olderCloud = { vaultId: "hp_1", credentialId: "cred_1", envelope: envA, updatedAt: 1000 };
  const newerLocal = { vaultId: "hp_1", credentialId: "cred_1", envelope: envB, updatedAt: 2000 };

  const r1 = reconcileVaultRecords(olderCloud, newerLocal, "cred_1");
  assert.equal(r1.record, newerLocal);
  assert.equal(r1.needsCloudPush, true);

  const newerCloud = { vaultId: "hp_1", credentialId: "cred_1", envelope: envB, updatedAt: 3000 };
  const r2 = reconcileVaultRecords(newerCloud, newerLocal, "cred_1");
  assert.equal(r2.record, newerCloud);
  assert.equal(r2.needsCloudPush, false);

  // Different passkey credential must never inherit another passkey's local cache
  const r3 = reconcileVaultRecords(null, newerLocal, "cred_other");
  assert.equal(r3.record, null);
  assert.equal(r3.needsCloudPush, false);

  // Same passkey with cloud missing uses local cache and marks needsCloudPush
  const r4 = reconcileVaultRecords(null, newerLocal, "cred_1");
  assert.equal(r4.record, newerLocal);
  assert.equal(r4.needsCloudPush, true);
});
