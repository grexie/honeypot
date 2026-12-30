import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const {
  authorizeDestructiveActionWithSession,
  confirmPasskeyAction,
  createRevealPassphraseVerifier,
  DEFAULT_ARGON2_PARAMS,
  decryptVaultWithPassphrase,
  decryptVaultWithPrf,
  encryptVaultWithPassphrase,
  encryptVaultWithPrf,
  MIN_NEW_PASSPHRASE_LEN,
  rotateVaultPassphrase,
  toBase64Url,
  unlockAndUpgradePassphraseVault,
  unwrapSessionSecrets,
  verifyRevealPassphrase,
  wrapSessionSecrets,
} = await import(pathToFileURL(path.join(compiledDir, "crypto/passkey.js")).href);
const { pushEncryptedVaultToCloud, reconcileVaultRecords } = await import(
  pathToFileURL(path.join(compiledDir, "services/vaultApi.js")).href
);

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

function samplePayload(tag = "A".repeat(170)) {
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
        privateKeyHex: "fortk1:" + tag,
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
        kind: "frc20",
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

test("WALLET-018: PRF vault encryption uses fixed-bucket padded-v1 (no CRIME gzip oracle) and round-trips", async () => {
  const prf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(prf);
  const repetitivePayload = samplePayload("A".repeat(170));
  const highEntropyTag = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(85)))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const highEntropyPayload = samplePayload(highEntropyTag);

  const envRep = await encryptVaultWithPrf(repetitivePayload, prf);
  const envRand = await encryptVaultWithPrf(highEntropyPayload, prf);
  assert.equal(envRep.encoding, "padded-v1");
  assert.equal(envRand.encoding, "padded-v1");
  // Same-bucket plaintexts of wildly different entropy MUST produce IDENTICAL ciphertext lengths (no CRIME leak!)
  assert.equal(envRep.ciphertextB64.length, envRand.ciphertextB64.length);

  const decrypted = await decryptVaultWithPrf(envRep, prf);
  assert.deepEqual(decrypted, repetitivePayload);
  assert.equal(decrypted.activeAccountId, "imp_fort:fort_1");
  assert.equal(decrypted.importedKeys.length, 2);
  assert.equal(decrypted.customTokens.length, 1);

  const wrongPrf = prf.slice();
  wrongPrf[0] ^= 0xff;
  await assert.rejects(() => decryptVaultWithPrf(envRep, wrongPrf));
});

test("Grok WALLET-005 / WALLET-018: Passphrase vault uses Argon2id, enforces 12-char min, and round-trips", async () => {
  assert.equal(MIN_NEW_PASSPHRASE_LEN, 12);
  const payload = samplePayload();

  // Short passphrase (< 12 chars) MUST be rejected for new vaults
  await assert.rejects(
    () => encryptVaultWithPassphrase(payload, "short-11-ch"),
    /at least 12 characters/
  );

  // Strong passphrase defaults to Argon2id + padded-v1
  const envelope = await encryptVaultWithPassphrase(payload, "correct-horse-battery-staple");
  assert.equal(envelope.scheme, "passphrase-argon2id-hkdf-aes256gcm");
  assert.equal(envelope.encoding, "padded-v1");
  assert.ok(envelope.kdfParams && envelope.kdfParams.m >= 19_456);

  const decrypted = await decryptVaultWithPassphrase(envelope, "correct-horse-battery-staple");
  assert.deepEqual(decrypted, payload);
  await assert.rejects(() => decryptVaultWithPassphrase(envelope, "wrong-passphrase-value"));

  // Legacy PBKDF2-HKDF scheme remains decryptable for transparent migration
  const legacyEnv = await encryptVaultWithPassphrase(payload, "legacy88", undefined, {
    scheme: "passphrase-pbkdf2-hkdf-aes256gcm",
    enforceMinLength: false,
  });
  assert.equal(legacyEnv.scheme, "passphrase-pbkdf2-hkdf-aes256gcm");
  const legacyDec = await decryptVaultWithPassphrase(legacyEnv, "legacy88");
  assert.deepEqual(legacyDec, payload);

  // Reveal passphrase verifier enforces >= 12 chars and uses argon2id-v1
  await assert.rejects(() => createRevealPassphraseVerifier("only11chars"), /at least 12/);
  const verifier = await createRevealPassphraseVerifier("strong-reveal-passphrase");
  assert.equal(verifier.scheme, "argon2id-v1");
  assert.equal(await verifyRevealPassphrase("strong-reveal-passphrase", verifier), true);
  assert.equal(await verifyRevealPassphrase("wrong-reveal-passphrase", verifier), false);
});

test("Legacy uncompressed and gzip PRF envelopes still decrypt seamlessly", async () => {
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

  // Also test legacy gzip envelope decryption
  const gzStream = new CompressionStream("gzip");
  const writer = gzStream.writable.getWriter();
  const wp = writer.write(pt).then(() => writer.close());
  const reader = gzStream.readable.getReader();
  const chunks = [];
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  await wp;
  const gzPt = Buffer.concat(chunks);
  const gzCt = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, gzPt);
  const gzEnv = {
    ...legacyEnv,
    encoding: "gzip",
    ciphertextB64: toBase64Url(new Uint8Array(gzCt)),
  };
  const decryptedGz = await decryptVaultWithPrf(gzEnv, prf);
  assert.deepEqual(decryptedGz, payload);
});

test("WALLET-011: confirmPasskeyAction fails CLOSED when authenticator omits expected PRF output", async () => {
  const prevWindow = globalThis.window;
  const prevNav = globalThis.navigator;
  const credRaw = new Uint8Array(16).fill(0x5a);
  const credId = toBase64Url(credRaw);
  const expectedPrf = new Uint8Array(32).fill(0x33);

  try {
    globalThis.window = {
      PublicKeyCredential: function () {},
      location: { hostname: "honeypot.grexie.com" },
    };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        credentials: {
          create: async () => null,
          get: async () => ({
            rawId: credRaw.buffer,
            getClientExtensionResults: () => ({ prf: {} }), // omits prf.results.first!
          }),
        },
      },
    });
    await assert.rejects(
      () => confirmPasskeyAction(credId, expectedPrf),
      /did not return required WebAuthn PRF/
    );
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevNav !== undefined) {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    }
  }
});

test("Split-key session wrapping binds wrapSecret + sessionToken + sessionId and preserves KDF metadata", async () => {
  const wrapSecret = "aa".repeat(32);
  const sessionToken = "bb".repeat(32);
  const sessionId = "cc".repeat(16);
  const secrets = {
    prfSecretB64: toBase64Url(new Uint8Array(32).fill(0x42)),
    passphraseScheme: "passphrase-argon2id-hkdf-aes256gcm",
    passphraseKdfParams: { t: 3, m: 32768, p: 1 },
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

  const r3 = reconcileVaultRecords(null, newerLocal, "cred_other");
  assert.equal(r3.record, null);
  assert.equal(r3.needsCloudPush, false);

  const r4 = reconcileVaultRecords(null, newerLocal, "cred_1");
  assert.equal(r4.record, newerLocal);
  assert.equal(r4.needsCloudPush, true);
});

test("Grok WALLET-005: 8-char legacy PBKDF2 vault immediately upgrades to Argon2id (t=2, 19 MiB) on unlock and never syncs PBKDF2", async () => {
  const payload = samplePayload();
  // Create a legacy 8-char PBKDF2-210k vault
  const legacyEnv = await encryptVaultWithPassphrase(payload, "legacy88", undefined, {
    scheme: "passphrase-pbkdf2-hkdf-aes256gcm",
    enforceMinLength: false,
  });
  assert.equal(legacyEnv.scheme, "passphrase-pbkdf2-hkdf-aes256gcm");

  // Unlocking MUST immediately upgrade to Argon2id (t=2, 19 MiB) even for 8-char passphrase!
  const upgraded = await unlockAndUpgradePassphraseVault(legacyEnv, "legacy88");
  assert.deepEqual(upgraded.payload, payload);
  assert.equal(upgraded.upgradedFromLegacyKdf, true);
  assert.equal(upgraded.requiresPassphraseStrengthUpgrade, true);
  assert.equal(upgraded.scheme, "passphrase-argon2id-hkdf-aes256gcm");
  assert.deepEqual(upgraded.kdfParams, DEFAULT_ARGON2_PARAMS);
  assert.equal(upgraded.upgradedEnvelope.scheme, "passphrase-argon2id-hkdf-aes256gcm");
  assert.deepEqual(upgraded.upgradedEnvelope.kdfParams, { t: 2, m: 19456, p: 1 });
  assert.ok(upgraded.previousAuthToken && upgraded.previousAuthToken !== upgraded.authToken);

  // Upgraded Argon2id ciphertext decrypts cleanly with the 8-char passphrase until user rotates passphrase
  const decAfterUpgrade = await decryptVaultWithPassphrase(upgraded.upgradedEnvelope, "legacy88");
  assert.deepEqual(decAfterUpgrade, payload);

  // pushEncryptedVaultToCloud MUST refuse to sync ANY PBKDF2-encrypted envelope back to server!
  await assert.rejects(
    () =>
      pushEncryptedVaultToCloud({
        vaultId: "hp_pp_legacy",
        authHash: "aa".repeat(32),
        authToken: "bb".repeat(32),
        envelope: legacyEnv,
        updatedAt: Date.now(),
      }),
    /refusing to sync a legacy PBKDF2/i
  );

  // rotateVaultPassphrase enforces >= 12 chars and produces fresh-salt Argon2id envelope
  await assert.rejects(() => rotateVaultPassphrase(payload, "still-short"), /at least 12/);
  const rotated = await rotateVaultPassphrase(payload, "brand-new-strong-passphrase-2026");
  assert.equal(rotated.scheme, "passphrase-argon2id-hkdf-aes256gcm");
  assert.notEqual(rotated.saltB64, legacyEnv.saltB64);
  assert.deepEqual(
    await decryptVaultWithPassphrase(rotated.envelope, "brand-new-strong-passphrase-2026"),
    payload
  );
});

test("Grok WALLET-006: confirmPasskeyAction and authorizeDestructiveActionWithSession NEVER bypass auth when credentialId is missing", async () => {
  // confirmPasskeyAction MUST fail closed when credentialId is missing or whitespace
  await assert.rejects(() => confirmPasskeyAction(undefined), /requires a bound credentialId/i);
  await assert.rejects(() => confirmPasskeyAction(""), /requires a bound credentialId/i);
  await assert.rejects(() => confirmPasskeyAction("   "), /requires a bound credentialId/i);

  // authorizeDestructiveActionWithSession with missing credentialId MUST invoke passphrase re-auth modal!
  let promptedLabel = null;
  await authorizeDestructiveActionWithSession({
    actionLabel: "Delete account",
    session: { passphrase: "strong-vault-passphrase" },
    requestPassphraseReauth: async (label) => {
      promptedLabel = label;
    },
  });
  assert.equal(promptedLabel, "Delete account");

  // Missing credentialId AND missing passphrase verifier MUST fail closed (never return early!)
  await assert.rejects(
    () =>
      authorizeDestructiveActionWithSession({
        actionLabel: "Delete account",
        session: {},
        requestPassphraseReauth: async () => {},
      }),
    /without a bound passkey or vault passphrase/i
  );

  // Locked session MUST fail closed
  await assert.rejects(
    () =>
      authorizeDestructiveActionWithSession({
        actionLabel: "Send FORT",
        session: null,
        requestPassphraseReauth: async () => {},
      }),
    /locked/i
  );
});
