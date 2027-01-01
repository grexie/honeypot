import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

const compiledDir = process.env.HP_WC_TEST_DIR;
if (!compiledDir) {
  throw new Error("HP_WC_TEST_DIR env var pointing to compiled ESM modules is required");
}

const contactCrypto = await import(
  pathToFileURL(path.join(compiledDir, "crypto/contactCrypto.js")).href
);
const contactsMod = await import(
  pathToFileURL(path.join(compiledDir, "services/contacts.js")).href
);
const analyticsMod = await import(
  pathToFileURL(path.join(compiledDir, "services/analytics.js")).href
);
const consoleMod = await import(
  pathToFileURL(path.join(compiledDir, "services/consoleSanitizer.js")).href
);

const ADVISORY_4314 = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
const INVESTOR_4314 = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
const ADVISORY_FT1 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
const INVESTOR_FT1 = "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc";
const EVM_ALICE = "0x1111111111111111111111111111111111111111";

test("E2E ECDH P-256 + HKDF-SHA256 + AES-256-GCM connect encryption hides plaintext and binds token AAD", async () => {
  const requesterKp = await contactCrypto.generateContactInboxKeypair();
  const wrongKp = await contactCrypto.generateContactInboxKeypair();
  assert.equal(requesterKp.kty, "EC");
  assert.equal(requesterKp.crv, "P-256");
  assert.equal("d" in requesterKp.publicJwk, false, "publicJwk must never expose private 'd'");
  assert.ok(requesterKp.privateJwk.d);

  const token = "AbCd1-EfGh2-IjKl3";
  const plaintext = {
    v: 1,
    token,
    responderLabel: "Alice Primary",
    approvedAt: 1_798_804_800_000,
    items: [
      { id: "usdc", kind: "evm", address: EVM_ALICE, tokenSymbol: "USDC", amount: "$40 USDC" },
      {
        id: "inv",
        kind: "fortitude_tag40",
        chainId: 4314,
        contract: INVESTOR_4314,
        label: "Grexie Investor Pool",
        tag40: INVESTOR_FT1,
      },
    ],
  };

  const env = await contactCrypto.encryptConnectResponse(requesterKp.publicJwk, plaintext, token);
  assert.equal(env.v, 1);
  assert.equal(env.alg, "ECDH-P256-HKDF-SHA256-AES256GCM");
  assert.equal("d" in env.epk, false);

  // Ciphertext envelope MUST NEVER contain plaintext addresses or tag40s!
  const wire = JSON.stringify(env);
  assert.ok(!wire.includes(EVM_ALICE));
  assert.ok(!wire.includes(INVESTOR_FT1));
  assert.ok(!wire.includes("Alice Primary"));

  // Requester private JWK decrypts cleanly
  const dec = await contactCrypto.decryptConnectResponse(requesterKp.privateJwk, env, token);
  assert.deepEqual(dec, plaintext);

  // Wrong private key fails decryption
  await assert.rejects(() =>
    contactCrypto.decryptConnectResponse(wrongKp.privateJwk, env, token)
  );

  // Wrong token AAD fails decryption
  await assert.rejects(() =>
    contactCrypto.decryptConnectResponse(requesterKp.privateJwk, env, "ZzZz9-YyYy8-XxXx7")
  );
});

test("Pending -> Active transition, normalized-name deduplication, Pending update pill & multi-round additive merging", () => {
  const now = 1_798_804_800_000;
  const exp = now + contactsMod.CONNECT_LINK_TTL_MS;
  let state = { contacts: [], pendingAddressRequests: [] };

  // Round 1: Request EVM + Grexie Investor Pool for "Alice Smith"
  state = contactsMod.upsertContactsForCreatedRequests(
    state,
    [
      {
        token: "AbCd1-EfGh2-IjKl3",
        contactName: "Alice Smith",
        recipientEmail: "alice@example.com",
        channel: "email",
        items: [
          { id: "usdc", kind: "evm", tokenSymbol: "USDC", amount: "$40 USDC" },
          {
            id: "inv",
            kind: "fortitude_tag40",
            chainId: 4314,
            contract: INVESTOR_4314,
            label: "Grexie Investor Pool",
          },
        ],
        expiresAt: exp,
      },
    ],
    now
  );

  assert.equal(state.contacts.length, 1);
  assert.equal(state.contacts[0].name, "Alice Smith");
  assert.equal(state.contacts[0].status, "pending");
  const st1 = contactsMod.deriveContactDisplayStatus(
    state.contacts[0],
    state.pendingAddressRequests,
    now
  );
  assert.equal(st1.status, "pending");
  assert.equal(st1.hasPendingUpdate, false);
  const aliceId = state.contacts[0].id;

  // Round 1 response arrives (selective approval: ONLY Investor Pool + EVM, plus one tampered tag40 that MUST be dropped!)
  const merged1 = contactsMod.mergeDecryptedConnectResponseIntoVault(
    state,
    {
      token: "AbCd1-EfGh2-IjKl3",
      status: "approved",
      respondedAtMs: now + 5_000,
      approvedItems: [
        { id: "usdc", kind: "evm", address: EVM_ALICE },
        {
          id: "inv",
          kind: "fortitude_tag40",
          chainId: 4314,
          contract: INVESTOR_4314,
          label: "Grexie Investor Pool",
          tag40: INVESTOR_FT1,
        },
        // Wrong-contract tag40 MUST be rejected fail-closed during merge
        {
          id: "tampered",
          kind: "fortitude_tag40",
          chainId: 4314,
          contract: ADVISORY_4314,
          tag40: INVESTOR_FT1,
        },
      ],
    },
    now + 5_000
  );
  state = {
    contacts: merged1.contacts,
    pendingAddressRequests: merged1.pendingAddressRequests,
  };
  assert.equal(merged1.mergedCount, 2);
  assert.equal(state.contacts.length, 1);
  assert.equal(state.contacts[0].id, aliceId);
  assert.equal(state.contacts[0].status, "active");
  assert.equal(state.contacts[0].evmAddress, EVM_ALICE);
  assert.equal(state.contacts[0].fortitudeTags.length, 1);
  assert.equal(state.contacts[0].fortitudeTags[0].tag40, INVESTOR_FT1);

  // Round 2: Follow-up request for "  alice   smith " (case + whitespace variation) asking for Advisory Pool!
  state = contactsMod.upsertContactsForCreatedRequests(
    state,
    [
      {
        token: "MnOp4-QrSt5-UvWx6",
        contactName: "  alice   smith ",
        channel: "social",
        items: [
          {
            id: "adv",
            kind: "fortitude_tag40",
            chainId: 4314,
            contract: ADVISORY_4314,
            label: "Grexie Advisory Pool",
          },
        ],
        expiresAt: exp + 10_000,
      },
    ],
    now + 10_000
  );

  // MUST deduplicate to the SAME Alice contact (zero duplicate rows!), keep active status + show Pending update!
  assert.equal(state.contacts.length, 1);
  assert.equal(state.contacts[0].id, aliceId);
  const st2 = contactsMod.deriveContactDisplayStatus(
    state.contacts[0],
    state.pendingAddressRequests,
    now + 10_000
  );
  assert.equal(st2.status, "active");
  assert.equal(st2.hasPendingUpdate, true);
  assert.equal(st2.pendingCount, 1);

  // Round 2 response arrives -> additively merges Advisory Pool while preserving EVM & Investor Pool!
  const merged2 = contactsMod.mergeDecryptedConnectResponseIntoVault(
    state,
    {
      token: "MnOp4-QrSt5-UvWx6",
      status: "approved",
      respondedAtMs: now + 20_000,
      approvedItems: [
        {
          id: "adv",
          kind: "fortitude_tag40",
          chainId: 4314,
          contract: ADVISORY_4314,
          label: "Grexie Advisory Pool",
          tag40: ADVISORY_FT1,
        },
      ],
    },
    now + 20_000
  );
  state = {
    contacts: merged2.contacts,
    pendingAddressRequests: merged2.pendingAddressRequests,
  };
  assert.equal(state.contacts.length, 1);
  assert.equal(state.contacts[0].id, aliceId);
  assert.equal(state.contacts[0].evmAddress, EVM_ALICE);
  assert.equal(state.contacts[0].fortitudeTags.length, 2);
  assert.ok(state.contacts[0].fortitudeTags.some((t) => t.tag40 === INVESTOR_FT1));
  assert.ok(state.contacts[0].fortitudeTags.some((t) => t.tag40 === ADVISORY_FT1));

  // Manual edit using uppercase name ALSO dedupes and preserves tags
  const manual = contactsMod.upsertContactManual(state.contacts, {
    name: "ALICE SMITH",
    social: { x: "@alicesmith" },
  });
  assert.equal(manual.contacts.length, 1);
  assert.equal(manual.contacts[0].id, aliceId);
  assert.equal(manual.contacts[0].fortitudeTags.length, 2);

  // Individual address removal deletes ONLY the requested item
  const afterDropAdv = contactsMod.removeContactAddress(manual.contacts, aliceId, {
    kind: "tag40",
    chainId: 4314,
    contract: ADVISORY_4314,
  });
  assert.equal(afterDropAdv[0].fortitudeTags.length, 1);
  assert.equal(afterDropAdv[0].fortitudeTags[0].tag40, INVESTOR_FT1);
  assert.equal(afterDropAdv[0].evmAddress, EVM_ALICE);

  // Rejection on a brand-new contact transitions pending -> rejected with zero addresses
  state = contactsMod.upsertContactsForCreatedRequests(
    { contacts: afterDropAdv, pendingAddressRequests: state.pendingAddressRequests },
    [
      {
        token: "ZzYy1-XxWw2-VvUu3",
        contactName: "Bob Decliner",
        channel: "link",
        items: [{ id: "evm1", kind: "evm" }],
        expiresAt: exp,
      },
    ],
    now + 30_000
  );
  const rej = contactsMod.mergeDecryptedConnectResponseIntoVault(
    state,
    {
      token: "ZzYy1-XxWw2-VvUu3",
      status: "rejected",
      respondedAtMs: now + 35_000,
    },
    now + 35_000
  );
  const bob = rej.contacts.find((c) => c.name === "Bob Decliner");
  assert.ok(bob);
  assert.equal(bob.status, "rejected");
  assert.equal(bob.evmAddress, undefined);
});

test("Connect URL extraction, bulk CSV/TSV parsing, shareable messages, and telemetry/console redaction", () => {
  const exConn = contactsMod.extractConnectTokenFromLocation({
    pathname: "/connect/AbCd1-EfGh2-IjKl3",
    search: "",
    hash: "",
  });
  assert.equal(exConn.hadConnectPath, true);
  assert.equal(exConn.token, "AbCd1-EfGh2-IjKl3");
  assert.equal(exConn.cleanUrl, "/");

  const exBadConn = contactsMod.extractConnectTokenFromLocation({
    pathname: "/connect/not-a-valid-token",
    search: "",
    hash: "",
  });
  assert.equal(exBadConn.hadConnectPath, true);
  assert.equal(exBadConn.token, null);
  assert.ok(exBadConn.error);

  const exVerify = contactsMod.extractVerifyEmailTokenFromLocation({
    pathname: "/",
    search: "?action=verify-email&token=emv_0123456789abcdef0123456789abcdef0123456789abcdef",
    hash: "",
  });
  assert.equal(exVerify.hadVerifyParam, true);
  assert.equal(exVerify.token, "emv_0123456789abcdef0123456789abcdef0123456789abcdef");
  assert.equal(exVerify.cleanUrl, "/");

  const exBatch = contactsMod.extractApproveAddressBatchFromLocation({
    pathname: "/",
    search: "?action=approve-address-requests&batch=act_1234567890abcdef12345678",
    hash: "",
  });
  assert.equal(exBatch.hadBatchParam, true);
  assert.equal(exBatch.batchId, "act_1234567890abcdef12345678");

  // Bulk CSV/TSV parser (with header row)
  const parsed = contactsMod.parseBulkRecipientsCsvTsv(
    "Name\tEmail\tChannel\tAmount\nAlice Smith\talice@example.com\temail\t$40 USDC\nBob Jones\t\tsocial\t250,000 FORT"
  );
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].contactName, "Alice Smith");
  assert.equal(parsed[0].recipientEmail, "alice@example.com");
  assert.equal(parsed[0].channel, "email");
  assert.equal(parsed[0].amountOrNote, "$40 USDC");
  assert.equal(parsed[1].contactName, "Bob Jones");
  assert.equal(parsed[1].recipientEmail, undefined);
  assert.equal(parsed[1].channel, "social");

  // Shareable message + X / Telegram / TSV builders
  const msg = contactsMod.buildShareableRequestMessage({
    contactName: "Alice",
    items: [
      { id: "1", kind: "evm", tokenSymbol: "USDC", amount: "$40 USDC", label: "USDC Payment" },
    ],
    url: "https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3",
  });
  assert.ok(msg.includes("USDC Payment"));
  assert.ok(msg.includes("$40 USDC"));
  assert.ok(msg.includes("https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3"));
  assert.ok(contactsMod.buildXShareUrl(msg).startsWith("https://x.com/intent/tweet?text="));
  assert.ok(
    contactsMod
      .buildTelegramShareUrl("https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3", msg)
      .startsWith("https://t.me/share/url?url=")
  );
  const tsv = contactsMod.buildBulkExportTsv([
    {
      contactName: "Alice",
      recipientEmail: "alice@example.com",
      url: "https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3",
      message: msg,
    },
  ]);
  assert.ok(tsv.startsWith("Name\tEmail\tShort Link\tMessage\nAlice\talice@example.com\t"));

  // Telemetry & console sanitization MUST redact /connect/<token> and emv_... tokens
  assert.equal(
    analyticsMod.sanitizeAnalyticsUrl("https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3"),
    "https://honeypot.grexie.com/connect/[redacted]"
  );
  assert.equal(
    analyticsMod.sanitizeAnalyticsUrl(
      "https://honeypot.grexie.com/?action=verify-email&token=emv_secret123456"
    ),
    "https://honeypot.grexie.com/"
  );
  const scrubbedLog = consoleMod.redactSensitiveText(
    "Opened https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3 with emv_deadbeef1234"
  );
  assert.ok(!scrubbedLog.includes("AbCd1-EfGh2-IjKl3"));
  assert.ok(!scrubbedLog.includes("emv_deadbeef1234"));
});
