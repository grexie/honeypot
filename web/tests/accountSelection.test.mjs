import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";

const outDir = process.env.HP_WC_TEST_DIR;
const mod = await import(pathToFileURL(path.join(outDir, "services/accountSelection.js")).href);
const {
  describeSessionAccounts,
  formatAccountOptionLabel,
  resolveRequestedAccount,
  resolveWcSessionAccount,
} = mod;

function makeAccount(id, label, opts = {}) {
  return {
    id,
    label,
    source: "primary24",
    accountIndex: Number(id.replace(/\D+/g, "")) || 0,
    ...(opts.evm
      ? {
          evmAddress: opts.evm,
          evmPrivateKeyHex: "0x" + "11".repeat(32),
        }
      : {}),
    ...(opts.fort
      ? {
          fortitude: {
            address: opts.fort,
            seed: new Uint8Array(32),
            publicKey: new Uint8Array(32),
            secretKey: new Uint8Array(64),
          },
        }
      : {}),
  };
}

const acctA = makeAccount("acc_0", "Personal", {
  evm: "0x1111111111111111111111111111111111111111",
  fort: "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
});
const acctB = makeAccount("acc_1", "Grexie Treasury", {
  evm: "0x2222222222222222222222222222222222222222",
  fort: "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
});
const acctC = makeAccount("acc_2", "EVM Vault", {
  evm: "0x3333333333333333333333333333333333333333",
});
const allAccounts = [acctA, acctB, acctC];

test("resolveRequestedAccount resolves MCP-pinned account by id, fort1, 0x, or unique label and fails closed on unknown/ambiguous", () => {
  assert.deepEqual(resolveRequestedAccount(allAccounts, "acc_1"), { ok: true, account: acctB });
  assert.deepEqual(
    resolveRequestedAccount(allAccounts, acctB.fortitude.address.toUpperCase()),
    { ok: true, account: acctB }
  );
  assert.deepEqual(resolveRequestedAccount(allAccounts, acctC.evmAddress), {
    ok: true,
    account: acctC,
  });
  assert.deepEqual(resolveRequestedAccount(allAccounts, "grexie treasury"), {
    ok: true,
    account: acctB,
  });

  const missing = resolveRequestedAccount(allAccounts, "acc_999");
  assert.equal(missing.ok, false);

  const dupAccounts = [
    acctA,
    makeAccount("acc_9", "Personal", { evm: "0x4444444444444444444444444444444444444444" }),
  ];
  const ambiguous = resolveRequestedAccount(dupAccounts, "Personal");
  assert.equal(ambiguous.ok, false);
});

test("resolveWcSessionAccount resolves session-bound account even when a different account is currently selected in Honeypot", () => {
  const sessionConnectedToB = {
    accounts: [
      `fortitude:4314:${acctB.fortitude.address}`,
      `eip155:1:${acctB.evmAddress}`,
    ],
  };

  // Active account in Honeypot is acctA, dApp session is bound to acctB
  assert.deepEqual(
    resolveWcSessionAccount(sessionConnectedToB, "fortitude:4314", allAccounts, acctA),
    { account: acctB, isDifferentFromActive: true }
  );
  assert.deepEqual(
    resolveWcSessionAccount(sessionConnectedToB, "eip155:1", allAccounts, acctA),
    { account: acctB, isDifferentFromActive: true }
  );

  // Active account IS acctB
  assert.deepEqual(
    resolveWcSessionAccount(sessionConnectedToB, "fortitude:4314", allAccounts, acctB),
    { account: acctB, isDifferentFromActive: false }
  );

  // Unknown account fails closed (returns null)
  assert.equal(
    resolveWcSessionAccount(
      { accounts: ["eip155:1:0x9999999999999999999999999999999999999999"] },
      "eip155:1",
      allAccounts,
      acctA
    ),
    null
  );
});

test("describeSessionAccounts and formatAccountOptionLabel clearly identify active vs non-active accounts", () => {
  assert.deepEqual(
    describeSessionAccounts({ accounts: [`fortitude:4314:${acctB.fortitude.address}`] }, allAccounts),
    ["Grexie Treasury"]
  );
  assert.ok(formatAccountOptionLabel(acctA, "acc_0", "fortitude").includes("(Current)"));
  assert.ok(!formatAccountOptionLabel(acctB, "acc_0", "fortitude").includes("(Current)"));
  assert.ok(formatAccountOptionLabel(acctC, "acc_0", "fortitude").includes("EVM-only"));
});
