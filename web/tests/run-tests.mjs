import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");
const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "honeypot-ci-tests-"));

try {
  fs.writeFileSync(path.join(outDir, "package.json"), JSON.stringify({ type: "module" }));
  fs.symlinkSync(path.join(webRoot, "node_modules"), path.join(outDir, "node_modules"), "dir");

  const entryPoints = [
    "src/services/accountSelection.ts",
    "src/services/actionIntentParser.ts",
    "src/services/analytics.ts",
    "src/services/consoleSanitizer.ts",
    "src/services/l2Prover.ts",
    "src/services/fortswapVault.ts",
    "src/services/frc34.ts",
    "src/services/shieldedActions.ts",
    "src/services/wcGuard.ts",
    "src/services/walletConnect.ts",
    "src/services/fortitudeWs.ts",
    "src/services/networks.ts",
    "src/services/tokens.ts",
    "src/services/evmFeePolicy.ts",
    "src/services/independentQuote.ts",
    "src/services/swapBridge.ts",
    "src/services/vaultApi.ts",
    "src/services/vaultMerge.ts",
    "src/services/verifiedCircuits.ts",
    "src/services/oracleBridge.ts",
    "src/services/rpc.ts",
    "src/services/noteSyncCache.ts",
    "src/services/calldataDecoders.ts",
    "src/services/githubRationale.ts",
    "src/services/contacts.ts",
    "src/services/deployCallback.ts",
    "src/services/tag40Request.ts",
    "src/crypto/contactCrypto.ts",
    "src/crypto/evm.ts",
    "src/crypto/fortitude.ts",
    "src/crypto/tag40.ts",
    "src/crypto/wcCrypto.ts",
    "src/crypto/bip.ts",
    "src/crypto/passkey.ts",
  ].map((p) => path.join(webRoot, p));

  await build({
    entryPoints,
    outdir: outDir,
    outbase: path.join(webRoot, "src"),
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node20",
    packages: "external",
  });

  // Auto-discover ALL *.test.mjs files so no test suite is ever left unwired (`WALLET-018`)
  const cliArgs = process.argv.slice(2);
  const testFiles = (
    cliArgs.length > 0
      ? cliArgs
      : fs
          .readdirSync(__dirname)
          .filter((f) => f.endsWith(".test.mjs"))
          .sort()
  ).map((f) => (path.isAbsolute(f) ? f : path.join(__dirname, f)));

  execFileSync(process.execPath, ["--test", ...testFiles], {
    stdio: "inherit",
    env: { ...process.env, HP_WC_TEST_DIR: outDir },
  });
} finally {
  fs.rmSync(outDir, { recursive: true, force: true });
}
