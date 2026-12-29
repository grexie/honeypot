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
    "src/services/l2Prover.ts",
    "src/services/fortswapVault.ts",
    "src/services/frc34.ts",
    "src/services/shieldedActions.ts",
    "src/services/wcGuard.ts",
    "src/services/networks.ts",
    "src/services/tokens.ts",
    "src/services/swapBridge.ts",
    "src/crypto/fortitude.ts",
    "src/crypto/wcCrypto.ts",
    "src/crypto/bip.ts",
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

  const testFiles = [
    path.join(__dirname, "verified-l2-call.test.mjs"),
    path.join(__dirname, "wc.test.mjs"),
    path.join(__dirname, "fortitude-import.test.mjs"),
  ];

  execFileSync(process.execPath, ["--test", ...testFiles], {
    stdio: "inherit",
    env: { ...process.env, HP_WC_TEST_DIR: outDir },
  });
} finally {
  fs.rmSync(outDir, { recursive: true, force: true });
}
