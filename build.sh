#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${SOLID_BIN:-}" ]; then
  if command -v solid >/dev/null 2>&1; then
    SOLID_BIN="$(command -v solid)"
  elif [ -x "$ROOT_DIR/../solid/target/release/solid" ]; then
    SOLID_BIN="$ROOT_DIR/../solid/target/release/solid"
  else
    SOLID_BIN="solid"
  fi
fi

echo "==> 1. Building Honeypot web frontend..."
cd "$ROOT_DIR/web"
npm run build

EXPECTED_ZK_SHA="4c2f15c523508dffb59af3c3183c78d28ec56125d8eb0b1569d94ee49fc6c0ec"
ACTUAL_ZK_SHA="$(shasum -a 256 "$ROOT_DIR/web/dist/fort_zk.wasm" | awk '{print $1}')"
if [ "$ACTUAL_ZK_SHA" != "$EXPECTED_ZK_SHA" ]; then
  echo "ERROR: web/dist/fort_zk.wasm SHA-256 mismatch: expected $EXPECTED_ZK_SHA, got $ACTUAL_ZK_SHA" >&2
  exit 1
fi
echo "✓ Verified web/dist/fort_zk.wasm SHA-256 ($ACTUAL_ZK_SHA)"

echo "==> 2. Building Rust wasm32-wasip2 server component (solid:db + egress + WS)..."
cd "$ROOT_DIR"
cargo build --target wasm32-wasip2 --release

echo "==> 3. Wrapping into supervisor.solid..."
"$SOLID_BIN" build target/wasm32-wasip2/release/honeypot_server.wasm -o supervisor.solid --name honeypot

echo "==> 4. Bundling portable honeypot.solid (with embedded /public VFS)..."
"$SOLID_BIN" pkg solid.toml --bundle -o honeypot.solid

echo "==> 5. Building Solid Hosted health sidecar..."
SOLID_BIN="$SOLID_BIN" "$ROOT_DIR/health-sidecar/build.sh"

ls -lh "$ROOT_DIR/supervisor.solid" "$ROOT_DIR/honeypot.solid" "$ROOT_DIR/health-sidecar/health-sidecar.solid"
echo "✓ Built $ROOT_DIR/honeypot.solid"
