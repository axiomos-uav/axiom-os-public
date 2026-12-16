#!/usr/bin/env bash
# SEC-010: offline buffer then drain preserves order
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
OUT="$(cargo test -q -p axld --lib tests::offline_buffer_preserves_order -- --exact 2>&1)"
echo "$OUT"
echo "$OUT" | grep -q '1 passed' || { echo "SEC-010 FAIL: expected 1 passed" >&2; exit 1; }
echo "SEC-010 PASS (offline buffer order)"
