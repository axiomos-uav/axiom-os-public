#!/usr/bin/env bash
# SEC-007: deleted event → axverify fails
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
OUT="$(cargo test -q -p axverify --lib tests::detects_deleted_event_gap -- --exact 2>&1)"
echo "$OUT"
echo "$OUT" | grep -q '1 passed' || { echo "SEC-007 FAIL: expected 1 passed" >&2; exit 1; }
echo "SEC-007 PASS (axverify detects event gap)"
