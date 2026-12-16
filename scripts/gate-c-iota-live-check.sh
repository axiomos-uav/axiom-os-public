#!/usr/bin/env bash
# Gate C M1.2: AXIOM_IOTA_LIVE=1 without submitter must fail closed (default build).
# Mock live path: cargo test -p axld --lib iota::tests::iota_live_with_mock_submits
# Real SDK: build axld --features iota-live + AXIOM_IOTA_LIVE=1 + testnet node.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
OUT="$(cargo test -q -p axld --lib iota::tests::iota_live_fails_closed -- --exact 2>&1)"
echo "$OUT"
echo "$OUT" | grep -q '1 passed' || { echo "Gate C FAIL: expected 1 passed" >&2; exit 1; }
echo "Gate C IOTA live fail-closed OK"
