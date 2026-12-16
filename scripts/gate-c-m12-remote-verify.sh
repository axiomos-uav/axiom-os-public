#!/usr/bin/env bash
# Gate C M1.2: offline remote axverify with outbox cross-check (no network).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
OUT="$(cargo test -q -p axverify --lib tests::outbox_submitted_matches_anchor -- --exact 2>&1)"
echo "$OUT"
echo "$OUT" | grep -q '1 passed' || {
  echo "Gate C M1.2 FAIL: expected outbox_submitted_matches_anchor PASS" >&2
  exit 1
}
OUT2="$(cargo test -q -p axverify --lib tests::outbox_submitted_mismatch_fails -- --exact 2>&1)"
echo "$OUT2"
echo "$OUT2" | grep -q '1 passed' || {
  echo "Gate C M1.2 FAIL: expected mismatch test PASS" >&2
  exit 1
}
echo "Gate C M1.2 remote axverify (outbox) OK"
