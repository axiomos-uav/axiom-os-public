#!/usr/bin/env bash
# SEC-012: public audit export never includes signing seeds.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$ROOT/rust"
cargo build -q -p axkey --bin axkey
BIN="$ROOT/rust/target/debug/axkey"
mkdir -m 700 "$TMP/keys" "$TMP/events"
printf '{"event":"boot"}\n' > "$TMP/events/2026-10-26.jsonl"
# Inspection flags are read-only; --rotate creates the store under test.
AXIOM_ALLOW_SOFTKEY=1 "$BIN" --store "$TMP/keys/softkey.json" --backend softkey --rotate >/dev/null
AXIOM_EVENTS_DIR="$TMP/events" \
AXIOM_ANCHORS="$TMP/anchors.jsonl" \
AXIOM_OUTBOX="$TMP/outbox.jsonl" \
AXIOM_KEY_STORE="$TMP/keys/softkey.json" \
AXIOM_KEY_BACKEND=softkey \
AXIOM_ALLOW_SOFTKEY=1 \
AXIOM_AXKEY_BIN="$BIN" \
  "$ROOT/scripts/export-audit-bundle.sh" "$TMP/bundle"
[[ "$(wc -c < "$TMP/bundle/anchor-public-key.hex")" -eq 65 ]]
[[ "$(wc -c < "$TMP/bundle/device-public-key.hex")" -eq 65 ]]
if find "$TMP/bundle" -type f -name 'softkey.json' -print -quit | grep -q .; then
  echo "SEC-012 FAIL: private key store exported" >&2
  exit 1
fi
if grep -Rqs 'seed_hex' "$TMP/bundle"; then
  echo "SEC-012 FAIL: private seed field exported" >&2
  exit 1
fi
echo "SEC-012 PASS (public key only)"
