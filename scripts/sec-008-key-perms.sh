#!/usr/bin/env bash
# SEC-008 minimal: key material not world-readable (DAC before Gate F MLS)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$ROOT/rust"
cargo build -q -p axkey --bin axkey
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
BIN="$TARGET_DIR/debug/axkey"
STORE="$TMP/keys/softkey.json"
# Inspection flags (--fingerprint/--public-key) are read-only and never create
# a store; key material is created by the mutating --rotate path.
AXIOM_ALLOW_SOFTKEY=1 "$BIN" --store "$STORE" --backend softkey --rotate >/dev/null
MODE="$(stat -c '%a' "$STORE")"
DIR_MODE="$(stat -c '%a' "$(dirname "$STORE")")"
if [[ "$MODE" != "600" ]]; then
  echo "SEC-008 FAIL: key store mode=$MODE (want 600)" >&2
  exit 1
fi
if [[ "$DIR_MODE" != "700" ]]; then
  echo "SEC-008 FAIL: key directory mode=$DIR_MODE (want 700)" >&2
  exit 1
fi
# The AXIOM_ALLOW_SOFTKEY ban is enforced on the serving open path; without
# flags axkey fails closed before binding the socket. Capture the exit code:
# a ban regression makes axkey serve until timeout kills it (exit 124), which
# must FAIL the probe instead of being read as a refusal. The socket is
# hermetic so a regression cannot collide with a live system axkey (bind
# failure would exit non-zero and pass the probe for the wrong reason).
probe_rc=0
timeout 10 env AXIOM_ALLOW_SOFTKEY=0 "$BIN" --store "$TMP/banned.json" --backend softkey --socket "$TMP/axkey.sock" </dev/null >/dev/null 2>&1 || probe_rc=$?
if [[ "$probe_rc" -eq 124 ]]; then
  echo "SEC-008 FAIL: axkey served with AXIOM_ALLOW_SOFTKEY=0 (ban regression; probe timed out)" >&2
  exit 1
fi
if [[ "$probe_rc" -eq 0 ]]; then
  echo "SEC-008 FAIL: softkey allowed with AXIOM_ALLOW_SOFTKEY=0" >&2
  exit 1
fi
cd "$ROOT/rust"
cargo test -q -p axkey --features tpm2 --lib tpm2::tests::tpm_sim_roundtrip_sign -- --exact
echo "SEC-008 PASS (key perms + softkey ban env)"
