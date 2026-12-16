#!/usr/bin/env bash
# S7.3 — second-host axverify (Gate C M1.2).
#
# Produces an audit bundle with axiom-demo, copies only public verification
# material (events, anchors, public keys) into a separate "second host"
# directory, verifies it with axverify's public-key path, then proves a
# tampered anchor is rejected. The private key store (`keys.json`) never
# leaves the first host.
#
# The "second host" is a separate directory here; the same commands run
# unchanged on a physically separate machine that only receives the bundle.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${AXIOM_SECOND_HOST_DIR:-$ROOT/tmp/axiom-second-host-axverify}"
SOURCE="$WORK/source"
SECOND="$WORK/second-host"
TAMPERED="$WORK/tampered"
BIN="${AXIOM_BIN_DIR:-$ROOT/rust/target/debug}"

# Safety: WORK is recursively deleted below. Only allow scratch locations so a
# stray AXIOM_SECOND_HOST_DIR can never point the rm at a real directory.
case "$WORK" in
  "$ROOT"/tmp/*|/tmp/opencode/*) ;;
  *)
    echo "refusing unsafe AXIOM_SECOND_HOST_DIR: $WORK (must be under $ROOT/tmp or /tmp/opencode)" >&2
    exit 2
    ;;
esac

rm -rf -- "$WORK"
mkdir -p "$SOURCE" "$SECOND" "$TAMPERED" "$WORK/truncated"

echo "== build axiom-demo + axverify =="
(cd "$ROOT/rust" && cargo build -q -p axiom-demo -p axverify)

echo "== export bundle from first host =="
"$BIN/axiom-demo" --base-dir "$SOURCE" >/dev/null

# Only public verification material crosses the boundary.
cp -a "$SOURCE/events" "$SECOND/events"
cp "$SOURCE/anchors.jsonl" "$SECOND/anchors.jsonl"
# AXIOM-SEC-020: by default the script trusts the producer-supplied public
# keys (documented weakness of the demo). Pin keys out-of-band instead by
# setting AXIOM_PINNED_DEVICE_PUBKEY / AXIOM_PINNED_ANCHOR_PUBKEY to local
# files; they replace the producer copies on the second host.
if [[ -n "${AXIOM_PINNED_DEVICE_PUBKEY:-}" || -n "${AXIOM_PINNED_ANCHOR_PUBKEY:-}" ]]; then
  echo "using pinned public keys (out-of-band) instead of producer copies"
fi
if [[ -n "${AXIOM_PINNED_DEVICE_PUBKEY:-}" ]]; then
  cp "$AXIOM_PINNED_DEVICE_PUBKEY" "$SECOND/device_public_key.hex"
else
  cp "$SOURCE/device_public_key.hex" "$SECOND/device_public_key.hex"
fi
if [[ -n "${AXIOM_PINNED_ANCHOR_PUBKEY:-}" ]]; then
  cp "$AXIOM_PINNED_ANCHOR_PUBKEY" "$SECOND/anchor_public_key.hex"
else
  cp "$SOURCE/anchor_public_key.hex" "$SECOND/anchor_public_key.hex"
fi

# Fail closed if private key material ever reaches the second host.
if find "$SECOND" \( -name 'keys.json' -o -name 'softkey.json' -o -name '*.key' -o -name '*.pem' \) | grep -q .; then
  echo "SECOND-HOST FAIL: private key material present in export" >&2
  find "$SECOND" \( -name 'keys.json' -o -name 'softkey.json' -o -name '*.key' -o -name '*.pem' \) >&2
  exit 1
fi
if [ -d "$SECOND/keys" ]; then
  echo "SECOND-HOST FAIL: key store directory present in export" >&2
  exit 1
fi
echo "SECOND-HOST GUARD PASS: no private key material exported"

# Pinned head recorded off-device (AXIOM-SEC-009): last batch + root.
EXPECT_HEAD="$(python3 - "$SECOND/anchors.jsonl" <<'PYEOF'
import json, sys
last = [json.loads(l) for l in open(sys.argv[1]) if l.strip()][-1]
print("{}:{}".format(last["batch_index"], last["root_hex"]))
PYEOF
)"
echo "pinned head: $EXPECT_HEAD"

echo "== verify valid bundle (public keys only) =="
if "$BIN/axverify" \
    --log "$SECOND/events" \
    --chain "$SECOND/anchors.jsonl" \
    --anchor-public-key "$SECOND/anchor_public_key.hex" \
    --device-public-key "$SECOND/device_public_key.hex" \
    --expect-head "$EXPECT_HEAD" \
    >"$WORK/valid.out" 2>&1; then
  grep -q 'ok=true' "$WORK/valid.out" || {
    echo "SECOND-HOST VERIFY FAIL: axverify exited 0 without ok=true" >&2
    cat "$WORK/valid.out" >&2
    exit 1
  }
  echo "SECOND-HOST VERIFY PASS: valid bundle verifies"
else
  echo "SECOND-HOST VERIFY FAIL: valid bundle rejected" >&2
  cat "$WORK/valid.out" >&2
  exit 1
fi

echo "== tamper one anchor root and re-verify =="
cp -a "$SECOND/events" "$TAMPERED/events"
cp "$SECOND/anchors.jsonl" "$TAMPERED/anchors.jsonl"
cp "$SECOND/device_public_key.hex" "$TAMPERED/device_public_key.hex"
cp "$SECOND/anchor_public_key.hex" "$TAMPERED/anchor_public_key.hex"
python3 - "$TAMPERED/anchors.jsonl" <<'PY'
import json
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().splitlines()
anchor = json.loads(lines[0])
first = anchor["root_hex"][0]
anchor["root_hex"] = ("0" if first != "0" else "1") + anchor["root_hex"][1:]
lines[0] = json.dumps(anchor)
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY

set +e
"$BIN/axverify" \
  --log "$TAMPERED/events" \
  --chain "$TAMPERED/anchors.jsonl" \
  --anchor-public-key "$TAMPERED/anchor_public_key.hex" \
  --device-public-key "$TAMPERED/device_public_key.hex" \
  >"$WORK/tampered.out" 2>&1
tamper_rc=$?
set -e
if [ "$tamper_rc" -eq 0 ] || ! grep -q 'ok=false' "$WORK/tampered.out" || ! grep -q 'root mismatch' "$WORK/tampered.out"; then
  echo "SECOND-HOST TAMPER FAIL: tampered bundle was not cryptographically rejected" >&2
  cat "$WORK/tampered.out" >&2
  exit 1
fi
echo "SECOND-HOST TAMPER PASS: tampered anchor rejected (root mismatch)"

echo "== truncate tail (drop last batches + their events) and re-verify =="
cp -a "$SECOND/events" "$WORK/truncated/events"
cp "$SECOND/anchors.jsonl" "$WORK/truncated/anchors.jsonl"
cp "$SECOND/device_public_key.hex" "$WORK/truncated/device_public_key.hex"
cp "$SECOND/anchor_public_key.hex" "$WORK/truncated/anchor_public_key.hex"
python3 - "$WORK/truncated" <<'PYEOF'
import glob, os, sys
base = sys.argv[1]
anchors = open(os.path.join(base, "anchors.jsonl")).read().splitlines()
open(os.path.join(base, "anchors.jsonl"), "w").write(anchors[0] + "\n")
kept = 0
for path in sorted(glob.glob(os.path.join(base, "events", "*.jsonl"))):
    lines = open(path).read().splitlines()
    take = max(0, 2 - kept)
    kept += len(lines[:take])
    open(path, "w").write("\n".join(lines[:take]) + ("\n" if take else ""))
PYEOF

if "$BIN/axverify" \
    --log "$WORK/truncated/events" \
    --chain "$WORK/truncated/anchors.jsonl" \
    --anchor-public-key "$WORK/truncated/anchor_public_key.hex" \
    --device-public-key "$WORK/truncated/device_public_key.hex" \
    >"$WORK/truncated-unpinned.out" 2>&1 \
  && grep -q 'ok=true' "$WORK/truncated-unpinned.out" \
  && grep -q 'completeness_established=false' "$WORK/truncated-unpinned.out"; then
  echo "SECOND-HOST TRUNCATION (unpinned) PASS: prefix consistent, completeness not established"
else
  echo "SECOND-HOST TRUNCATION FAIL: unpinned truncated prefix expectations not met" >&2
  cat "$WORK/truncated-unpinned.out" >&2
  exit 1
fi

set +e
"$BIN/axverify" \
  --log "$WORK/truncated/events" \
  --chain "$WORK/truncated/anchors.jsonl" \
  --anchor-public-key "$WORK/truncated/anchor_public_key.hex" \
  --device-public-key "$WORK/truncated/device_public_key.hex" \
  --expect-head "$EXPECT_HEAD" \
  >"$WORK/truncated.out" 2>&1
trunc_rc=$?
set -e
if [ "$trunc_rc" -eq 0 ] || ! grep -q 'ok=false' "$WORK/truncated.out" || ! grep -q 'expected head batch' "$WORK/truncated.out"; then
  echo "SECOND-HOST TRUNCATION FAIL: tail-truncated bundle was not rejected with the pinned head" >&2
  cat "$WORK/truncated.out" >&2
  exit 1
fi
echo "SECOND-HOST TRUNCATION PASS: tail truncation rejected (expected head missing)"

echo "== bundle signed with another keypair must fail against the pinned keys =="
ROGUE="$WORK/rogue-source"
mkdir -p "$ROGUE"
"$BIN/axiom-demo" --base-dir "$ROGUE" >/dev/null
mkdir -p "$WORK/rogue"
cp -a "$ROGUE/events" "$WORK/rogue/events"
cp "$ROGUE/anchors.jsonl" "$WORK/rogue/anchors.jsonl"
set +e
"$BIN/axverify" \
  --log "$WORK/rogue/events" \
  --chain "$WORK/rogue/anchors.jsonl" \
  --anchor-public-key "$SECOND/anchor_public_key.hex" \
  --device-public-key "$SECOND/device_public_key.hex" \
  >"$WORK/rogue.out" 2>&1
rogue_rc=$?
set -e
if [ "$rogue_rc" -eq 0 ] || ! grep -q 'ok=false' "$WORK/rogue.out"; then
  echo "SECOND-HOST ROGUE FAIL: bundle signed with another keypair was accepted" >&2
  cat "$WORK/rogue.out" >&2
  exit 1
fi
echo "SECOND-HOST ROGUE PASS: foreign-signed bundle rejected (signature gaps)"

echo
echo "SECOND-HOST AXVERIFY OK (valid bundle verified; tampered bundle rejected; truncated tail rejected; foreign-signed bundle rejected; no key store exported)"
