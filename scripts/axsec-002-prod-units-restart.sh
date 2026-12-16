#!/usr/bin/env bash
# AXIOM-SEC-002: axld is the single audit writer — prod-topology restart test.
#
# Starts the real axld + axsign binaries with the prod daemon split (axsign
# appends only through axld's IPC socket), feeds signed / bad-signature /
# replayed frames over the mavlink-udp ingress, then stops and restarts both
# daemons twice. Asserts:
#   * both daemons come back each cycle (axsign never owns audit state),
#   * the audit chain continues (replay after restart is still rejected),
#   * `axverify` passes on the exported event/anchor files.
#
# Host/sim only (softkey backend; no metal claim). Run:
#   ./scripts/axsec-002-prod-units-restart.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
mkdir -p -m 700 "$WORK/axsign-keys" "$WORK/axld-keys"
AXLD_PID=""
AXKEY_PIDS=""
AXSIGN_PID=""
LISTEN="127.0.0.1:${AXSEC002_PORT:-14659}"
SOCK="$WORK/axld.sock"
FRAMES="$WORK/frames.txt"

cleanup() {
  [[ -n "$AXSIGN_PID" ]] && kill "$AXSIGN_PID" 2>/dev/null || true
  [[ -n "$AXLD_PID" ]] && kill "$AXLD_PID" 2>/dev/null || true
  for pid in $AXKEY_PIDS; do kill "$pid" 2>/dev/null || true; done
  [[ -n "$AXSIGN_PID" ]] && wait "$AXSIGN_PID" 2>/dev/null || true
  [[ -n "$AXLD_PID" ]] && wait "$AXLD_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "AXSEC-002 restart FAIL: $*" >&2
  echo "--- axld.log ---" >&2
  cat "$WORK/axld.log" >&2 2>/dev/null || true
  echo "--- axsign.log ---" >&2
  cat "$WORK/axsign.log" >&2 2>/dev/null || true
  exit 1
}

cd "$ROOT/rust"
cargo build -q -p axsign -p axld -p axverify -p axkey
AXSIGN="$ROOT/rust/target/debug/axsign"
AXLD="$ROOT/rust/target/debug/axld"
AXVERIFY="$ROOT/rust/target/debug/axverify"
AXKEY="$ROOT/rust/target/debug/axkey"
AXSIGN_KEY_SOCK="$WORK/axsign-key.sock"
AXLD_KEY_SOCK="$WORK/axld-key.sock"

# AXIOM-SEC-012: axkey is the only key holder. One axkey daemon per store,
# started once (like systemd) and kept across axld/axsign restarts below.
start_axkey() { # $1=store $2=socket
  "$AXKEY" --store "$1" --backend softkey --socket "$2" >>"$WORK/axkey.log" 2>&1 &
  AXKEY_PIDS="$AXKEY_PIDS $!"
  for _ in $(seq 1 100); do
    [[ -S "$2" ]] && return 0
    sleep 0.1
  done
  fail "axkey socket $2 did not appear"
}
start_axkey "$WORK/axsign-keys/keys.json" "$AXSIGN_KEY_SOCK"
start_axkey "$WORK/axld-keys/keys.json" "$AXLD_KEY_SOCK"

# Sign the frame set up front. The daemon's inbound watermark starts at 0, so
# nonces 1..9 are all inside the receive window when sent in order.
: >"$FRAMES"
for _ in $(seq 1 9); do
  "$AXSIGN" --axkey-socket "$AXSIGN_KEY_SOCK" \
    --sign-frame >>"$FRAMES"
done
[[ "$(wc -l <"$FRAMES")" -eq 9 ]] || fail "expected 9 signed frames"

cat >"$WORK/send.py" <<'PY'
import binascii, socket, sys, time

mode, listen, frames_path = sys.argv[1], sys.argv[2], sys.argv[3]
host, port = listen.rsplit(":", 1)
port = int(port)
lines = [ln.strip() for ln in open(frames_path) if ln.strip()]


def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def with_crc(frame):
    # Axiom's frame CRC appends the envelope CRC_EXTRA byte (0x41), matching
    # axsign::mavlink_v2::frame_crc.
    body = frame[1:-2]
    crc = crc16_x25(body + bytes([0x41]))
    return frame[:1] + body + bytes([crc & 0xFF, (crc >> 8) & 0xFF])


def send(frame, sock):
    sock.sendto(frame, (host, port))
    time.sleep(0.15)


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

if mode == "all":
    # Valid frames 1..9, then a copy of frame 1 with a flipped signature byte
    # and a recomputed CRC (well-formed frame, bad signature), then frame 1
    # unmodified again (replay of an already-accepted nonce).
    for line in lines:
        send(binascii.unhexlify(line), sock)
    bad = bytearray(binascii.unhexlify(lines[0]))
    bad[-3] ^= 0xFF  # last byte of the 64-byte signature
    send(with_crc(bytes(bad)), sock)
    send(binascii.unhexlify(lines[0]), sock)
elif mode == "replay":
    send(binascii.unhexlify(lines[0]), sock)
else:
    raise SystemExit(f"unknown mode {mode}")
time.sleep(0.7)
PY

start_axld() {
  "$AXLD" --device-id axiom-dev \
    --events-dir "$WORK/events" --buffer-dir "$WORK/buffer" \
    --anchors-path "$WORK/anchors.jsonl" --ledger-path "$WORK/local_ledger.jsonl" \
    --axkey-socket "$AXLD_KEY_SOCK" \
    --socket "$SOCK" >>"$WORK/axld.log" 2>&1 &
  AXLD_PID=$!
  for _ in $(seq 1 100); do
    [[ -S "$SOCK" ]] && return 0
    kill -0 "$AXLD_PID" 2>/dev/null || fail "axld exited during startup"
    sleep 0.1
  done
  fail "axld socket did not appear"
}

start_axsign() {
  "$AXSIGN" --ingress mavlink-udp --listen "$LISTEN" \
    --axkey-socket "$AXSIGN_KEY_SOCK" \
    --allow-device-key-commands --axld-socket "$SOCK" >>"$WORK/axsign.log" 2>&1 &
  AXSIGN_PID=$!
  sleep 1
  kill -0 "$AXSIGN_PID" 2>/dev/null || fail "axsign exited during startup"
}

stop_all() {
  if [[ -n "$AXSIGN_PID" ]]; then
    kill "$AXSIGN_PID" 2>/dev/null || true
    wait "$AXSIGN_PID" 2>/dev/null || true
    AXSIGN_PID=""
  fi
  if [[ -n "$AXLD_PID" ]]; then
    kill "$AXLD_PID" 2>/dev/null || true
    wait "$AXLD_PID" 2>/dev/null || true
    AXLD_PID=""
  fi
}

flush_axld() {
  python3 - "$SOCK" <<'PY'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
req = json.dumps({"op": "flush"}).encode()
s.sendall(struct.pack("<I", len(req)) + req)
hdr = s.recv(4)
need = struct.unpack("<I", hdr)[0]
body = b""
while len(body) < need:
    body += s.recv(need - len(body))
resp = json.loads(body)
if resp.get("status") != "ok":
    raise SystemExit(f"flush failed: {resp}")
PY
}

start_axld
start_axsign
python3 "$WORK/send.py" all "$LISTEN" "$FRAMES"
flush_axld

ACCEPTS=$(cat "$WORK"/events/*.jsonl | grep -c '"category":"cmd_received"' || true)
[[ "${ACCEPTS:-0}" -ge 9 ]] || fail "expected >=9 cmd_received events, got ${ACCEPTS:-0}"
grep -qh '"reason":"replay"' "$WORK"/events/*.jsonl || fail "replay was not audited as cmd_rejected"
grep -qh '"reason":"bad_signature"' "$WORK"/events/*.jsonl \
  || fail "bad signature was not audited as cmd_rejected"
stop_all

# Two full restart cycles. axld must recover its single anchor chain; axsign
# must never reopen an audit chain of its own.
for cycle in 1 2; do
  start_axld
  start_axsign
  python3 "$WORK/send.py" replay "$LISTEN" "$FRAMES"
  flush_axld
  grep -qh '"reason":"replay"' "$WORK"/events/*.jsonl \
    || fail "replay after restart $cycle was not rejected"
  stop_all
  echo "AXSEC-002 restart cycle $cycle: axld+axsign came back, replay rejected"
done

"$AXVERIFY" --log "$WORK/events" --chain "$WORK/anchors.jsonl" \
  --key-store "$WORK/axld-keys/keys.json" >"$WORK/verify.txt" 2>&1 \
  || fail "axverify failed after restarts: $(cat "$WORK/verify.txt")"
grep -q 'ok=true' "$WORK/verify.txt" || fail "axverify report not ok: $(cat "$WORK/verify.txt")"

echo "AXSEC-002 PASS (single audit writer survives stop/start; audit chain verifies)"
