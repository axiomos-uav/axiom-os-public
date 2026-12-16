#!/usr/bin/env bash
# SEC-013: mavlink-udp ingress — bad CRC, tampered signature, and replay are
# rejected; exactly one valid frame is forwarded to the FC target.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
AXSIGN_PID=""
AXLD_PID=""
AXKEY_PIDS=""
cleanup() {
  [[ -n "$AXSIGN_PID" ]] && kill "$AXSIGN_PID" 2>/dev/null || true
  [[ -n "$AXLD_PID" ]] && kill "$AXLD_PID" 2>/dev/null || true
  for pid in $AXKEY_PIDS; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$WORK"
}

# AXIOM-SEC-012: axkey is the only key holder. Start one axkey daemon per
# store and point axsign/axld at it with --axkey-socket.
start_axkey() { # $1=store $2=socket
  "$AXKEY" --store "$1" --backend softkey --socket "$2" >>"$WORK/axkey.log" 2>&1 &
  AXKEY_PIDS="$AXKEY_PIDS $!"
  for _ in $(seq 1 50); do [[ -S "$2" ]] && return 0; sleep 0.1; done
  echo "SEC-013 FAIL: axkey socket $2 did not appear" >&2
  exit 1
}
trap cleanup EXIT

cd "$ROOT/rust"
cargo build -q -p axsign -p axld -p axkey
AXSIGN="$ROOT/rust/target/debug/axsign"
AXLD="$ROOT/rust/target/debug/axld"
AXKEY="$ROOT/rust/target/debug/axkey"

LISTEN=127.0.0.1:14559
FC=127.0.0.1:14560
AXLD_SOCK="$WORK/axld.sock"

# Valid signed frame from a throwaway store (advances that store's nonce),
# signed through a signing axkey daemon (AXIOM-SEC-012).
start_axkey "$WORK/keys_sign.json" "$WORK/sign.sock"
VALID_HEX="$("$AXSIGN" --axkey-socket "$WORK/sign.sock" --sign-frame)"

# Daemon uses a pristine store: same key material state as generated, but
# inbound watermark 0 so the frame's nonce is inside the receive window.
cp "$WORK/keys_sign.json" "$WORK/keys_daemon.json"
python3 - "$WORK/keys_daemon.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
for rec in d.get("keys", d).values() if isinstance(d.get("keys", d), dict) else []:
    rec["rx_nonce"] = 0
json.dump(d, open(p, "w"))
PY

start_axkey "$WORK/keys_daemon.json" "$WORK/daemon.sock"
start_axkey "$WORK/axld-keys/keys.json" "$WORK/axldkey.sock"

"$AXLD" --device-id axiom-dev --events-dir "$WORK/events" \
  --buffer-dir "$WORK/buffer" --anchors-path "$WORK/anchors.jsonl" \
  --ledger-path "$WORK/local_ledger.jsonl" \
  --axkey-socket "$WORK/axldkey.sock" --socket "$AXLD_SOCK" &
AXLD_PID=$!
for _ in $(seq 1 50); do
  [[ -S "$AXLD_SOCK" ]] && break
  sleep 0.1
done
if [[ ! -S "$AXLD_SOCK" ]]; then
  echo "SEC-013 FAIL: axld socket did not appear" >&2
  exit 1
fi

"$AXSIGN" --ingress mavlink-udp --listen "$LISTEN" --fc-target "$FC" \
  --axkey-socket "$WORK/daemon.sock" \
  --allow-device-key-commands --axld-socket "$AXLD_SOCK" &
AXSIGN_PID=$!
sleep 1

RESULT="$(python3 - "$WORK" "$VALID_HEX" "$LISTEN" "$FC" <<'PY'
import binascii, socket, sys, time

work, valid_hex, listen, fc = sys.argv[1:5]
frame = binascii.unhexlify(valid_hex)

def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF

def with_crc(body):  # body = frame bytes between STX and CRC inclusive
    crc = crc16_x25(body + bytes([0x41]))
    return body + bytes([crc & 0xFF, (crc >> 8) & 0xFF])

bad_crc = bytearray(frame); bad_crc[-1] ^= 0xFF
unsigned = bytes([frame[0]]) + with_crc(bytearray(frame[1:-2][:-64] + b"\x00" * 64))

def host_port(addr):
    h, p = addr.split(":")
    return (h, int(p))

cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
cap.bind(host_port(fc))
cap.settimeout(0.5)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

for f in (bad_crc, unsigned, frame, frame):  # bad CRC, tampered sig, valid, replay
    sender.sendto(f, host_port(listen))
    time.sleep(0.3)

received = []
try:
    while True:
        data, _ = cap.recvfrom(65535)
        received.append(data)
except socket.timeout:
    pass
print(f"{len(received)}|{received[0].hex() == frame.hex() if received else False}")
PY
)"
COUNT="${RESULT%%|*}"
MATCH="${RESULT##*|}"

if [[ "$COUNT" != "1" ]]; then
  echo "SEC-013 FAIL: FC target received $COUNT datagrams, expected exactly 1" >&2
  exit 1
fi
if [[ "$MATCH" != "True" ]]; then
  echo "SEC-013 FAIL: forwarded datagram is not the valid frame" >&2
  exit 1
fi

REJECTS="$(grep -c '"category":"cmd_rejected"' "$WORK"/events/*.jsonl 2>/dev/null || true)"
if [[ "$REJECTS" -lt 2 ]]; then
  echo "SEC-013 FAIL: expected cmd_rejected audit events for tampered + replay, found $REJECTS" >&2
  exit 1
fi

echo "SEC-013 PASS (bad CRC/tampered sig/replay rejected; exactly one valid frame forwarded)"
