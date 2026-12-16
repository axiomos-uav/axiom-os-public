#!/usr/bin/env bash
# QEMU guest demo: axsign mavlink-udp ingress end to end.
#
# Boots axiom-image-qemu (WIC + U-Boot + signed FIT) with slirp networking and
# a UDP hostfwd, then drives the serial console over a unix socket:
#   guest: sign a frame with a fresh store (rx_nonce stays 0), start axsign in
#          mavlink-udp mode forwarding to 10.0.2.2:14560 (the slirp host alias)
#   host:  replay the SEC-013 frame set (bad CRC, tampered sig, valid, replay)
#          toward the forwarded port and capture what reaches the "FC" socket
# PASS = exactly one datagram captured, byte-equal to the valid frame, and the
# guest event log shows cmd_received + cmd_rejected (bad_signature, replay).
#
# Evidence only; the JSON TCP demo and SEC-013 host probe remain the CI path.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
DEPLOY="$BUILD/tmp/deploy/images/qemuarm64"
NATIVE_QEMU_BIN="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/bin"
NATIVE_QEMU_DATA="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/share/qemu"
SERIAL_SOCK="${AXIOM_DEMO_SOCK:-/tmp/axiom-mavlink-demo-serial.sock}"
LISTEN_PORT="${AXIOM_DEMO_LISTEN:-14559}"
FC_PORT="${AXIOM_DEMO_FC:-14560}"

[[ -e "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" || -e "$DEPLOY/axiom-image-qemu-qemuarm64.wic" ]] || {
  echo "missing QEMU WIC under $DEPLOY — run ./scripts/bitbake-qemu-image.sh" >&2; exit 1; }
[[ -e "$DEPLOY/u-boot.bin" ]] || { echo "missing u-boot.bin" >&2; exit 1; }
if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  QEMU="$NATIVE_QEMU_BIN/qemu-system-aarch64"
  export QEMU_DATADIR="$NATIVE_QEMU_DATA"
else
  QEMU="$(command -v qemu-system-aarch64 || true)"
  [[ -n "$QEMU" ]] || { echo "qemu-system-aarch64 not found" >&2; exit 1; }
fi
WIC=$(readlink -f "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" 2>/dev/null \
  || readlink -f "$DEPLOY/axiom-image-qemu-qemuarm64.wic")

pkill -f "axiom-mavlink-demo-serial.sock" 2>/dev/null || true
rm -f "$SERIAL_SOCK"

cd "$DEPLOY"
"$QEMU" \
  -machine virt -cpu cortex-a57 -smp 4 -m 256 \
  -drive id=disk0,file="$WIC",if=none,format=raw -device virtio-blk-pci,drive=disk0 \
  -bios u-boot.bin \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:35:42 \
  -netdev user,id=net0,hostfwd=udp:127.0.0.1:${LISTEN_PORT}-:14559 \
  -device virtio-serial-pci -chardev null,id=virtcon -device virtconsole,chardev=virtcon \
  -display none -monitor none \
  -serial unix:"$SERIAL_SOCK",server=on,wait=off \
  -pidfile /tmp/axiom-mavlink-demo-qemu.pid &
QEMU_PID=$!
cleanup() { kill "$QEMU_PID" 2>/dev/null || true; wait "$QEMU_PID" 2>/dev/null || true; }
trap cleanup EXIT
echo "QEMU pid $QEMU_PID; serial on $SERIAL_SOCK; guest UDP $LISTEN_PORT -> FC $FC_PORT"

python3 - "$ROOT" "$SERIAL_SOCK" "$LISTEN_PORT" "$FC_PORT" <<'PY'
import binascii, json, socket, subprocess, sys, time

root, sock_path, listen_port, fc_port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

class Serial:
    def __init__(self, path):
        for _ in range(50):
            try:
                self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.s.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.5)
        else:
            raise SystemExit("serial socket never appeared")
        self.s.settimeout(1.0)
        self.buf = b""

    def read_until(self, patterns, timeout=180):
        pats = [p if isinstance(p, bytes) else p.encode() for p in patterns]
        end = time.time() + timeout
        while time.time() < end:
            norm = self.buf.replace(b"\r\n", b"\n")  # tty onlcr
            for p in pats:
                if p in norm:
                    self.buf = b""
                    return norm
            try:
                data = self.s.recv(4096)
                if data:
                    self.buf += data
                    sys.stdout.write(data.decode(errors="replace"))
                    sys.stdout.flush()
            except socket.timeout:
                pass
        raise SystemExit(f"timeout waiting for {patterns!r}; last output above")

    def send(self, line):
        self.s.sendall(line.encode() + b"\n")

    def command(self, cmd, timeout=60):
        marker = f"DONE-{time.time_ns()}"
        # Probe: an empty line makes the shell re-print its prompt, so we never
        # depend on buffer state left over from the previous step.
        self.send("")
        self.read_until([b"# "], timeout=30)
        self.buf = b""
        self.send(f"{cmd}; echo {marker}:$?")
        out = self.read_until([f"{marker}:0\n", f"{marker}:1\n", f"{marker}:2\n",
                               f"{marker}:126\n", f"{marker}:127\n"], timeout=timeout).decode(errors="replace")
        rc = int(out.rsplit(f"{marker}:", 1)[1].split()[0])
        body = out.rsplit(f"{marker}:", 1)[0]
        return rc, body

def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF

def with_crc(body):
    c = crc16_x25(bytes(body) + bytes([0x41]))
    return bytes(body) + bytes([c & 0xFF, (c >> 8) & 0xFF])

# --- boot + login ---
ser = Serial(sock_path)
print("== waiting for login prompt (U-Boot + kernel boot, up to 3 min) ==")
ser.read_until([b"login:"], timeout=240)
time.sleep(0.5)
ser.send("root")
ser.read_until([b"# "], timeout=60)
print("\n== logged in ==")

# Idempotent demo state; fresh store keeps the inbound nonce watermark at 0.
rc, out = ser.command(
    "rm -rf /tmp/demo-events /tmp/demo-buffer /tmp/demo-ledger.jsonl /tmp/demo-axld.sock"
    " /tmp/demo-axkey.sock /tmp/demo-axldkey.sock"
    " /data/axiom/keys/demo.json /data/axiom/keys/demo-axld.json /tmp/frame.hex && echo cleaned", timeout=30)
assert rc == 0, out

# Sign one frame in the guest; the outbound counter advances, rx_nonce stays 0,
# so the daemon on the same store accepts this nonce and rejects the replay.
# AXIOM-SEC-012: axkey is the only key holder; axsign/axld use its socket.
rc, out = ser.command(
    "axkey --store /data/axiom/keys/demo.json --backend softkey --socket /tmp/demo-axkey.sock"
    " >/tmp/axkey-demo.log 2>&1 &"
    " axkey --store /data/axiom/keys/demo-axld.json --backend softkey --socket /tmp/demo-axldkey.sock"
    " >/tmp/axldkey-demo.log 2>&1 & sleep 1 && echo axkey_up", timeout=30)
assert rc == 0 and "axkey_up" in out, out

rc, frame_hex = ser.command(
    "axsign --axkey-socket /tmp/demo-axkey.sock"
    " --sign-frame --payload ARM > /tmp/frame.hex && cat /tmp/frame.hex", timeout=60)
assert rc == 0, frame_hex
frame = binascii.unhexlify(frame_hex.strip().splitlines()[-1])
print(f"\n== guest signed frame: {len(frame)} bytes ==")

rc, out = ser.command(
    "axld --device-id axiom-dev --events-dir /tmp/demo-events"
    " --buffer-dir /tmp/demo-buffer --anchors-path /tmp/demo-anchors.jsonl"
    " --ledger-path /tmp/demo-ledger.jsonl"
    " --axkey-socket /tmp/demo-axldkey.sock --socket /tmp/demo-axld.sock"
    " >/tmp/axld-demo.log 2>&1 &"
    " for i in $(seq 1 50); do [ -S /tmp/demo-axld.sock ] && break; sleep 0.1; done"
    " axsign --ingress mavlink-udp --listen 0.0.0.0:14559 --fc-target 10.0.2.2:%d"
    " --axkey-socket /tmp/demo-axkey.sock"
    " --allow-device-key-commands --axld-socket /tmp/demo-axld.sock"
    " >/tmp/axsign-demo.log 2>&1 & sleep 1 && pidof axsign && echo daemon_up" % fc_port, timeout=60)
assert rc == 0 and "daemon_up" in out, out
print("== axld + axsign mavlink-udp daemons up in guest ==")

# --- host-side frame set toward the forwarded ingress, capture on the FC port ---
cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
cap.bind(("127.0.0.1", fc_port))
cap.settimeout(0.5)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
target = ("127.0.0.1", listen_port)

bad_crc = bytearray(frame); bad_crc[-1] ^= 0xFF
unsigned = bytes([frame[0]]) + with_crc(bytearray(frame[1:-2][:-64] + b"\x00" * 64))
for name, f in (("bad_crc", bytes(bad_crc)), ("unsigned", unsigned), ("valid", frame), ("replay", frame)):
    sender.sendto(f, target)
    time.sleep(0.5)

received = []
try:
    while True:
        data, _ = cap.recvfrom(65535)
        received.append(data)
except socket.timeout:
    pass
print(f"== FC capture: {len(received)} datagram(s) ==")

rc, events = ser.command("cat /tmp/demo-events/*.jsonl 2>/dev/null", timeout=60)
print("== guest audit events ==")
print(events.strip())

ok = True
if len(received) != 1:
    print(f"FAIL: expected exactly 1 forwarded datagram, got {len(received)}"); ok = False
elif received[0] != frame:
    print("FAIL: forwarded datagram is not the valid frame"); ok = False
cats, rejects = [], []
for l in events.splitlines():
    l = l.strip()
    if not l.startswith("{"):
        continue  # serial echo of the command itself
    try:
        ev = json.loads(l)
    except json.JSONDecodeError:
        continue
    cats.append(ev.get("category"))
    if ev.get("category") == "cmd_rejected":
        rejects.append(ev.get("payload", {}).get("reason"))
if "cmd_received" not in cats:
    print("FAIL: no cmd_received audit event"); ok = False
if "bad_signature" not in rejects or "replay" not in rejects:
    print(f"FAIL: expected bad_signature + replay rejects, got {rejects}"); ok = False

rc, out = ser.command("kill $(pidof axsign | tr ' ' '\\n' | tail -1) $(pidof axld | tr ' ' '\\n' | tail -1) 2>/dev/null; echo stopped", timeout=30)
print("\nDEMO PASS" if ok else "\nDEMO FAIL")
sys.exit(0 if ok else 1)
PY
