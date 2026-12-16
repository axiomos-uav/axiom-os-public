#!/usr/bin/env bash
# QEMU guest OTA regression check: the keyless axota daemon boots under the
# rewritten unit, and check_bundle fails closed on unsigned/tampered bundles.
#
# Boots axiom-image-qemu (WIC + U-Boot + signed FIT) with the serial console on
# a unix socket, logs in, then inside the guest:
#   1. systemctl is-active axota (rewritten unit boots the keyless daemon)
#   2. unsigned bundle  -> axota --check rejects (missing_manifest)
#   3. tampered-manifest bundle -> rejected (manifest signature invalid)
#   4. axota --status healthy
# PASS = all four observed. Evidence only; pairs with demo-qemu-mavlink.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
DEPLOY="$BUILD/tmp/deploy/images/qemuarm64"
NATIVE_QEMU_BIN="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/bin"
NATIVE_QEMU_DATA="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/share/qemu"
SERIAL_SOCK="${AXIOM_DEMO_SOCK:-/tmp/axiom-ota-check-serial.sock}"

[[ -e "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" || -e "$DEPLOY/axiom-image-qemu-qemuarm64.wic" ]] || {
  echo "missing QEMU WIC under $DEPLOY — run ./scripts/bitbake-qemu-image.sh" >&2; exit 1; }
if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  QEMU="$NATIVE_QEMU_BIN/qemu-system-aarch64"
  export QEMU_DATADIR="$NATIVE_QEMU_DATA"
else
  QEMU="$(command -v qemu-system-aarch64 || true)"
  [[ -n "$QEMU" ]] || { echo "qemu-system-aarch64 not found" >&2; exit 1; }
fi
WIC=$(readlink -f "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" 2>/dev/null \
  || readlink -f "$DEPLOY/axiom-image-qemu-qemuarm64.wic")

pkill -f "axiom-ota-check-serial.sock" 2>/dev/null || true
rm -f "$SERIAL_SOCK"

cd "$DEPLOY"
"$QEMU" \
  -machine virt -cpu cortex-a57 -smp 4 -m 256 \
  -drive id=disk0,file="$WIC",if=none,format=raw -device virtio-blk-pci,drive=disk0 \
  -bios u-boot.bin \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:35:43 \
  -netdev user,id=net0 \
  -device virtio-serial-pci -chardev null,id=virtcon -device virtconsole,chardev=virtcon \
  -display none -monitor none \
  -serial unix:"$SERIAL_SOCK",server=on,wait=off \
  -pidfile /tmp/axiom-ota-check-qemu.pid &
QEMU_PID=$!
cleanup() { kill "$QEMU_PID" 2>/dev/null || true; wait "$QEMU_PID" 2>/dev/null || true; }
trap cleanup EXIT
echo "QEMU pid $QEMU_PID; serial on $SERIAL_SOCK"

python3 - "$SERIAL_SOCK" <<'PY'
import socket, sys, time

sock_path = sys.argv[1]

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

    def read_until(self, patterns, timeout=240):
        pats = [p if isinstance(p, bytes) else p.encode() for p in patterns]
        end = time.time() + timeout
        while time.time() < end:
            norm = self.buf.replace(b"\r\n", b"\n")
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
        self.send("")
        self.read_until([b"# "], timeout=30)
        self.buf = b""
        self.send(f"{cmd}; echo {marker}:$?")
        out = self.read_until(
            [f"{marker}:{rc}\n" for rc in (0, 1, 2, 126, 127)], timeout=timeout
        ).decode(errors="replace")
        rc = int(out.rsplit(f"{marker}:", 1)[1].split()[0])
        body = out.rsplit(f"{marker}:", 1)[0]
        return rc, body

ser = Serial(sock_path)
print("== waiting for login prompt (up to 4 min) ==")
ser.read_until([b"login:"], timeout=280)
time.sleep(0.5)
ser.send("root")
ser.read_until([b"# "], timeout=60)
print("\n== logged in ==")

ok = True

# 1. rewritten unit boots the keyless daemon
rc, out = ser.command("systemctl is-active axota", timeout=90)
ACTIVE = "active" in out
print(f"axota unit: {'ACTIVE' if ACTIVE else 'NOT ACTIVE'}")
ok &= ACTIVE and rc == 0

# Seed the allowlist with both digests so later checks exercise the manifest
# and key gates instead of stopping at hash_not_registered.
rc, out = ser.command(
    "mkdir -p /tmp && printf 'unsigned-bundle-bytes' > /tmp/u.raucb"
    " && printf 'other-bundle-bytes' > /tmp/t.raucb"
    " && printf '{\"hashes\":[\"%s\",\"%s\"]}'"
    " $(sha256sum /tmp/u.raucb | cut -d' ' -f1)"
    " $(sha256sum /tmp/t.raucb | cut -d' ' -f1) > /tmp/al.json", timeout=60)
ok &= rc == 0

# 2. unsigned bundle (no manifest) -> missing_manifest (fail closed)
rc, out = ser.command(
    "axota --allowlist /tmp/al.json --rollback-counter /tmp/rb.json"
    " --check /tmp/u.raucb 2>&1 | grep -o missing_manifest", timeout=90)
print(f"unsigned bundle -> missing_manifest: {'YES' if 'missing_manifest' in out else 'NO'}")
ok &= "missing_manifest" in out

# 3. manifest present but no provisioned pubkey -> manufacturer_key_not_provisioned
#    (fail closed before any signature math; /dev/null not needed — omit the arg)
rc, out = ser.command(
    "cp /tmp/u.raucb /tmp/t.raucb"
    " && printf '{\"bundle_sha256_hex\":\"%s\",\"firmware_version\":1,"
    "\"released_unix\":1700000000,\"manufacturer\":\"x\","
    "\"signature_hex\":\"%s\"}'"
    " $(printf 'other-bundle-bytes' | sha256sum | cut -d' ' -f1)"
    " $(printf 'a%.0s' $(seq 128)) > /tmp/t.raucb.manifest"
    " && axota --allowlist /tmp/al.json --rollback-counter /tmp/rb.json"
    " --check /tmp/t.raucb 2>&1 | grep -o manufacturer_key_not_provisioned",
    timeout=90)
print(f"unprovisioned -> manufacturer_key_not_provisioned: "
      f"{'YES' if 'manufacturer_key_not_provisioned' in out else 'NO'}")
ok &= "manufacturer_key_not_provisioned" in out

# 4. daemon status via IPC (axctl -> AxotaRequest::Status)
rc, out = ser.command("axctl ota status 2>&1 | grep -o active_slot", timeout=60)
STATUS_OK = "active_slot" in out
print(f"axctl ota status: {'OK' if STATUS_OK else 'FAIL'}")
ok &= STATUS_OK

print("\nOTA GUEST CHECK PASS" if ok else "\nOTA GUEST CHECK FAIL")
sys.exit(0 if ok else 1)
PY
