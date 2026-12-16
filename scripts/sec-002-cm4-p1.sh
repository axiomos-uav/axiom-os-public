#!/usr/bin/env bash
# SEC-002 for axiom-image-cm4-p1 WIC: corrupt FIT on boot VFAT.
# Without a board (or raspi QEMU harness), exits 4 after proving FIT is on boot
# and can be tampered — DEVICE PASS only when AXIOM_CM4_DEVICE_BOOT=1 and serial log supplied.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="${AXIOM_CM4_DEPLOY:-$ROOT/yocto/build-cm4/tmp/deploy/images/raspberrypi4-64}"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
WORKDIR="${TMPDIR:-/tmp}/axiom-sec002-cm4-$$"
export PATH="${HOST_TOOLS}/bin:${PATH}"

cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

WIC=""
for cand in \
  "$DEPLOY/axiom-image-cm4-p1-raspberrypi4-64.rootfs.wic" \
  "$DEPLOY/axiom-image-cm4-p1-raspberrypi4-64.wic"; do
  if [[ -e "$cand" ]]; then
    WIC=$(readlink -f "$cand")
    break
  fi
done
if [[ -z "$WIC" ]]; then
  echo "SEC-002-CM4: no WIC — build axiom-image-cm4-p1 first" >&2
  exit 2
fi

mkdir -p "$WORKDIR"
TAMPERED="$WORKDIR/tampered.wic"
cp -L "$WIC" "$TAMPERED"
BOOT_PART="$WORKDIR/boot.vfat"

BOOT_GPT=$(python3 - "$TAMPERED" <<'PY'
import struct, sys
path = sys.argv[1]
with open(path, "rb") as f:
    f.seek(0x200)
    hdr = f.read(92)
    if hdr[0:8] != b"EFI PART":
        print("SEC-002-CM4: not GPT", file=sys.stderr)
        sys.exit(2)
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    pentry_size = struct.unpack_from("<I", hdr, 84)[0]
    f.seek(part_lba * 512)
    for _ in range(128):
        e = f.read(pentry_size)
        if len(e) < pentry_size:
            break
        if e[0:16] == b"\x00" * 16:
            continue
        first = struct.unpack_from("<Q", e, 32)[0]
        last = struct.unpack_from("<Q", e, 40)[0]
        name = e[56:128].decode("utf-16-le").rstrip("\0")
        if name == "boot":
            print(first, last - first + 1)
            sys.exit(0)
print("SEC-002-CM4: GPT partition boot not found", file=sys.stderr)
sys.exit(2)
PY
)
read -r BOOT_FIRST BOOT_COUNT <<< "$BOOT_GPT"
dd if="$TAMPERED" of="$BOOT_PART" bs=512 skip="$BOOT_FIRST" count="$BOOT_COUNT" status=none

FIT_NAME=""
for cand in fitImage FITIMAGE; do
  if MTOOLS_SKIP_CHECK=1 mdir -i "$BOOT_PART" "::${cand}" >/dev/null 2>&1; then
    FIT_NAME="$cand"
    break
  fi
done
if [[ -z "$FIT_NAME" ]]; then
  echo "SEC-002-CM4: no fitImage on boot VFAT" >&2
  MTOOLS_SKIP_CHECK=1 mdir -i "$BOOT_PART" :: >&2 || true
  exit 2
fi

FIT_LOCAL="$WORKDIR/$FIT_NAME"
MTOOLS_SKIP_CHECK=1 mcopy -i "$BOOT_PART" "::${FIT_NAME}" "$FIT_LOCAL"
python3 - "$FIT_LOCAL" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r+b") as f:
    data = bytearray(f.read())
off = max(0, len(data) - 4096)
data[off] ^= 0xFF
with open(path, "wb") as f:
    f.write(data)
print(f"SEC-002-CM4: flipped FIT byte at {off}")
PY
MTOOLS_SKIP_CHECK=1 mcopy -i "$BOOT_PART" -o "$FIT_LOCAL" "::${FIT_NAME}"
dd if="$BOOT_PART" of="$TAMPERED" bs=512 seek="$BOOT_FIRST" conv=notrunc status=none

if [[ "${AXIOM_CM4_DEVICE_BOOT:-0}" != "1" ]]; then
  echo "SEC-002-CM4 ARTIFACT-OK: FIT on boot, tamper applied → $TAMPERED"
  echo "SEC-002-CM4: DEVICE PASS deferred (set AXIOM_CM4_DEVICE_BOOT=1 + flash/serial when board available)"
  exit 4
fi

LOG="${AXIOM_CM4_SERIAL_LOG:-}"
if [[ -z "$LOG" || ! -f "$LOG" ]]; then
  echo "SEC-002-CM4: AXIOM_CM4_DEVICE_BOOT=1 but AXIOM_CM4_SERIAL_LOG missing" >&2
  exit 2
fi
if grep -qiE 'login:' "$LOG"; then
  echo "SEC-002-CM4 FAIL: login after unsigned FIT" >&2
  exit 1
fi
if grep -qiE 'fit.*verif|Bad Data Hash|Failed to validate|bad signature|Authentication failed' "$LOG"; then
  echo "SEC-002-CM4 PASS: unsigned FIT blocked on device"
  exit 0
fi
echo "SEC-002-CM4 UNCLEAR: no login / no FIT reject in serial" >&2
exit 3
