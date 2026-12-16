#!/usr/bin/env bash
# SEC-001 for axiom-image-cm4-p1 WIC: flip one byte in rootfsA verity slot.
# Without board: exit 4 after proving rootfsA exists and was tampered.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="${AXIOM_CM4_DEPLOY:-$ROOT/yocto/build-cm4/tmp/deploy/images/raspberrypi4-64}"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
WORKDIR="${TMPDIR:-/tmp}/axiom-sec001-cm4-$$"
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
  echo "SEC-001-CM4: no WIC — build axiom-image-cm4-p1 first" >&2
  exit 2
fi

mkdir -p "$WORKDIR"
TAMPERED="$WORKDIR/tampered.wic"
cp -L "$WIC" "$TAMPERED"

ROOT_GPT=$(python3 - "$TAMPERED" <<'PY'
import struct, sys
path = sys.argv[1]
with open(path, "rb") as f:
    f.seek(0x200)
    hdr = f.read(92)
    if hdr[0:8] != b"EFI PART":
        print("SEC-001-CM4: not GPT", file=sys.stderr)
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
        if name == "rootfsA":
            print(first, last - first + 1)
            sys.exit(0)
print("SEC-001-CM4: GPT partition rootfsA not found", file=sys.stderr)
sys.exit(2)
PY
)
read -r ROOT_FIRST ROOT_COUNT <<< "$ROOT_GPT"
# Flip a byte in the data region (skip first 4KiB header-ish; mid-slot)
OFF_BYTES=$(( ROOT_FIRST * 512 + 1048576 ))
python3 - "$TAMPERED" "$OFF_BYTES" <<'PY'
import sys
path, off = sys.argv[1], int(sys.argv[2])
with open(path, "r+b") as f:
    f.seek(off)
    b = f.read(1)
    if not b:
        sys.exit("SEC-001-CM4: seek past EOF")
    f.seek(off)
    f.write(bytes([b[0] ^ 0xFF]))
print(f"SEC-001-CM4: flipped rootfsA byte at file offset {off}")
PY

if [[ "${AXIOM_CM4_DEVICE_BOOT:-0}" != "1" ]]; then
  echo "SEC-001-CM4 ARTIFACT-OK: rootfsA tampered → $TAMPERED"
  echo "SEC-001-CM4: DEVICE PASS deferred (board flash + serial)"
  exit 4
fi

LOG="${AXIOM_CM4_SERIAL_LOG:-}"
if [[ -z "$LOG" || ! -f "$LOG" ]]; then
  echo "SEC-001-CM4: need AXIOM_CM4_SERIAL_LOG for DEVICE mode" >&2
  exit 2
fi
if grep -qiE 'login:' "$LOG"; then
  echo "SEC-001-CM4 FAIL: login after rootfs tamper" >&2
  exit 1
fi
if grep -qiE 'verity|I/O error|panic|dm-verity' "$LOG"; then
  echo "SEC-001-CM4 PASS: tampered rootfs blocked on device"
  exit 0
fi
echo "SEC-001-CM4 UNCLEAR" >&2
exit 3
