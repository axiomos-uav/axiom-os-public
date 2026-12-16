#!/usr/bin/env bash
# SEC-002: corrupt FIT signature on boot vfat; require explicit U-Boot FIT verify/auth failure.
# Exit 0 = unsigned FIT blocked with verify/auth failure in serial (GREEN). Exit 1 = reached Linux login (RED).
# Exit 2 = missing WIC / boot partition / FIT artifact (RED slice 1 — no FIT yet).
# Exit 3 = unclear boot outcome (not login; no verify/halt match).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
DEPLOY="$BUILD/tmp/deploy/images/qemuarm64"
NATIVE_QEMU_BIN="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/bin"
NATIVE_QEMU_DATA="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/share/qemu"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
TIMEOUT_SEC="${SEC002_TIMEOUT:-90}"
WORKDIR="${TMPDIR:-/tmp}/axiom-sec002-$$"

cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

export PATH="${HOST_TOOLS}/bin:${PATH}"
if [[ -d "$HOST_TOOLS/debroot/usr/bin" ]]; then
  export PATH="$HOST_TOOLS/debroot/usr/bin:$PATH"
fi
if [[ -x "$YOCTO/.venv/bin/python" ]]; then
  export PATH="$YOCTO/.venv/bin:$PATH"
fi
if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  export PATH="$NATIVE_QEMU_BIN:$PATH"
  [[ -d "$NATIVE_QEMU_DATA" ]] && export QEMU_DATADIR="$NATIVE_QEMU_DATA"
fi

if [[ ! -d "$DEPLOY" ]]; then
  echo "SEC-002: no deploy dir $DEPLOY — build axiom-image-qemu first" >&2
  exit 2
fi

IMAGE=""
for cand in \
  "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" \
  "$DEPLOY/axiom-image-qemu-qemuarm64.wic"; do
  if [[ -e "$cand" ]]; then
    IMAGE=$(readlink -f "$cand")
    break
  fi
done
if [[ -z "$IMAGE" ]]; then
  echo "SEC-002: no .wic under $DEPLOY" >&2
  exit 2
fi

mkdir -p "$WORKDIR"
TAMPERED="$WORKDIR/tampered.wic"
cp -L "$IMAGE" "$TAMPERED"

BOOT_PART="$WORKDIR/boot.vfat"
set +e
BOOT_GPT=$(python3 - "$TAMPERED" <<'PY' 2>&1
import struct, sys
path = sys.argv[1]
with open(path, "rb") as f:
    f.seek(0x200)
    hdr = f.read(92)
    if hdr[0:8] != b"EFI PART":
        print("SEC-002: not GPT", file=sys.stderr)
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
print("SEC-002: GPT partition boot not found", file=sys.stderr)
sys.exit(2)
PY
)
GPT_RC=$?
set -e
if [[ $GPT_RC -ne 0 ]]; then
  echo "SEC-002: missing boot GPT partition or invalid WIC" >&2
  [[ -n "$BOOT_GPT" ]] && echo "$BOOT_GPT" >&2
  exit 2
fi
read -r BOOT_FIRST BOOT_COUNT <<< "$BOOT_GPT"

dd if="$TAMPERED" of="$BOOT_PART" bs=512 skip="$BOOT_FIRST" count="$BOOT_COUNT" status=none

FIT_NAME=""
for cand in fitImage image.fit; do
  if MTOOLS_SKIP_CHECK=1 mdir -i "$BOOT_PART" "::${cand}" >/dev/null 2>&1; then
    FIT_NAME="$cand"
    break
  fi
done
if [[ -z "$FIT_NAME" ]]; then
  while IFS= read -r line; do
    base="${line##*/}"
    case "$base" in
      *.itb)
        FIT_NAME="$base"
        break
        ;;
    esac
  done < <(MTOOLS_SKIP_CHECK=1 mdir -i "$BOOT_PART" :: 2>/dev/null | awk '/^[[:space:]]/ && !/bytes free/ && !/file\(s\)/ && !/Directory/ {print $NF}')
fi

if [[ -z "$FIT_NAME" ]]; then
  echo "SEC-002 RED (slice 1): no FIT on boot vfat (fitImage / *.itb / image.fit)" >&2
  echo "SEC-002: boot partition has kernel Image only — enable U-Boot+FIT in slice 2" >&2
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
if not data:
    sys.exit("SEC-002: empty FIT")
# Flip one payload byte near tail so U-Boot still parses FIT and reaches hash verify.
off = max(0, len(data) - 4096)
orig = data[off]
data[off] ^= 0xFF
print(f"SEC-002: flipped FIT payload byte at offset {off} ({orig:#x}->{data[off]:#x})")
with open(path, "wb") as f:
    f.write(data)
PY

MTOOLS_SKIP_CHECK=1 mcopy -i "$BOOT_PART" -o "$FIT_LOCAL" "::${FIT_NAME}"
dd if="$BOOT_PART" of="$TAMPERED" bs=512 seek="$BOOT_FIRST" conv=notrunc status=none

LOG="$WORKDIR/serial.log"
echo "SEC-002: booting WIC with corrupted FIT $FIT_NAME (timeout ${TIMEOUT_SEC}s)…"

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD" >/dev/null
set -u
if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  export PATH="$NATIVE_QEMU_BIN:$PATH"
fi

for need in u-boot.bin fitImage; do
  if [[ ! -e "$DEPLOY/$need" ]]; then
    echo "SEC-002: missing $DEPLOY/$need" >&2
    exit 2
  fi
done

BOOT_ARGS=(qemuarm64 nographic slirp wic)

set +e
timeout --signal=KILL "${TIMEOUT_SEC}" \
  env ROOTFS="$TAMPERED" \
  runqemu "${BOOT_ARGS[@]}" \
  >"$LOG" 2>&1
RC=$?
set -e

if grep -qiE 'login:|Poky \(Yocto' "$LOG"; then
  echo "SEC-002 FAIL: unsigned FIT still reached login (FIT verify not enforcing)" >&2
  echo "--- serial (tail) ---" >&2
  tail -n 30 "$LOG" >&2
  exit 1
fi

if grep -qiE 'fit.*verif|Bad Data Hash|Failed to validate|rsa.*fail|verify failed|bad signature|Authentication failed' "$LOG"; then
  echo "SEC-002 PASS: unsigned FIT blocked (verify/halt in serial)"
  exit 0
fi

if [[ $RC -eq 124 ]] || [[ $RC -eq 137 ]]; then
  echo "SEC-002 UNCLEAR: no login within ${TIMEOUT_SEC}s but no FIT verify/auth match" >&2
  tail -n 40 "$LOG" >&2
  exit 3
fi

echo "SEC-002 UNCLEAR: boot outcome indeterminate rc=$RC (no login, no FIT verify match)" >&2
tail -n 40 "$LOG" >&2
exit 3
