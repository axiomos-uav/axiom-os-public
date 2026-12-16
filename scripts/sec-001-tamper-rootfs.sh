#!/usr/bin/env bash
# SEC-001: tamper one byte of rootfs; require explicit dm-verity/panic/I-O failure.
# Exit 0 = property enforced with verity/panic/I-O evidence (GREEN). Exit 1 = still boots (RED / fail).
# Exit 3 = unclear boot outcome (not login; no verity/panic/I-O match).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
DEPLOY="$BUILD/tmp/deploy/images/qemuarm64"
NATIVE_QEMU_BIN="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/bin"
NATIVE_QEMU_DATA="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/share/qemu"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
TIMEOUT_SEC="${SEC001_TIMEOUT:-90}"
WORKDIR="${TMPDIR:-/tmp}/axiom-sec001-$$"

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
  echo "SEC-001: no deploy dir $DEPLOY — build axiom-image-qemu first" >&2
  exit 2
fi

# Prefer WIC (verity layout); fall back to ext4 (pre-P1)
IMAGE=""
FSTYPE=""
if [[ -e "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" ]]; then
  IMAGE="$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic"
  FSTYPE=wic
elif [[ -e "$DEPLOY/axiom-image-qemu-qemuarm64.wic" ]]; then
  IMAGE="$DEPLOY/axiom-image-qemu-qemuarm64.wic"
  FSTYPE=wic
elif [[ -e "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.ext4" ]]; then
  IMAGE="$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.ext4"
  FSTYPE=ext4
else
  echo "SEC-001: no wic/ext4 image under $DEPLOY" >&2
  exit 2
fi

mkdir -p "$WORKDIR"
TAMPERED="$WORKDIR/tampered.$FSTYPE"
cp -L "$IMAGE" "$TAMPERED"

SIZE=$(stat -c%s "$TAMPERED")
if [[ "$FSTYPE" == "wic" ]]; then
  # Flip one byte inside GPT partition named rootfsA (verity data region)
  OFFSET=$(python3 - "$TAMPERED" <<'PY'
import struct, sys
path = sys.argv[1]
with open(path, "rb") as f:
    f.seek(0x200)
    hdr = f.read(92)
    if hdr[0:8] != b"EFI PART":
        sys.exit("SEC-001: not GPT")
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
        name = e[56:128].decode("utf-16-le").rstrip("\0")
        if name == "rootfsA":
            # Corrupt squashfs superblock (first data byte) — always read at mount
            print(first * 512)
            sys.exit(0)
sys.exit("SEC-001: GPT partition rootfsA not found")
PY
)
else
  OFFSET=$((SIZE / 2))
fi
if (( OFFSET >= SIZE )); then
  OFFSET=$((SIZE / 2))
fi

python3 - "$TAMPERED" "$OFFSET" <<'PY'
import sys
path, off = sys.argv[1], int(sys.argv[2])
with open(path, "r+b") as f:
    f.seek(off)
    b = f.read(1)
    if not b:
        sys.exit("SEC-001: empty read at offset")
    f.seek(off)
    f.write(bytes([b[0] ^ 0xFF]))
print(f"SEC-001: flipped byte at offset {off} (was {b.hex()})")
PY

LOG="$WORKDIR/serial.log"
echo "SEC-001: booting tampered $FSTYPE (timeout ${TIMEOUT_SEC}s)…"

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD" >/dev/null
set -u
if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  export PATH="$NATIVE_QEMU_BIN:$PATH"
fi

BOOT_ARGS=(qemuarm64 nographic slirp "$FSTYPE")
PASS_RE='data block [0-9]+ is corrupted|Kernel panic - not syncing|I/O error|Hash does not match|verification failed|Buffer I/O error'

# runqemu: ROOTFS env overrides deploy image; we already copied+tampered
set +e
timeout --signal=KILL "${TIMEOUT_SEC}" \
  env ROOTFS="$TAMPERED" \
  runqemu "${BOOT_ARGS[@]}" \
  >"$LOG" 2>&1
RC=$?
set -e

if grep -qiE 'login:|Poky \(Yocto' "$LOG"; then
  echo "SEC-001 FAIL: tampered rootfs still reached login (verity not enforcing)" >&2
  echo "--- serial (tail) ---" >&2
  tail -n 30 "$LOG" >&2
  exit 1
fi

if grep -qiE "$PASS_RE" "$LOG"; then
  echo "SEC-001 PASS: tamper blocked (panic/verity/I-O in serial)"
  exit 0
fi

if [[ $RC -eq 124 ]] || [[ $RC -eq 137 ]]; then
  echo "SEC-001 UNCLEAR: no login within ${TIMEOUT_SEC}s but no verity/panic/I-O match" >&2
  tail -n 40 "$LOG" >&2
  exit 3
fi

echo "SEC-001 UNCLEAR: boot outcome indeterminate rc=$RC (no login, no verity/panic/I-O match)" >&2
tail -n 40 "$LOG" >&2
exit 3
