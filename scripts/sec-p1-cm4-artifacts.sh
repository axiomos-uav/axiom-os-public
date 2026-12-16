#!/usr/bin/env bash
# Offline P1 checks for axiom-image-cm4-p1 (no board). Exit 0 = BUILD-GREEN.
# Exit 2 = missing artifacts. Exit 1 = property missing in artifacts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="${AXIOM_CM4_DEPLOY:-$ROOT/yocto/build-cm4/tmp/deploy/images/raspberrypi4-64}"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
export PATH="${HOST_TOOLS}/bin:${PATH}"

if [[ ! -d "$DEPLOY" ]]; then
  echo "P1-CM4 BUILD: no deploy dir $DEPLOY — run ./scripts/bitbake-cm4-p1-image.sh" >&2
  exit 2
fi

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
  echo "P1-CM4 BUILD: no axiom-image-cm4-p1 *.wic under $DEPLOY" >&2
  exit 2
fi

FIT=""
for cand in "$DEPLOY/fitImage" "$DEPLOY/fitImage-"*; do
  if [[ -e "$cand" && -f "$cand" ]]; then
    FIT=$(readlink -f "$cand")
    break
  fi
done
if [[ -z "$FIT" ]]; then
  echo "P1-CM4 BUILD: no fitImage under $DEPLOY" >&2
  exit 2
fi

ENVF=""
for cand in "$DEPLOY"/axiom-image-cm4-p1*.verity.env; do
  if [[ -f "$cand" ]]; then
    ENVF="$cand"
    break
  fi
done
if [[ -z "$ENVF" ]]; then
  echo "P1-CM4 BUILD: no .verity.env under $DEPLOY" >&2
  exit 2
fi

fail=0
if ! grep -q 'DATA_DEV=/dev/mmcblk0p2' "$ENVF"; then
  echo "P1-CM4 BUILD FAIL: verity.env DATA_DEV not mmcblk0p2" >&2
  grep DATA_DEV "$ENVF" >&2 || true
  fail=1
fi

FIT_BYTES=$(stat -L -c%s "$FIT")
if [[ "$FIT_BYTES" -gt $((64 * 1024 * 1024)) ]]; then
  echo "P1-CM4 BUILD FAIL: fitImage too large (${FIT_BYTES} bytes) — expected minimal FIT" >&2
  fail=1
fi

if ! strings "$FIT" | grep -q 'dm-mod.create'; then
  echo "P1-CM4 BUILD FAIL: fitImage missing dm-mod.create bootargs" >&2
  fail=1
fi
if ! strings "$FIT" | grep -q 'mmcblk0p2'; then
  echo "P1-CM4 BUILD FAIL: fitImage missing mmcblk0p2" >&2
  fail=1
fi
if ! strings "$FIT" | grep -q 'dm-verity.panic_on_corruption'; then
  echo "P1-CM4 BUILD FAIL: fitImage missing panic_on_corruption" >&2
  fail=1
fi

# GPT named partitions
GPT_OUT=$(python3 - "$WIC" <<'PY'
import struct, sys
path = sys.argv[1]
with open(path, "rb") as f:
    f.seek(0x200)
    hdr = f.read(92)
    if hdr[0:8] != b"EFI PART":
        print("not-gpt")
        sys.exit(0)
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    pentry_size = struct.unpack_from("<I", hdr, 84)[0]
    f.seek(part_lba * 512)
    names = []
    for _ in range(128):
        e = f.read(pentry_size)
        if len(e) < pentry_size:
            break
        if e[0:16] == b"\x00" * 16:
            continue
        name = e[56:128].decode("utf-16-le").rstrip("\0")
        if name:
            names.append(name)
    print(",".join(names))
PY
)
if [[ "$GPT_OUT" == "not-gpt" ]]; then
  echo "P1-CM4 BUILD FAIL: WIC is not GPT" >&2
  fail=1
elif [[ "$GPT_OUT" != *rootfsA* ]]; then
  echo "P1-CM4 BUILD FAIL: GPT missing rootfsA (got: $GPT_OUT)" >&2
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi

echo "P1-CM4 BUILD-GREEN: WIC=$(basename "$WIC") FIT=$(basename "$FIT") GPT=[$GPT_OUT]"
echo "P1-CM4: metal SEC-001/002 still required on board (no DEVICE PASS claimed)"
exit 0
