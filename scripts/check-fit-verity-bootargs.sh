#!/usr/bin/env bash
# Exit 0 if deploy fitImage ITS/list shows verity bootargs; else 1.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="$ROOT/yocto/build-qemu/tmp/deploy/images/qemuarm64"
FIT="$DEPLOY/fitImage"
DUMP="$ROOT/yocto/build-qemu/tmp/work/x86_64-linux/u-boot-tools-native/2024.01/build/tools/dumpimage"

[[ -e "$FIT" ]] || { echo "missing $FIT"; exit 2; }

if [[ ! -x "$DUMP" ]]; then
  DUMP=$(find "$ROOT/yocto/build-qemu/tmp/work/x86_64-linux/u-boot-tools-native" -type f -name dumpimage 2>/dev/null | head -1)
fi

[[ -x "$DUMP" ]] || { echo "dumpimage not found"; exit 2; }

OUT=$("$DUMP" -l "$FIT" 2>&1 || true)

# Also strings-scan FIT for dm-mod / dm-verity markers.
if echo "$OUT" | grep -qi bootargs && strings "$FIT" | grep -q 'dm-verity.panic_on_corruption'; then
  echo "check-fit-verity-bootargs: PASS"
  exit 0
fi

if strings "$FIT" | grep -q 'dm-mod.create' && strings "$FIT" | grep -q 'dm-verity.panic_on_corruption'; then
  echo "check-fit-verity-bootargs: PASS (strings)"
  exit 0
fi

echo "check-fit-verity-bootargs: FAIL - no verity bootargs in FIT yet" >&2
exit 1
