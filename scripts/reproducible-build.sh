#!/usr/bin/env bash
# scripts/reproducible-build.sh
# Build axiom-image-prod twice with SOURCE_DATE_EPOCH pinned; compare squashfs.
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-cm4"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"

export PATH="${HOST_TOOLS}/bin:${PATH}"
if [[ -d "$HOST_TOOLS/debroot/usr/bin" ]]; then
  export PATH="$HOST_TOOLS/debroot/usr/bin:$PATH"
fi
if [[ -d "$HOST_TOOLS/debroot/usr/lib/python3/dist-packages" ]]; then
  export PYTHONPATH="$HOST_TOOLS/debroot/usr/lib/python3/dist-packages${PYTHONPATH:+:$PYTHONPATH}"
fi
if [[ -x "$YOCTO/.venv/bin/python" ]]; then
  export PATH="$YOCTO/.venv/bin:$PATH"
fi

if [[ ! -d "$YOCTO/poky" || ! -d "$YOCTO/meta-raspberrypi" || ! -d "$BUILD" ]]; then
  echo "Run $ROOT/scripts/setup-yocto-cm4.sh first" >&2
  exit 1
fi

for tool in chrpath diffstat; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "REPRODUCIBLE BUILD BLOCK: host tool '$tool' not found in PATH" >&2
    echo "Install it (e.g. apt-get install $tool) or add it to PATH, then rerun." >&2
    exit 1
  }
done

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1796822400}"
export MACHINE=raspberrypi4-64

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD"
set -u

# Yocto's image timestamp (DATETIME) is not pinned by SOURCE_DATE_EPOCH, so each
# rebuild publishes a new rootfs-<timestamp>.squashfs. Hash the stable deploy
# symlink instead of a glob, which would match every retained build artifact.
DEPLOY="$BUILD/tmp/deploy/images/raspberrypi4-64"
SQUASHFS_LINK="$DEPLOY/axiom-image-prod-raspberrypi4-64.rootfs.squashfs"

squashfs_hash() {
  if [[ ! -e "$SQUASHFS_LINK" ]]; then
    echo "REPRODUCIBLE BUILD BLOCK: missing $SQUASHFS_LINK" >&2
    exit 1
  fi
  sha256sum "$SQUASHFS_LINK" | awk '{print $1}'
}

MACHINE=raspberrypi4-64 bitbake -c cleansstate axiom-image-prod
MACHINE=raspberrypi4-64 bitbake axiom-image-prod
HASH1=$(squashfs_hash)
echo "REPRODUCIBLE BUILD: first squashfs hash $HASH1"
MACHINE=raspberrypi4-64 bitbake -c cleansstate axiom-image-prod
MACHINE=raspberrypi4-64 bitbake axiom-image-prod
HASH2=$(squashfs_hash)
echo "REPRODUCIBLE BUILD: second squashfs hash $HASH2"
if [[ "$HASH1" == "$HASH2" ]]; then
  echo "REPRODUCIBLE BUILD PASS: squashfs hash $HASH1 identical across rebuilds"
elif [[ "${AXIOM_REPRO_ALLOW_DELTA:-0}" == "1" ]]; then
  echo "REPRODUCIBLE BUILD DELTA: $HASH1 vs $HASH2 (allowed by AXIOM_REPRO_ALLOW_DELTA=1)"
else
  echo "REPRODUCIBLE BUILD FAIL: $HASH1 vs $HASH2 — rebuilds are not reproducible" >&2
  echo "Re-run with AXIOM_REPRO_ALLOW_DELTA=1 to record a known delta without failing." >&2
  exit 1
fi
