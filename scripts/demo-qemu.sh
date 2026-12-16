#!/usr/bin/env bash
# Boot axiom-image-qemu via Scarthgap runqemu (WIC + U-Boot + signed FIT).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
DEPLOY="$BUILD/tmp/deploy/images/qemuarm64"
NATIVE_QEMU_BIN="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/bin"
NATIVE_QEMU_DATA="$BUILD/tmp/sysroots-components/x86_64/qemu-system-native/usr/share/qemu"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"

export PATH="${HOME}/.cargo/bin:${HOST_TOOLS}/bin:${PATH}"

if [[ -d "$HOST_TOOLS/debroot/usr/bin" ]]; then
  export PATH="$HOST_TOOLS/debroot/usr/bin:$PATH"
fi
if [[ -x "$YOCTO/.venv/bin/python" ]]; then
  export PATH="$YOCTO/.venv/bin:$PATH"
fi

if [[ ! -d "$YOCTO/poky" ]]; then
  echo "poky missing. Run: $ROOT/scripts/setup-yocto-scarthgap.sh" >&2
  exit 1
fi

if [[ ! -d "$BUILD" ]]; then
  echo "build dir missing: $BUILD" >&2
  echo "Run: $ROOT/scripts/setup-yocto-scarthgap.sh && bitbake axiom-image-qemu" >&2
  exit 1
fi

for need in u-boot.bin fitImage; do
  if [[ ! -e "$DEPLOY/$need" ]]; then
    echo "Fail-closed: missing $DEPLOY/$need" >&2
    exit 1
  fi
done

VERITY_ENV=""
for cand in \
  "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.verity.env" \
  "$DEPLOY/axiom-image-qemu-qemuarm64.verity.env"; do
  if [[ -f "$cand" ]]; then
    VERITY_ENV="$cand"
    break
  fi
done

if [[ -z "$VERITY_ENV" ]]; then
  echo "Fail-closed: missing .verity.env under $DEPLOY" >&2
  echo "Rebuild with dm-verity: $ROOT/scripts/bitbake-qemu-image.sh" >&2
  exit 1
fi

# Build sanity only: Task 1 must have emitted verity metadata, but Task 2 stops
# passing host bootparams once U-Boot boots the signed FIT directly.
echo "verity.env: $VERITY_ENV"

if ! command -v qemu-system-aarch64 >/dev/null; then
  if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
    export PATH="$NATIVE_QEMU_BIN:$PATH"
    if [[ -d "$NATIVE_QEMU_DATA" ]]; then
      export QEMU_DATADIR="$NATIVE_QEMU_DATA"
    fi
    echo "Using Yocto native qemu: $NATIVE_QEMU_BIN/qemu-system-aarch64"
  else
    echo "qemu-system-aarch64 not found." >&2
    echo "Install host package: $ROOT/scripts/install-yocto-host-deps.sh" >&2
    echo "Or rebuild so qemu-system-native is present under build-qemu/tmp/sysroots-components." >&2
    exit 1
  fi
fi

# shellcheck disable=SC1091
set +u
source "$YOCTO/poky/oe-init-build-env" "$BUILD"
set -u

if [[ -x "$NATIVE_QEMU_BIN/qemu-system-aarch64" ]]; then
  export PATH="$NATIVE_QEMU_BIN:$PATH"
fi

echo "Starting runqemu wic + U-Boot + signed FIT (nographic). Guest checklist: $ROOT/scripts/guest-smoke.sh"
# Force symlink path — dated qemuboot.conf can make runqemu pick a stale .wic
WIC_IMG=""
for cand in \
  "$DEPLOY/axiom-image-qemu-qemuarm64.rootfs.wic" \
  "$DEPLOY/axiom-image-qemu-qemuarm64.wic"; do
  if [[ -e "$cand" ]]; then
    WIC_IMG=$(readlink -f "$cand")
    break
  fi
done
if [[ -z "$WIC_IMG" ]]; then
  echo "Fail-closed: no .wic under $DEPLOY" >&2
  exit 1
fi
echo "ROOTFS: $WIC_IMG"
exec env ROOTFS="$WIC_IMG" runqemu qemuarm64 nographic slirp wic
