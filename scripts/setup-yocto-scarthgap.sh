#!/usr/bin/env bash
# Bootstrap Scarthgap + meta-axiom for QEMU (idempotent).
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
MARKER="# BEGIN axiom-os scarthgap qemu"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"

# Optional user-local tools extracted without sudo (diffstat/chrpath/makeinfo)
if [[ -d "$HOST_TOOLS/debroot/usr/bin" ]]; then
  export PATH="$HOST_TOOLS/debroot/usr/bin:$PATH"
fi
if [[ -d "$HOST_TOOLS/debroot/usr/lib/python3/dist-packages" ]]; then
  export PYTHONPATH="$HOST_TOOLS/debroot/usr/lib/python3/dist-packages${PYTHONPATH:+:$PYTHONPATH}"
fi
# Prefer workspace venv (GitPython/jinja2) when present
if [[ -x "$YOCTO/.venv/bin/python" ]]; then
  export PATH="$YOCTO/.venv/bin:$PATH"
  # BitBake still uses /usr/bin/env python3 — put venv first
  hash -r 2>/dev/null || true
fi

mkdir -p "$YOCTO"
cd "$YOCTO"

if [[ ! -d poky ]]; then
  echo "Cloning poky (Scarthgap)…"
  git clone --depth 1 -b scarthgap https://git.yoctoproject.org/poky
fi

# oe-init may reference unset vars; disable nounset around it
set +u
# shellcheck disable=SC1091
source poky/oe-init-build-env "$BUILD"
set -u

add_layer() {
  local layer="$1"
  if ! bitbake-layers show-layers 2>/dev/null | grep -q "$layer"; then
    bitbake-layers add-layer "$layer"
  fi
}

add_layer "$YOCTO/meta-axiom"
add_layer "$YOCTO/meta-axiom-qemu"
add_layer "$YOCTO/meta-axiom-uav"

CONF="$BUILD/conf/local.conf"
if ! grep -qF "$MARKER" "$CONF" 2>/dev/null; then
  cat >> "$CONF" <<EOF

$MARKER
MACHINE ?= "qemuarm64"
DISTRO = "axiom"
AXIOM_VERTICAL = "uav"
AXIOM_KEY_BACKEND = "softkey"
IMAGE_INSTALL:append = " axiom-trust-services axiom-uav-config"
# Cap parallelism — full core count can OOM/crash laptops
# Crash-safe default (16G laptop). Override: AXIOM_BB_THREADS=N on bitbake scripts.
BB_NUMBER_THREADS ?= "2"
PARALLEL_MAKE ?= "-j 2"
# systemd+usrmerge come from DISTRO=axiom; keep explicit for older markers
DISTRO_FEATURES:append = " systemd usrmerge"
DISTRO_FEATURES_BACKFILL_CONSIDERED += " sysvinit"
VIRTUAL-RUNTIME_init_manager = "systemd"
VIRTUAL-RUNTIME_initscripts = ""
# END axiom-os scarthgap qemu
EOF
fi

# Migrate poky → axiom on existing builds
if grep -q 'DISTRO.*poky' "$CONF" 2>/dev/null; then
  sed -i 's/^DISTRO ?= "poky"/DISTRO = "axiom"/; s/^DISTRO = "poky"/DISTRO = "axiom"/' "$CONF"
fi
# Ensure DISTRO=axiom in axiom marker block
if grep -qF "$MARKER" "$CONF" && ! grep -q 'DISTRO = "axiom"' "$CONF"; then
  sed -i '/# BEGIN axiom-os scarthgap qemu/,/# END axiom-os scarthgap qemu/s/^DISTRO.*/DISTRO = "axiom"/' "$CONF"
fi

# Ensure thread caps exist even on older marker blocks
if ! grep -q 'BB_NUMBER_THREADS' "$CONF"; then
  sed -i '/# END axiom-os scarthgap qemu/i BB_NUMBER_THREADS ?= "2"\nPARALLEL_MAKE ?= "-j 2"' "$CONF"
fi
# Ensure systemd+usrmerge switch exists on older marker blocks
if ! grep -q 'usrmerge' "$CONF"; then
  if grep -q 'DISTRO_FEATURES:append = " systemd"' "$CONF"; then
    sed -i 's/DISTRO_FEATURES:append = " systemd"/DISTRO_FEATURES:append = " systemd usrmerge"/' "$CONF"
  else
    sed -i '/# END axiom-os scarthgap qemu/i DISTRO_FEATURES:append = " systemd usrmerge"\nDISTRO_FEATURES_BACKFILL_CONSIDERED += " sysvinit"\nVIRTUAL-RUNTIME_init_manager = "systemd"\nVIRTUAL-RUNTIME_initscripts = ""' "$CONF"
  fi
fi

echo
echo "Build env ready: $BUILD"
echo "  Prefer: $ROOT/scripts/bitbake-qemu-image.sh   # nice + 2 threads (crash-safe for 16G RAM)"
echo "  Faster: AXIOM_BB_THREADS=3 $ROOT/scripts/bitbake-qemu-image.sh  # only if RAM stays free"
echo "  Never:  full -j\$(nproc) on this laptop (OOM)"
echo "Then: $ROOT/scripts/demo-qemu.sh"
