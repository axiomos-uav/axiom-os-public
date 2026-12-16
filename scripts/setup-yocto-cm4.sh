#!/usr/bin/env bash
# Bootstrap Scarthgap + meta-raspberrypi for CM4 / RPi4-64 (Gate B). Idempotent.
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-cm4"
MARKER="# BEGIN axiom-os scarthgap cm4"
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
  hash -r 2>/dev/null || true
fi

if ! command -v veritysetup >/dev/null; then
  echo "veritysetup missing. Install cryptsetup-bin or place binary in ${HOST_TOOLS}/bin" >&2
  exit 1
fi

mkdir -p "$YOCTO"
cd "$YOCTO"

if [[ ! -d poky ]]; then
  echo "Cloning poky (Scarthgap)…"
  git clone --depth 1 -b scarthgap https://git.yoctoproject.org/poky
fi

if [[ ! -d meta-openembedded ]]; then
  echo "Cloning meta-openembedded (Scarthgap)…"
  git clone --depth 1 -b scarthgap https://git.openembedded.org/meta-openembedded
fi

if [[ ! -d meta-raspberrypi ]]; then
  echo "Cloning meta-raspberrypi (Scarthgap)…"
  git clone --depth 1 -b scarthgap https://git.yoctoproject.org/meta-raspberrypi
fi

set +u
# shellcheck disable=SC1091
source poky/oe-init-build-env "$BUILD"
set -u

add_layer() {
  local layer="$1"
  if ! bitbake-layers show-layers 2>/dev/null | grep -qF "$layer"; then
    bitbake-layers add-layer "$layer"
  fi
}

# Order matters for LAYERDEPENDS
add_layer "$YOCTO/meta-openembedded/meta-oe"
add_layer "$YOCTO/meta-openembedded/meta-python"
add_layer "$YOCTO/meta-openembedded/meta-networking"
add_layer "$YOCTO/meta-raspberrypi"
add_layer "$YOCTO/meta-axiom"
add_layer "$YOCTO/meta-axiom-uav"
add_layer "$YOCTO/meta-axiom-rpi"

CONF="$BUILD/conf/local.conf"
if ! grep -qF "$MARKER" "$CONF" 2>/dev/null; then
  cat >> "$CONF" <<EOF

$MARKER
MACHINE = "raspberrypi4-64"
DISTRO = "axiom"
AXIOM_VERTICAL = "uav"
AXIOM_KEY_BACKEND = "softkey"
AXIOM_ALLOW_SOFTKEY = "1"
IMAGE_INSTALL:append = " axiom-trust-services axiom-uav-config"
# Crash-safe default (16G laptop). Override: AXIOM_BB_THREADS=N on bitbake scripts.
BB_NUMBER_THREADS ?= "2"
PARALLEL_MAKE ?= "-j 2"
DISTRO_FEATURES:append = " systemd usrmerge"
DISTRO_FEATURES_BACKFILL_CONSIDERED += " sysvinit"
VIRTUAL-RUNTIME_init_manager = "systemd"
VIRTUAL-RUNTIME_initscripts = ""
# Lab CM4: softkey OK. Prod flash: bitbake axiom-image-prod + TPM (Gate C).
# RPi WiFi firmware (meta-raspberrypi linux-firmware-rpidistro)
LICENSE_FLAGS_ACCEPTED = "synaptics-killswitch"
# END axiom-os scarthgap cm4
EOF
fi

# Migrate poky → axiom on existing builds
if grep -q 'DISTRO.*poky' "$CONF" 2>/dev/null; then
  sed -i 's/^DISTRO ?= "poky"/DISTRO = "axiom"/; s/^DISTRO = "poky"/DISTRO = "axiom"/' "$CONF"
fi
if grep -qF "$MARKER" "$CONF" && ! grep -q 'DISTRO = "axiom"' "$CONF"; then
  sed -i '/# BEGIN axiom-os scarthgap cm4/,/# END axiom-os scarthgap cm4/s/^DISTRO.*/DISTRO = "axiom"/' "$CONF"
fi

echo "CM4 build env ready: $BUILD"
echo "Next: $ROOT/scripts/bitbake-cm4-image.sh"
echo "Offline P1 checks: $ROOT/scripts/sec-p1-cm4-artifacts.sh"
