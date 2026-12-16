#!/usr/bin/env bash
# Low-load Scarthgap build of axiom-image-core for CM4 / RPi4-64 (Gate B).
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-cm4"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
# Default 2: faster than j=1, safer than full nproc (OOM on 16G laptop).
THREADS="${AXIOM_BB_THREADS:-2}"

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

if ! command -v veritysetup >/dev/null; then
  echo "veritysetup missing on PATH (need cryptsetup-bin)." >&2
  exit 1
fi

# Lab image must not pull in P1 FIT vars (RPI_USE_U_BOOT / KERNEL_IMAGETYPE=fitImage).
CONF="$BUILD/conf/local.conf"
P1_MARKER="# BEGIN axiom-os cm4-p1"
P1_END="# END axiom-os cm4-p1"
if grep -qF "$P1_MARKER" "$CONF" 2>/dev/null; then
  sed -i "/$P1_MARKER/,/$P1_END/d" "$CONF"
  echo "Removed P1 include from $CONF (lab rpi-sdimg build)"
fi

# Stage aarch64 bins before image package
"$ROOT/scripts/stage-trust-services.sh"

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD"
set -u

export BB_NUMBER_THREADS="$THREADS"
export PARALLEL_MAKE="-j ${THREADS}"

LOG="$BUILD/bitbake-axiom-image-cm4.log"
echo "bitbake axiom-image-cm4 MACHINE=raspberrypi4-64 (threads=$THREADS). Log: $LOG"
nice -n 10 bitbake axiom-image-cm4 2>&1 | tee -a "$LOG"
