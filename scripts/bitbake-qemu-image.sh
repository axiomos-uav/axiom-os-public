#!/usr/bin/env bash
# Low-load Scarthgap build of axiom-image-qemu (resume-safe via sstate).
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-qemu"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
# Default 2: faster than j=1, safer than full nproc (OOM on 16G laptop).
THREADS="${AXIOM_BB_THREADS:-2}"

# Host veritysetup (P1) + optional debroot tools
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

if [[ ! -d "$YOCTO/poky" || ! -d "$BUILD" ]]; then
  echo "Run $ROOT/scripts/setup-yocto-scarthgap.sh first" >&2
  exit 1
fi

if ! command -v veritysetup >/dev/null; then
  echo "veritysetup missing on PATH (need cryptsetup-bin)." >&2
  echo "  sudo apt-get install -y cryptsetup-bin" >&2
  echo "  or: place veritysetup in ${HOST_TOOLS}/bin" >&2
  exit 1
fi

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD"
set -u

export BB_NUMBER_THREADS="$THREADS"
export PARALLEL_MAKE="-j ${THREADS}"

LOG="$BUILD/bitbake-axiom-image-qemu.log"
echo "bitbake axiom-image-qemu (threads=$THREADS, nice=10). Log: $LOG"
nice -n 10 bitbake axiom-image-qemu 2>&1 | tee -a "$LOG"
