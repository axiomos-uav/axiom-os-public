#!/usr/bin/env bash
# Low-load Scarthgap build of axiom-image-cm4-p1 (FIT + dm-verity WIC).
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
YOCTO="$ROOT/yocto"
BUILD="$YOCTO/build-cm4"
HOST_TOOLS="${AXIOM_HOST_TOOLS:-$HOME/.local/axiom-host}"
THREADS="${AXIOM_BB_THREADS:-2}"
P1_MARKER="# BEGIN axiom-os cm4-p1"
P1_END="# END axiom-os cm4-p1"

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

CONF="$BUILD/conf/local.conf"
if ! grep -qF "$P1_MARKER" "$CONF" 2>/dev/null; then
  cat >> "$CONF" <<EOF

$P1_MARKER
require conf/machine/axiom-cm4-p1.inc
$P1_END
EOF
  echo "Installed P1 include into $CONF"
fi

"$ROOT/scripts/stage-trust-services.sh"

set +u
# shellcheck disable=SC1091
source "$YOCTO/poky/oe-init-build-env" "$BUILD"
set -u

export BB_NUMBER_THREADS="$THREADS"
export PARALLEL_MAKE="-j ${THREADS}"

LOG="$BUILD/bitbake-axiom-image-cm4-p1.log"
echo "bitbake axiom-image-cm4-p1 MACHINE=raspberrypi4-64 (threads=$THREADS). Log: $LOG"
nice -n 10 bitbake axiom-image-cm4-p1 2>&1 | tee -a "$LOG"
