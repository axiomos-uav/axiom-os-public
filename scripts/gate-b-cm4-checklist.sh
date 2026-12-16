#!/usr/bin/env bash
# Gate B — CM4 flash/boot checklist helper (host). Needs meta-raspberrypi + built image.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cat <<EOF
Gate B CM4 bring-up
Plan: see yocto/meta-axiom-rpi and scripts/sec-p1-cm4-artifacts.sh
Layer: $ROOT/yocto/meta-axiom-rpi/

1. Add meta-raspberrypi + meta-axiom-rpi to bblayers.conf
2. MACHINE=raspberrypi4-64 bitbake axiom-image-core
3. Flash WIC/SD per RPi docs
4. On boot: systemctl is-active axkey axld axsign axota
5. Re-run SEC-001/002 adapted to board media; guest-smoke.sh
6. Softkey OK for lab only; prod = axiom-image-prod + TPM (Gate C)

Record the serial log yourself. This tree does not ship a board-flash record.
EOF
