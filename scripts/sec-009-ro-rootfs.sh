#!/usr/bin/env bash
# SEC-009: RO rootfs write must fail (guest checklist + host reminder)
set -euo pipefail
if [[ -f /etc/axiom-uav.env ]] || [[ -x /usr/bin/axkey && -d /data/axiom ]]; then
  if touch /bin/.sec009 2>/dev/null; then
    rm -f /bin/.sec009
    echo "SEC-009 FAIL: /bin writable" >&2
    exit 1
  fi
  echo "SEC-009 PASS (guest root RO)"
  exit 0
fi
cat <<'EOF'
SEC-009 host reminder — run inside QEMU/CM4 guest after remount-mask:

  touch /bin/x && echo FAIL || echo 'SEC-009 PASS'

Or: ./scripts/guest-smoke.sh  (inside guest)
EOF
exit 0
