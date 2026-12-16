#!/usr/bin/env bash
# Guest-side smoke for axiom-image-qemu (run INSIDE the VM after login).
# Host-side: prints the checklist when invoked outside the guest.
set -euo pipefail

inside_guest() {
  [[ -f /etc/axiom/axiom-uav.env ]] || [[ -f /etc/axiom-uav.env ]] || [[ -x /usr/bin/axkey ]]
}

if ! inside_guest; then
  cat <<'EOF'
Guest smoke (after ./scripts/demo-qemu.sh boots and you log in):

  # Binaries present?
  ls -l /usr/bin/axkey /usr/bin/axld /usr/bin/axsign /usr/bin/axota /usr/bin/axiom-demo

  # systemd units
  systemctl is-active axkey axld axsign axota

  # /data rw; root RO (SEC-009 lite)
  touch /data/.axiom-smoke && rm /data/.axiom-smoke
  touch /bin/x && echo 'SEC-009 FAIL: root writable' || echo 'SEC-009 lite OK (root RO)'

  # Fail-closed demo
  axiom-demo

  # Expect: unsigned drop / signed accept / replay drop / rogue OTA reject
EOF
  exit 0
fi

echo "== binaries =="
ls -l /usr/bin/axkey /usr/bin/axld /usr/bin/axsign /usr/bin/axota /usr/bin/axiom-demo

if command -v systemctl >/dev/null; then
  echo "== units =="
  systemctl is-active axkey axld axsign axota
else
  echo "== init =="
  echo "no systemctl — units not auto-started; use axiom-demo"
fi

echo "== /data =="
touch /data/.axiom-smoke
rm -f /data/.axiom-smoke
echo "/data writable OK"

echo "== SEC-009 lite (RO root) =="
if touch /bin/x 2>/dev/null; then
  rm -f /bin/x
  echo "SEC-009 FAIL: root is writable"
  exit 1
fi
echo "root RO OK"

if command -v axiom-demo >/dev/null; then
  echo "== axiom-demo =="
  axiom-demo
else
  echo "axiom-demo missing"
  exit 1
fi

echo "Guest smoke OK"
