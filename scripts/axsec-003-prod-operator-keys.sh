#!/usr/bin/env bash
# AXIOM-SEC-003: prod axsign must use the operator allowlist, never the
# device identity key (static prod-drop-in check).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC003_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"

scan() {
  local prod="$1" fail=0 conf exec_line
  conf="$prod/axsign.conf"
  if [[ ! -f "$conf" ]]; then
    echo "AXSEC-003 FAIL: missing $conf" >&2
    return 1
  fi
  exec_line="$(grep -E '^[[:space:]]*ExecStart=' "$conf" | tail -n 1 || true)"
  if ! printf '%s\n' "$exec_line" | grep -qE -- '--operator-keys[[:space:]]+[^[:space:]]+'; then
    echo "AXSEC-003 FAIL: prod axsign must provision --operator-keys" >&2
    fail=1
  fi
  if printf '%s\n' "$exec_line" | grep -qE -- '--allow-device-key-commands'; then
    echo "AXSEC-003 FAIL: --allow-device-key-commands is lab-only" >&2
    fail=1
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/prod" "$tmp/no-keys" "$tmp/lab-flag"
  cp -a "$PROD/." "$tmp/prod/"
  cp -a "$PROD/." "$tmp/no-keys/"
  cp -a "$PROD/." "$tmp/lab-flag/"
  # Negative 1: the pre-fix drop-in (device-key authority, no allowlist).
  sed -i -E 's| --operator-keys [^ ]+||; s| --operator-nonces [^ ]+||' "$tmp/no-keys/axsign.conf"
  # Negative 2: a lab flag leaked into production.
  sed -i 's|--operator-keys|--allow-device-key-commands --operator-keys|' "$tmp/lab-flag/axsign.conf"

  if ! scan "$tmp/prod" >/dev/null 2>&1; then
    echo "AXSEC-003 self-test FAIL: pristine prod drop-in was rejected" >&2
    exit 1
  fi
  if scan "$tmp/no-keys" >/dev/null 2>&1; then
    echo "AXSEC-003 self-test FAIL: missing --operator-keys still passes" >&2
    exit 1
  fi
  if scan "$tmp/lab-flag" >/dev/null 2>&1; then
    echo "AXSEC-003 self-test FAIL: lab device-key flag still passes" >&2
    exit 1
  fi
  echo "AXSEC-003 self-test PASS"
  exit 0
fi

if scan "$PROD"; then
  echo "AXSEC-003 PASS (prod command authority is the operator allowlist)"
fi
