#!/usr/bin/env bash
# AXIOM-SEC-004: production axsign must name a real command ingress, never the
# host-demo tcp-json listener (static prod drop-in check).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC004_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"

scan() {
  local prod="$1" fail=0 conf exec_line
  conf="$prod/axsign.conf"
  if [[ ! -f "$conf" ]]; then
    echo "AXSEC-004 FAIL: missing $conf" >&2
    return 1
  fi
  exec_line="$(grep -E '^[[:space:]]*ExecStart=' "$conf" | tail -n 1 || true)"
  if ! printf '%s\n' "$exec_line" | grep -qE -- '--ingress[[:space:]]+(mavlink-udp|can)([[:space:]]|$)'; then
    echo "AXSEC-004 FAIL: prod axsign must set --ingress mavlink-udp|can" >&2
    fail=1
  fi
  if printf '%s\n' "$exec_line" | grep -qE -- '--ingress[[:space:]]+tcp-json([[:space:]]|$)'; then
    echo "AXSEC-004 FAIL: tcp-json is the host-demo ingress, not a prod ingress" >&2
    fail=1
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/prod" "$tmp/no-ingress" "$tmp/tcp-json"
  cp -a "$PROD/." "$tmp/prod/"
  cp -a "$PROD/." "$tmp/no-ingress/"
  cp -a "$PROD/." "$tmp/tcp-json/"
  # Negative 1: the pre-fix drop-in relying on the tcp-json default.
  sed -i -E 's| --ingress [^ ]+||' "$tmp/no-ingress/axsign.conf"
  # Negative 2: the demo ingress explicitly selected in production.
  sed -i -E 's|--ingress [^ ]+|--ingress tcp-json|' "$tmp/tcp-json/axsign.conf"

  if ! scan "$tmp/prod" >/dev/null 2>&1; then
    echo "AXSEC-004 self-test FAIL: pristine prod drop-in was rejected" >&2
    exit 1
  fi
  if scan "$tmp/no-ingress" >/dev/null 2>&1; then
    echo "AXSEC-004 self-test FAIL: missing --ingress still passes" >&2
    exit 1
  fi
  if scan "$tmp/tcp-json" >/dev/null 2>&1; then
    echo "AXSEC-004 self-test FAIL: tcp-json prod ingress still passes" >&2
    exit 1
  fi
  echo "AXSEC-004 self-test PASS"
  exit 0
fi

if scan "$PROD"; then
  echo "AXSEC-004 PASS (prod ingress is explicit and is not the tcp-json demo)"
fi
