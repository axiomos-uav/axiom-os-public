#!/usr/bin/env bash
# AXIOM-SEC-006: production axota must require the provisioned rollback
# counter, and provisioning (--init-rollback-floor) must never be a boot-time
# flag (static prod drop-in check).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC006_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"

scan() {
  local prod="$1" fail=0 conf exec_line
  conf="$prod/axota.conf"
  if [[ ! -f "$conf" ]]; then
    echo "AXSEC-006 FAIL: missing $conf" >&2
    return 1
  fi
  exec_line="$(grep -E '^[[:space:]]*ExecStart=' "$conf" | tail -n 1 || true)"
  if ! printf '%s\n' "$exec_line" | grep -qE -- '--rollback-counter-required([[:space:]]|$)'; then
    echo "AXSEC-006 FAIL: prod axota must set --rollback-counter-required" >&2
    fail=1
  fi
  if printf '%s\n' "$exec_line" | grep -qE -- '--init-rollback-floor([[:space:]]|$)'; then
    echo "AXSEC-006 FAIL: --init-rollback-floor is one-time provisioning, not a boot flag" >&2
    fail=1
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/prod" "$tmp/no-required" "$tmp/init-in-unit"
  cp -a "$PROD/." "$tmp/prod/"
  cp -a "$PROD/." "$tmp/no-required/"
  cp -a "$PROD/." "$tmp/init-in-unit/"
  # Negative 1: the pre-fix drop-in that treats a missing counter as floor 0.
  sed -i -E 's| --rollback-counter-required||' "$tmp/no-required/axota.conf"
  # Negative 2: provisioning smuggled into the boot unit (would reset/clobber).
  sed -i -E 's|--rollback-counter-required|--init-rollback-floor --rollback-counter-required|' \
    "$tmp/init-in-unit/axota.conf"

  if ! scan "$tmp/prod" >/dev/null 2>&1; then
    echo "AXSEC-006 self-test FAIL: pristine prod drop-in was rejected" >&2
    exit 1
  fi
  if scan "$tmp/no-required" >/dev/null 2>&1; then
    echo "AXSEC-006 self-test FAIL: missing --rollback-counter-required still passes" >&2
    exit 1
  fi
  if scan "$tmp/init-in-unit" >/dev/null 2>&1; then
    echo "AXSEC-006 self-test FAIL: --init-rollback-floor in a boot unit still passes" >&2
    exit 1
  fi
  echo "AXSEC-006 self-test PASS"
  exit 0
fi

if scan "$PROD"; then
  echo "AXSEC-006 PASS (prod rollback counter is required, provisioning is not boot-time)"
fi
