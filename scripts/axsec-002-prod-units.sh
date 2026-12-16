#!/usr/bin/env bash
# AXIOM-SEC-002: one audit writer (static prod-unit topology check).
#
# axsign must append through axld's IPC socket, never own event/anchor/ledger
# state, and no two prod ExecStart lines may resolve to the same state path.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC002_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"
UNITS="${AXIOM_AXSEC002_UNITS_DIR:-$ROOT/yocto/meta-axiom/recipes-core/axiom-trust/files}"

AUDIT_FLAGS=(--anchors-path --ledger-path --local-ledger --events-dir --buffer-dir)

scan() {
  local prod="$1" units="$2" fail=0 svc flag value exec_line seen=" " dropin
  local axsign_conf="$prod/axsign.conf"

  if [[ ! -f "$axsign_conf" ]]; then
    echo "AXSEC-002 FAIL: missing $axsign_conf" >&2
    return 1
  fi
  if ! grep -qE '^[[:space:]]*Requires=.*axld\.service' "$axsign_conf"; then
    echo "AXSEC-002 FAIL: axsign.conf must require axld.service" >&2
    fail=1
  fi
  if ! grep -qE '^[[:space:]]*After=.*axld\.service' "$axsign_conf"; then
    echo "AXSEC-002 FAIL: axsign.conf must order After=axld.service" >&2
    fail=1
  fi

  for svc in axkey axld axsign axota; do
    dropin="$prod/$svc.conf"
    if [[ ! -f "$dropin" ]]; then
      echo "AXSEC-002 FAIL: missing $dropin" >&2
      fail=1
      continue
    fi
    exec_line="$(grep -E '^[[:space:]]*ExecStart=' "$dropin" | tail -n 1 || true)"
    if [[ "$svc" == "axsign" ]] && printf '%s\n' "$exec_line" \
      | grep -Eq -- '--(events-dir|anchors-path|buffer-dir|local-ledger|ledger-path)(=|[[:space:]]|$)'; then
      echo "AXSEC-002 FAIL: axsign must audit via axld IPC, not own an audit store" >&2
      fail=1
    fi
    for flag in "${AUDIT_FLAGS[@]}"; do
      value="$(printf '%s\n' "$exec_line" | sed -nE "s/.*[[:space:]]${flag}[= ]([^[:space:]]+).*/\1/p")"
      [[ -n "$value" ]] || continue
      if [[ "$seen" == *" ${flag}=${value} "* ]]; then
        echo "AXSEC-002 FAIL: two prod daemons share ${flag} ${value}" >&2
        fail=1
      fi
      seen="$seen ${flag}=${value} "
    done
  done

  # The base unit must also fail closed without axld.
  if [[ -f "$units/axsign.service" ]] \
    && ! grep -qE '^[[:space:]]*Requires=.*axld\.service' "$units/axsign.service"; then
    echo "AXSEC-002 FAIL: base axsign.service must require axld.service" >&2
    fail=1
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/prod" "$tmp/units" "$tmp/collision" "$tmp/norequires"
  cp -a "$PROD/." "$tmp/prod/"
  cp -a "$UNITS/." "$tmp/units/"
  cp -a "$PROD/." "$tmp/collision/"
  cp -a "$PROD/." "$tmp/norequires/"
  # Negative 1: axsign re-opens the audit store (the pre-fix topology).
  sed -i 's|--listen 127.0.0.1:14550|--listen 127.0.0.1:14550 --anchors-path /data/axld/anchors.jsonl|' \
    "$tmp/collision/axsign.conf"
  # Negative 2: drop the axld requirement from axsign.
  sed -i '/Requires=axld.service/d' "$tmp/norequires/axsign.conf"

  if ! scan "$tmp/prod" "$tmp/units" >/dev/null 2>&1; then
    echo "AXSEC-002 self-test FAIL: pristine prod units were rejected" >&2
    exit 1
  fi
  if scan "$tmp/collision" "$tmp/units" >/dev/null 2>&1; then
    echo "AXSEC-002 self-test FAIL: axsign audit-store collision still passes" >&2
    exit 1
  fi
  if scan "$tmp/norequires" "$tmp/units" >/dev/null 2>&1; then
    echo "AXSEC-002 self-test FAIL: missing Requires=axld.service still passes" >&2
    exit 1
  fi
  echo "AXSEC-002 self-test PASS"
  exit 0
fi

if scan "$PROD" "$UNITS"; then
  echo "AXSEC-002 PASS (single audit writer; axsign requires axld)"
fi
