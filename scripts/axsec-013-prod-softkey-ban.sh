#!/usr/bin/env bash
# AXIOM-SEC-013: every prod daemon drop-in must *require* the softkey ban.
#
# The recipe previously only rejected AXIOM_ALLOW_SOFTKEY=1, so a drop-in
# that lost the ban line entirely passed the build and fell back to the
# (opt-in) softkey default. Static check over the shipped drop-ins with
# negative self-tests; scripts/sec-008b-prod-softkey-absent.sh covers the
# wider softkey-absence posture.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC013_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"

scan() {
  local prod="$1" fail=0 conf eff svc
  for svc in axkey axld axsign axota; do
    conf="$prod/${svc}.conf"
    if [[ ! -f "$conf" ]]; then
      echo "AXSEC-013 FAIL: missing $conf" >&2
      return 1
    fi
    # systemd comments are inert: strip whole-line comments before matching,
    # so a commented-out ban never satisfies the check.
    eff="$(sed '/^[[:space:]]*[#;]/d' "$conf")"
    if ! grep -qE '^[[:space:]]*Environment=AXIOM_ALLOW_SOFTKEY=0([[:space:]]|$)' <<<"$eff"; then
      echo "AXSEC-013 FAIL: $conf does not set AXIOM_ALLOW_SOFTKEY=0 (ban must be required, not opt-in)" >&2
      fail=1
    fi
  done
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/pristine" "$tmp/missing" "$tmp/commented" "$tmp/allowed"
  for d in pristine missing commented allowed; do cp -a "$PROD/." "$tmp/$d/"; done
  sed -i '/AXIOM_ALLOW_SOFTKEY=0/d' "$tmp/missing/axsign.conf"
  sed -i 's/^Environment=AXIOM_ALLOW_SOFTKEY=0/#Environment=AXIOM_ALLOW_SOFTKEY=0/' "$tmp/commented/axld.conf"
  sed -i 's/AXIOM_ALLOW_SOFTKEY=0/AXIOM_ALLOW_SOFTKEY=1/' "$tmp/allowed/axkey.conf"

  if ! scan "$tmp/pristine" >/dev/null 2>&1; then
    echo "AXSEC-013 self-test FAIL: pristine prod drop-ins were rejected" >&2
    exit 1
  fi
  for d in missing commented allowed; do
    if scan "$tmp/$d" >/dev/null 2>&1; then
      echo "AXSEC-013 self-test FAIL: $d regression still passes" >&2
      exit 1
    fi
  done
  echo "AXSEC-013 self-test PASS"
  exit 0
fi

if scan "$PROD"; then
  echo "AXSEC-013 PASS (every prod drop-in requires AXIOM_ALLOW_SOFTKEY=0)"
fi
