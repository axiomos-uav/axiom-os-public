#!/usr/bin/env bash
# AXIOM-SEC-014: prod FIT signing cannot silently degrade.
#
# Static check (no bitbake run): the prod recipe must require signing with
# no auto-generated keys, the verity class must fatal (not warn) when a
# required-signing image has signing disabled or key generation on, and
# the lab defaults (verity-fit.inc + class default) must be unchanged.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LAYER="${AXIOM_AXSEC014_LAYER:-$ROOT/yocto/meta-axiom}"

scan() {
  local layer="$1" fail=0
  local prod="$layer/recipes-core/images/axiom-image-prod.bb"
  local class="$layer/classes/axiom-verity.bbclass"
  local inc="$layer/conf/verity-fit.inc"

  if ! grep -qE '^AXIOM_FIT_SIGNING_REQUIRED = "1"' "$prod"; then
    echo "AXSEC-014 FAIL: prod recipe must set AXIOM_FIT_SIGNING_REQUIRED = \"1\"" >&2
    fail=1
  fi
  if ! grep -qE '^FIT_GENERATE_KEYS = "0"' "$prod"; then
    echo "AXSEC-014 FAIL: prod recipe must override FIT_GENERATE_KEYS = \"0\" (offline keydir only)" >&2
    fail=1
  fi
  if ! grep -qE 'AXIOM_FIT_SIGNING_REQUIRED.*bbfatal|bbfatal.*AXIOM_FIT_SIGNING_REQUIRED' "$class"; then
    echo "AXSEC-014 FAIL: axiom-verity.bbclass must bbfatal when required signing is disabled" >&2
    fail=1
  fi
  if ! grep -qE 'FIT_GENERATE_KEYS.*= "1".*bbfatal|AXIOM_FIT_SIGNING_REQUIRED.*FIT_GENERATE_KEYS' "$class"; then
    echo "AXSEC-014 FAIL: axiom-verity.bbclass must bbfatal on required+auto-generated keys" >&2
    fail=1
  fi
  # Lab defaults unchanged: core includes still generate keys and the class
  # default does not require signing.
  if ! grep -qE '^FIT_GENERATE_KEYS = "1"' "$inc"; then
    echo "AXSEC-014 FAIL: lab default FIT_GENERATE_KEYS = \"1\" changed in verity-fit.inc" >&2
    fail=1
  fi
  if ! grep -qE '^AXIOM_FIT_SIGNING_REQUIRED \?\?= "0"' "$class"; then
    echo "AXSEC-014 FAIL: class default AXIOM_FIT_SIGNING_REQUIRED must stay \"0\" for lab" >&2
    fail=1
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/pristine" "$tmp/warn-only" "$tmp/autogen"
  for d in pristine warn-only autogen; do
    mkdir -p "$tmp/$d/recipes-core/images" "$tmp/$d/classes" "$tmp/$d/conf"
    cp "$LAYER/recipes-core/images/axiom-image-prod.bb" "$tmp/$d/recipes-core/images/"
    cp "$LAYER/classes/axiom-verity.bbclass" "$tmp/$d/classes/"
    cp "$LAYER/conf/verity-fit.inc" "$tmp/$d/conf/"
  done
  # Negative 1: required flag removed (falls back to warn-and-continue).
  sed -i '/^AXIOM_FIT_SIGNING_REQUIRED = "1"/d' "$tmp/warn-only/recipes-core/images/axiom-image-prod.bb"
  # Negative 2: auto-generation switched back on for prod.
  sed -i 's/^FIT_GENERATE_KEYS = "0"/FIT_GENERATE_KEYS = "1"/' "$tmp/autogen/recipes-core/images/axiom-image-prod.bb"

  if ! scan "$tmp/pristine" >/dev/null 2>&1; then
    echo "AXSEC-014 self-test FAIL: pristine layer was rejected" >&2
    exit 1
  fi
  for d in warn-only autogen; do
    if scan "$tmp/$d" >/dev/null 2>&1; then
      echo "AXSEC-014 self-test FAIL: $d regression still passes" >&2
      exit 1
    fi
  done
  echo "AXSEC-014 self-test PASS"
  exit 0
fi

if scan "$LAYER"; then
  echo "AXSEC-014 PASS (prod FIT signing required, no auto-generated keys; lab defaults unchanged)"
fi
