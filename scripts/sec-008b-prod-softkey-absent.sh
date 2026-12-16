#!/usr/bin/env bash
# SEC-008b: prod drop-ins ban softkey (repo check; no bitbake required)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_SEC008B_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"
fail=0

if [[ ! -d "$PROD" ]]; then
  echo "SEC-008b FAIL: missing prod drop-in dir $PROD" >&2
  exit 1
fi

if [[ "${1:-}" == "--self-test" ]]; then
  # Regression guard: a commented-out ban must never satisfy the checks
  # (it is inert at runtime, and the daemon would fall back to softkey).
  src="$PROD"
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/pristine" "$tmp/commented"
  cp -a "$src/." "$tmp/pristine/"
  cp -a "$src/." "$tmp/commented/"
  for f in axkey axld axsign; do
    sed -i \
      -e 's/^\(Environment=AXIOM_ALLOW_SOFTKEY=0\)/#\1/' \
      -e 's/^\(Environment=AXIOM_KEY_BACKEND=tpm2\)/#\1/' \
      -e 's/ --key-backend tpm2//' \
      -e 's/ --backend tpm2//' \
      "$tmp/commented/$f.conf"
  done
  if ! AXIOM_SEC008B_PROD_DIR="$tmp/pristine" "$0" >/dev/null 2>&1; then
    echo "SEC-008b self-test FAIL: pristine drop-ins were rejected" >&2
    exit 1
  fi
  if AXIOM_SEC008B_PROD_DIR="$tmp/commented" "$0" >/dev/null 2>&1; then
    echo "SEC-008b self-test FAIL: commented-out ban still passes" >&2
    exit 1
  fi
  echo "SEC-008b self-test PASS"
  exit 0
fi

# systemd treats only whole-line '#'/';' as comments, so a commented-out
# directive is inert at runtime. Assertions run against the effective
# (comment-stripped) content: `#Environment=AXIOM_ALLOW_SOFTKEY=0` must not
# satisfy the presence checks and mask a softkey-defaulting unit.
EFF="$(mktemp)"
trap 'rm -f "$EFF"' EXIT

for svc in axkey axld axsign axota; do
  conf="$PROD/${svc}.conf"
  if [[ ! -f "$conf" ]]; then
    echo "SEC-008b FAIL: missing $conf" >&2
    fail=1
    continue
  fi
  sed '/^[[:space:]]*[#;]/d' "$conf" > "$EFF"
  if ! grep -qE -- '(^|[[:space:]=])AXIOM_ALLOW_SOFTKEY=0([[:space:]]|$)' "$EFF"; then
    echo "SEC-008b FAIL: $conf missing AXIOM_ALLOW_SOFTKEY=0" >&2
    fail=1
  fi
  if [[ "$svc" == "axota" || "$svc" == "axld" || "$svc" == "axsign" ]]; then
    # axota is keyless (GAP-P4-01): the daemon holds no key material, so there
    # is no backend to select. Since AXIOM-SEC-012 axld and axsign are
    # keyless the same way: only axkey selects/opens a backend, and they
    # reach keys over axkey's IPC socket — the tpm2-selection assertion below
    # is obsolete for them. The softkey ban is NOT waived: the softkey checks
    # further down still apply, and here we assert the stronger keyless
    # invariant — they select NO key backend at all. Equals and space forms
    # both covered.
    if grep -qE -- '(^|[[:space:]=])AXIOM_KEY_BACKEND=|(^|[[:space:]])(--backend|--key-backend)(=| )' "$EFF"; then
      echo "SEC-008b FAIL: $conf selects a key backend; $svc must stay keyless (axkey holds keys)" >&2
      fail=1
    fi
  else
    if ! grep -qE -- '(^|[[:space:]=])AXIOM_KEY_BACKEND=tpm2([[:space:]]|$)|(^|[[:space:]])(--backend|--key-backend)(=| )[[:space:]]*tpm2([[:space:]]|$)' "$EFF"; then
      echo "SEC-008b FAIL: $conf does not select tpm2 backend" >&2
      fail=1
    fi
    # Equals-form must be exact: a valid CLI selector must not mask an
    # AXIOM_KEY_BACKEND=tpm2evil (or any other non-tpm2 value) assignment.
    bad_env=$(grep -oE -- '(^|[[:space:]=])AXIOM_KEY_BACKEND=[^[:space:]]+' "$EFF" \
      | sed -E 's/.*AXIOM_KEY_BACKEND=//' | grep -vx 'tpm2' || true)
    if [[ -n "$bad_env" ]]; then
      echo "SEC-008b FAIL: $conf has non-tpm2 AXIOM_KEY_BACKEND value(s): $bad_env" >&2
      fail=1
    fi
    bad_cli=$(grep -oE -- '(^|[[:space:]])(--backend|--key-backend)(=| )[[:space:]]*[^[:space:]]+' "$EFF" \
      | sed -E 's/.*(--backend|--key-backend)(=| )[[:space:]]*//' | grep -vx 'tpm2' || true)
    if [[ -n "$bad_cli" ]]; then
      echo "SEC-008b FAIL: $conf has non-tpm2 backend argument(s): $bad_cli" >&2
      fail=1
    fi
  fi
  if grep -q 'softkey.json' "$EFF"; then
    echo "SEC-008b FAIL: $conf references softkey.json" >&2
    fail=1
  fi
  if grep -qE -- '(^|[[:space:]])(--backend|--key-backend)(=| )[[:space:]]*softkey([[:space:]]|$)' "$EFF"; then
    echo "SEC-008b FAIL: $conf uses softkey backend" >&2
    fail=1
  fi
  if grep -qE -- '(^|[[:space:]=])AXIOM_ALLOW_SOFTKEY=1([[:space:]]|$)' "$EFF"; then
    echo "SEC-008b FAIL: $conf allows softkey" >&2
    fail=1
  fi
done

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
echo "SEC-008b PASS (prod drop-ins ban softkey)"
