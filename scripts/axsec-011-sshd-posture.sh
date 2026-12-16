#!/usr/bin/env bash
# AXIOM-SEC-011: sshd posture check fixtures.
#
# Exercises yocto/meta-axiom/recipes-core/images/files/prod/check-sshd-posture.sh
# (the same logic the prod recipe postprocess runs) against positive and
# negative fixture trees. Every fixture the old recipe regex rejected must
# still be rejected; the new bypass shapes (= separators, quotes, tabs,
# mixed case, indented lines, Match blocks, missing/escaping Include,
# first-match shadowing) must be rejected too.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK="$ROOT/yocto/meta-axiom/recipes-core/images/files/prod/check-sshd-posture.sh"
PROD_DROPIN="$ROOT/yocto/meta-axiom/recipes-core/images/files/prod/10-axiom-prod-ssh.conf"

if [[ "${1:-}" != "--self-test" && "$#" -ne 0 ]]; then
  echo "usage: $0 [--self-test]" >&2
  exit 2
fi
if [[ "${1:-}" != "--self-test" ]]; then
  : # fall through: the fixture suite IS the test
fi

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

# build_fixture <dir>: pristine tree (real prod drop-in == 10-axiom-prod.conf,
# base config with the sshd_config.d Include).
build_fixture() {
  local dir="$1"
  mkdir -p "$dir/etc/ssh/sshd_config.d"
  cp "$PROD_DROPIN" "$dir/etc/ssh/sshd_config.d/10-axiom-prod.conf"
  cat > "$dir/etc/ssh/sshd_config" <<'EOF'
Include /etc/ssh/sshd_config.d/*.conf
Port 22
EOF
}

expect_pass() {
  local name="$1" dir="$2"
  if sh "$CHECK" "$dir/etc" >"$TMP/out" 2>&1; then
    echo "AXSEC-011 PASS: $name accepted"
  else
    echo "AXSEC-011 FAIL: $name should pass:" >&2
    cat "$TMP/out" >&2
    exit 1
  fi
}

expect_fail() {
  local name="$1" dir="$2"
  if sh "$CHECK" "$dir/etc" >"$TMP/out" 2>&1; then
    echo "AXSEC-011 FAIL: $name should be rejected" >&2
    exit 1
  else
    echo "AXSEC-011 PASS: $name rejected ($(head -n1 "$TMP/out"))"
  fi
}

# mutate helpers -----------------------------------------------------------
append_dropin() { printf '%s\n' "$2" >> "$1/etc/ssh/sshd_config.d/10-axiom-prod.conf"; }
add_dropin() { printf '%s\n' "$3" > "$1/etc/ssh/sshd_config.d/$2"; }

case_dir() { local d="$TMP/$1"; build_fixture "$d"; printf '%s' "$d"; }

# --- positive: pristine shipped config -------------------------------------
D=$(case_dir pristine); expect_pass "pristine" "$D"

# --- negatives: deny values in every spelling ------------------------------
D=$(case_dir plain-yes); append_dropin "$D" "PasswordAuthentication yes"
expect_fail "plain 'PasswordAuthentication yes' (old regex case)" "$D"

D=$(case_dir eq-sep); append_dropin "$D" "PasswordAuthentication=yes"
expect_fail "'=' separator" "$D"

D=$(case_dir quoted); append_dropin "$D" 'PasswordAuthentication "yes"'
expect_fail "quoted value" "$D"

D=$(case_dir tabs-case); printf '\tPeRmItRoOtLoGiN\tyes\n' >> "$D/etc/ssh/sshd_config.d/10-axiom-prod.conf"
expect_fail "tabs + mixed case + indented" "$D"

D=$(case_dir match-block); append_dropin "$D" "Match all"; append_dropin "$D" "    KbdInteractiveAuthentication yes"
expect_fail "yes inside Match block" "$D"

# First-match-wins shadow: an earlier-sorting drop-in sets the unsafe value
# even though the prod drop-in (later) says no.
D=$(case_dir shadow); add_dropin "$D" "00-shadow.conf" "PasswordAuthentication yes"
expect_fail "first-match shadow drop-in" "$D"

# Unsafe first value that is not literally yes for PermitRootLogin.
D=$(case_dir rootlogin-yes-eq); add_dropin "$D" "00-shadow.conf" "PermitRootLogin=yes"
expect_fail "PermitRootLogin=yes shadow" "$D"

# Missing required line in the prod drop-in.
D=$(case_dir missing-line); sed -i '/^HostKey /d' "$D/etc/ssh/sshd_config.d/10-axiom-prod.conf"
expect_fail "missing required HostKey line" "$D"

# Commented-out required line must not satisfy the check.
D=$(case_dir commented); sed -i 's/^PasswordAuthentication no/#PasswordAuthentication no/' "$D/etc/ssh/sshd_config.d/10-axiom-prod.conf"
expect_fail "commented-out PasswordAuthentication no" "$D"

# Missing Include in base config.
D=$(case_dir no-include); printf 'Port 22\n' > "$D/etc/ssh/sshd_config"
expect_fail "base config without Include" "$D"

# Include escaping /etc/ssh.
D=$(case_dir include-escape); printf 'Include /tmp/evil.conf\n' > "$D/etc/ssh/sshd_config"
expect_fail "Include outside /etc/ssh" "$D"

D=$(case_dir include-dotdot); printf 'Include ../evil.conf\n' > "$D/etc/ssh/sshd_config"
expect_fail "Include with .. escape" "$D"

echo "AXSEC-011 PASS (all sshd posture fixtures behave)"
