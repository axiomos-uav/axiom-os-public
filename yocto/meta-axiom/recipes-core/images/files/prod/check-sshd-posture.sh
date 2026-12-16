#!/bin/sh
# check-sshd-posture.sh <sysconfdir> — AXIOM-SEC-011.
#
# Single implementation of the prod sshd posture check, used by both the
# axiom-image-prod recipe postprocess and scripts/axsec-011-sshd-posture.sh
# (fixture self-test). Superset of the old recipe regex: handles `=` and
# whitespace separators, tabs, mixed-case keywords, quoted values, indented
# lines, and lines inside Match blocks (treated like any other line, as the
# old check did). Asserts the base sshd_config includes sshd_config.d and
# rejects Include targets outside /etc/ssh. [UNVERIFIED] whether the target
# OpenSSH accepts every form scanned here — confirm with `sshd -T` on metal;
# scanning a superset is safe either way.
set -eu

SYSCONF="${1:?usage: check-sshd-posture.sh <sysconfdir>}"
SSH_DIR="$SYSCONF/ssh"
BASE="$SSH_DIR/sshd_config"
DROPIN_DIR="$SSH_DIR/sshd_config.d"
PROD_DROPIN="$DROPIN_DIR/10-axiom-prod.conf"

fail() { echo "sshd posture FAIL: $*" >&2; exit 1; }

[ -f "$BASE" ] || fail "missing $BASE"
[ -f "$PROD_DROPIN" ] || fail "missing prod drop-in $PROD_DROPIN"

# --- line normalization helpers -------------------------------------------
# Print "<keyword-lower> <value-lower-unquoted>" for a config line, or
# nothing for blank/comment lines. Separators: spaces, tabs, '='.
norm_line() {
    printf '%s' "$1" | sed -E \
        -e 's/^[[:space:]]+//' \
        -e 's/[[:space:]]+$//' \
        -e 's/^([A-Za-z0-9]+)[[:space:]=\t]*"?([^"[:space:]]+)"?.*$/\1 \2/' \
        | tr '[:upper:]' '[:lower:]'
}

# --- 1. base file must include sshd_config.d; no Include outside /etc/ssh -
found_include=0
while IFS= read -r raw || [ -n "$raw" ]; do
    case "$(printf '%s' "$raw" | sed -E 's/^[[:space:]]+//')" in
        ''|'#'*) continue ;;
    esac
    set -- $(norm_line "$raw")
    [ "${1:-}" = "include" ] || continue
    target="${2:-}"
    case "$target" in
        */sshd_config.d/*.conf|sshd_config.d/*.conf) found_include=1 ;;
    esac
    case "$target" in
        /*)
            case "$target" in
                /etc/ssh/*) ;;
                *) fail "Include target outside /etc/ssh: $target" ;;
            esac
            ;;
        *..*) fail "Include target escapes /etc/ssh: $target" ;;
    esac
done < "$BASE"
[ "$found_include" = 1 ] || fail "base sshd_config does not Include sshd_config.d/*.conf"

# --- 2. required values in the prod drop-in --------------------------------
required_in_dropin() {
    # $1 keyword-lower, $2 expected value-lower; HostKey/AuthorizedKeysFile
    # are matched against the (single-line) value token.
    while IFS= read -r raw || [ -n "$raw" ]; do
        norm="$(norm_line "$raw")"
        case "$norm" in
            "$1 $2"|"$1 $2 "*) return 0 ;;
        esac
    done < "$PROD_DROPIN"
    return 1
}

for kv in \
    "permitrootlogin prohibit-password" \
    "permitemptypasswords no" \
    "passwordauthentication no" \
    "kbdinteractiveauthentication no" \
    "hostkey /data/axiom/ssh/ssh_host_ed25519_key" \
    "authorizedkeysfile /data/axiom/ssh/authorized_keys"
do
    # shellcheck disable=SC2086
    required_in_dropin $kv || fail "prod drop-in missing '$kv'"
done

# --- 3. deny scan + first-match-wins over every config file ----------------
# Order: drop-ins in lexical order (sshd Include glob order), then base.
# First obtained value wins in sshd, so an early drop-in silently overriding
# the prod posture must fail even if a later file says the safe value.
first_seen=""
scan_file() {
    file="$1"
    while IFS= read -r raw || [ -n "$raw" ]; do
        norm="$(norm_line "$raw")"
        [ -n "$norm" ] || continue
        case "$norm" in
            '#'*) continue ;;
        esac
        # shellcheck disable=SC2086
        set -- $norm
        kw="${1:-}"; val="${2:-}"
        case "$kw" in
            permitrootlogin|permitemptypasswords|passwordauthentication|\
            kbdinteractiveauthentication|challengeresponseauthentication)
                if [ "$val" = "yes" ]; then
                    fail "$file enables $kw yes"
                fi
                case " $first_seen " in
                    *" $kw="*) ;;
                    *)
                        first_seen="$first_seen $kw=$val"
                        case "$kw:$val" in
                            permitrootlogin:prohibit-password|\
                            permitemptypasswords:no|\
                            passwordauthentication:no|\
                            kbdinteractiveauthentication:no) ;;
                            challengeresponseauthentication:*) ;;
                            *) fail "first value for $kw is '$val' in $file (expected safe value)" ;;
                        esac
                        ;;
                esac
                ;;
        esac
    done < "$file"
}

for cfg in "$DROPIN_DIR"/*.conf; do
    [ -f "$cfg" ] || continue
    scan_file "$cfg"
done
scan_file "$BASE"

echo "sshd posture OK"
