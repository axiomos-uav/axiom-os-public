#!/usr/bin/env bash
# AXIOM-SEC-012: production key separation (static prod drop-in check).
#
# axkey is the only key holder: axsign/axld prod drop-ins must use its IPC
# socket and select/open no backend of their own; the axkey drop-in must
# carry a peer-UID ACL for signing; every daemon drop-in must carry the
# agreed systemd hardening lines. Host/sim only — directive compatibility
# with the TPM ESAPI path on metal is not claimed (see GAP register).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROD="${AXIOM_AXSEC012_PROD_DIR:-$ROOT/yocto/meta-axiom/recipes-core/images/files/prod}"

scan() {
  local prod="$1" fail=0 svc conf exec_line directive
  for svc in axkey axld axsign axota; do
    conf="$prod/${svc}.conf"
    if [[ ! -f "$conf" ]]; then
      echo "AXSEC-012 FAIL: missing $conf" >&2
      return 1
    fi
    exec_line="$(grep -E '^[[:space:]]*ExecStart=' "$conf" | grep -v '^[[:space:]]*#' | tail -n 1 || true)"
    for directive in 'NoNewPrivileges=yes' 'PrivateTmp=yes' 'ProtectHome=yes' 'ProtectSystem=strict' 'ReadWritePaths=' "User=${svc}" 'Group=axiom' 'RestrictAddressFamilies=' 'CapabilityBoundingSet='; do
      if [[ "$svc" == "axsign" && "$directive" == "CapabilityBoundingSet=" ]]; then
        directive='CapabilityBoundingSet=CAP_NET_RAW'
      fi
      if ! grep -qE -- "^[[:space:]]*${directive}" "$conf"; then
        echo "AXSEC-012 FAIL: $conf missing hardening directive $directive" >&2
        fail=1
      fi
    done
    case "$svc" in
      axsign|axld)
        if ! printf '%s\n' "$exec_line" | grep -qE -- '--axkey-socket[[:space:]]+[^[:space:]]+'; then
          echo "AXSEC-012 FAIL: prod $svc must use --axkey-socket (axkey is the key holder)" >&2
          fail=1
        fi
        if printf '%s\n' "$exec_line" | grep -qE -- '--key-store([[:space:]]|=)|--key-backend([[:space:]]|=)|AXIOM_KEY_BACKEND='; then
          echo "AXSEC-012 FAIL: prod $svc must not open/select a key backend itself" >&2
          fail=1
        fi
        ;;
      axkey)
        # ACL uids must be the dedicated daemon uids from
        # axiom-trust-services.bb useradd (axld=382, axsign=383): uid 0
        # would refuse every non-root daemon at runtime.
        if ! printf '%s\n' "$exec_line" | grep -qE -- '--anchor-sign-uids[[:space:]]+382([[:space:]]|$)'; then
          echo "AXSEC-012 FAIL: prod axkey --anchor-sign-uids must be axld uid 382" >&2
          fail=1
        fi
        if ! printf '%s\n' "$exec_line" | grep -qE -- '--device-sign-uids[[:space:]]+383([[:space:]]|$)'; then
          echo "AXSEC-012 FAIL: prod axkey --device-sign-uids must be axsign uid 383" >&2
          fail=1
        fi
        ;;
    esac
  done
  # The daemon users must actually be created by the image (fixed ids
  # matching the ACL lists above), or the units fail to start.
  local trust_bb="$prod/../../axiom-trust/axiom-trust-services.bb"
  [[ -f "$trust_bb" ]] || trust_bb="$ROOT/yocto/meta-axiom/recipes-core/axiom-trust/axiom-trust-services.bb"
  if [[ ! -f "$trust_bb" ]]; then
    echo "AXSEC-012 FAIL: missing $trust_bb (daemon useradd)" >&2
    fail=1
  else
    for id in 'gid 380 axiom' 'uid 381' 'uid 382' 'uid 383' 'uid 384'; do
      if ! grep -qE -- "--${id%% *} ${id#* }" "$trust_bb" && ! grep -qF -- "$id" "$trust_bb"; then
        echo "AXSEC-012 FAIL: axiom-trust-services.bb missing useradd entry: $id" >&2
        fail=1
      fi
    done
  fi
  return "$fail"
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/pristine" "$tmp/keystore" "$tmp/noacl" "$tmp/noharden" "$tmp/nousers" "$tmp/wronguid"
  for d in pristine keystore noacl noharden nousers wronguid; do cp -a "$PROD/." "$tmp/$d/"; done
  # Negative 1: pre-fix axsign opening the key store itself.
  sed -i -E 's|--axkey-socket /run/axiom/axkey.sock|--key-store /data/axiom/keys/tpm-sealed.bin --key-backend tpm2|' "$tmp/keystore/axsign.conf"
  # Negative 2: axkey without the peer-UID ACL (unrestricted signing oracle).
  sed -i -E 's| --anchor-sign-uids [^[:space:]]+||; s| --device-sign-uids [^[:space:]]+||' "$tmp/noacl/axkey.conf"
  # Negative 3: hardening stripped.
  sed -i -E '/^(NoNewPrivileges|PrivateTmp|ProtectHome|ProtectSystem|RestrictAddressFamilies|CapabilityBoundingSet|ReadWritePaths)=/d' "$tmp/noharden/axld.conf"
  # Negative 4: dedicated users stripped (units would run as root).
  sed -i -E '/^(User|Group)=/d' "$tmp/nousers/axsign.conf"
  # Negative 5: ACL lists point at root while daemons run as dedicated users.
  sed -i -E 's|--anchor-sign-uids 382|--anchor-sign-uids 0|; s|--device-sign-uids 383|--device-sign-uids 0|' "$tmp/wronguid/axkey.conf"

  if ! scan "$tmp/pristine" >/dev/null 2>&1; then
    echo "AXSEC-012 self-test FAIL: pristine prod drop-ins were rejected" >&2
    exit 1
  fi
  for d in keystore noacl noharden nousers wronguid; do
    if scan "$tmp/$d" >/dev/null 2>&1; then
      echo "AXSEC-012 self-test FAIL: $d regression still passes" >&2
      exit 1
    fi
  done
  echo "AXSEC-012 self-test PASS"
  exit 0
fi

if scan "$PROD"; then
  echo "AXSEC-012 PASS (prod: axkey sole key holder, peer-UID ACL set, units hardened)"
fi
