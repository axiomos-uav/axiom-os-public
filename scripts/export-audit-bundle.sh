#!/usr/bin/env bash
# Export audit data and a public anchor key for remote axverify.
# Usage: ./scripts/export-audit-bundle.sh DEST_DIR
set -euo pipefail
DEST="${1:-}"
if [[ -z "$DEST" ]]; then
  echo "usage: $0 DEST_DIR" >&2
  exit 2
fi
mkdir -p "$DEST"
if [[ -e "$DEST/softkey.json" ]]; then
  echo "export-audit-bundle: refusing destination containing a private key store" >&2
  exit 1
fi

EVENTS="${AXIOM_EVENTS_DIR:-/var/log/axiom/events}"
ANCHORS="${AXIOM_ANCHORS:-/data/axld/anchors.jsonl}"
OUTBOX="${AXIOM_OUTBOX:-/data/axld/iota_outbox.jsonl}"
KEYS="${AXIOM_KEY_STORE:-/data/axiom/keys/softkey.json}"
AXKEY_BIN="${AXIOM_AXKEY_BIN:-$(command -v axkey || true)}"
PUBLIC_KEY_SOURCE="${AXIOM_ANCHOR_PUBLIC_KEY:-}"
DEVICE_KEY_SOURCE="${AXIOM_DEVICE_PUBLIC_KEY:-}"

if [[ ! -e "$EVENTS" ]]; then
  echo "export-audit-bundle: missing events at $EVENTS" >&2
  exit 1
fi

if [[ -n "$PUBLIC_KEY_SOURCE" ]]; then
  if [[ ! -f "$PUBLIC_KEY_SOURCE" ]]; then
    echo "export-audit-bundle: public key file not found: $PUBLIC_KEY_SOURCE" >&2
    exit 1
  fi
  public_key="$(tr -d '[:space:]' < "$PUBLIC_KEY_SOURCE")"
  if [[ ! -f "$DEVICE_KEY_SOURCE" ]]; then
    echo "export-audit-bundle: set AXIOM_DEVICE_PUBLIC_KEY to the device identity public key file" >&2
    exit 1
  fi
  device_key="$(tr -d '[:space:]' < "$DEVICE_KEY_SOURCE")"
elif [[ -n "$AXKEY_BIN" && -x "$AXKEY_BIN" && -f "$KEYS" ]]; then
  public_key="$("$AXKEY_BIN" --store "$KEYS" --backend "${AXIOM_KEY_BACKEND:-softkey}" --public-key --key-id anchor_signing)"
  device_key="$("$AXKEY_BIN" --store "$KEYS" --backend "${AXIOM_KEY_BACKEND:-softkey}" --public-key --key-id device_identity)"
else
  echo "export-audit-bundle: provide AXIOM_ANCHOR_PUBLIC_KEY or axkey plus AXIOM_KEY_STORE" >&2
  exit 1
fi
if [[ ! "$public_key" =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "export-audit-bundle: anchor public key must be exactly 32 bytes of hex" >&2
  exit 1
fi
printf '%s\n' "$(printf '%s' "$public_key" | tr '[:upper:]' '[:lower:]')" > "$DEST/anchor-public-key.hex"
if [[ ! "$device_key" =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "export-audit-bundle: device public key must be exactly 32 bytes of hex" >&2
  exit 1
fi
printf '%s\n' "$(printf '%s' "$device_key" | tr '[:upper:]' '[:lower:]')" > "$DEST/device-public-key.hex"

if [[ -d "$EVENTS" ]]; then
  mkdir -p "$DEST/events"
  cp -a "$EVENTS"/. "$DEST/events/"
else
  cp -a "$EVENTS" "$DEST/events.jsonl"
fi

if [[ -f "$ANCHORS" ]]; then
  cp -a "$ANCHORS" "$DEST/anchors.jsonl"
else
  : >"$DEST/anchors.jsonl"
fi

if [[ -f "$OUTBOX" ]]; then
  cp -a "$OUTBOX" "$DEST/outbox.jsonl"
else
  : >"$DEST/outbox.jsonl"
fi

if find "$DEST" -type f -name 'softkey.json' -print -quit | grep -q .; then
  echo "export-audit-bundle: private key store found in output; refusing bundle" >&2
  exit 1
fi

echo "Audit bundle written to $DEST"
ls -la "$DEST"
