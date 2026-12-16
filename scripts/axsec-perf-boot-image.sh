#!/usr/bin/env bash
# scripts/axsec-perf-boot-image.sh
# Host baseline for axiom-image-prod artifact sizes (GAP-PERF-03).
#
# Measures the deployed WIC / squashfs / verity image sizes and the manifest
# size. It does NOT boot QEMU or measure CM4 boot time: boot latency and
# offline-buffer-full behaviour remain unmeasured and are recorded as null.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="${AXIOM_DEPLOY_DIR:-$ROOT/yocto/build-cm4/tmp/deploy/images/raspberrypi4-64}"
OUT="${AXIOM_PERF_OUT:-$ROOT/perf-out}"
IMAGE="${AXIOM_PERF_IMAGE:-axiom-image-prod-raspberrypi4-64}"
UTC_DATE="$(date -u +%Y%m%d)"
UTC_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "$OUT"

# Prefer Yocto's stable deploy symlinks (what flashed) and fall back to the
# newest dated artifact. A glob would otherwise pick an arbitrary retained build.
resolve() {
    local stable="$1" pattern="$2" match
    if [[ -e "$stable" ]]; then
        printf '%s\n' "$stable"
        return 0
    fi
    match="$(compgen -G "$pattern" | sort | tail -1 || true)"
    printf '%s\n' "$match"
}

file_bytes() {
    local path="$1"
    if [[ -n "$path" && -e "$path" ]]; then
        stat -Lc%s "$path"
    else
        printf 'null'
    fi
}

WIC="$(resolve "$DEPLOY/${IMAGE}.rootfs.wic" "$DEPLOY/${IMAGE}.rootfs-*.wic")"
SQUASHFS="$(resolve "$DEPLOY/${IMAGE}.rootfs.squashfs" "$DEPLOY/${IMAGE}.rootfs-*.squashfs")"
VERITY="$(resolve "$DEPLOY/${IMAGE}.rootfs.verity.img" "$DEPLOY/${IMAGE}.rootfs-*.verity.img")"
TARBALL="$(resolve "$DEPLOY/${IMAGE}.rootfs.tar.bz2" "$DEPLOY/${IMAGE}.rootfs-*.tar.bz2")"
MANIFEST="$(resolve "$DEPLOY/${IMAGE}.rootfs.manifest" "$DEPLOY/${IMAGE}.rootfs-*.manifest")"
ROOTHASH_FILE="$DEPLOY/${IMAGE}.rootfs.roothash"

wic_bytes="$(file_bytes "$WIC")"
squashfs_bytes="$(file_bytes "$SQUASHFS")"
verity_bytes="$(file_bytes "$VERITY")"
tarball_bytes="$(file_bytes "$TARBALL")"

manifest_entries="null"
if [[ -n "$MANIFEST" && -e "$MANIFEST" ]]; then
    manifest_entries="$(wc -l <"$MANIFEST" | tr -d '[:space:]')"
fi

roothash="unknown"
if [[ -e "$ROOTHASH_FILE" ]]; then
    roothash_candidate="$(tr -d '[:space:]' <"$ROOTHASH_FILE")"
    # Emitted verbatim into JSON, so accept only a SHA-256 hex digest.
    if [[ "$roothash_candidate" =~ ^[0-9a-f]{64}$ ]]; then
        roothash="$roothash_candidate"
    else
        echo "WARN: ignoring malformed roothash in $ROOTHASH_FILE" >&2
    fi
fi

build_id="unknown"
real_wic="$(readlink -f "$WIC" 2>/dev/null || true)"
if [[ -n "$real_wic" ]]; then
    build_id="$(basename "$real_wic" | sed -nE 's/.*\.rootfs-([0-9]+)\.wic$/\1/p')"
    [[ -n "$build_id" ]] || build_id="unknown"
fi

artifacts_present=false
if [[ -n "$WIC" && -e "$WIC" && -n "$SQUASHFS" && -e "$SQUASHFS" ]]; then
    artifacts_present=true
else
    echo "WARN: no prod image artifacts under $DEPLOY (run bitbake-cm4-image.sh first)" >&2
fi

REPORT="$OUT/boot_image_perf_${UTC_DATE}.json"
cat >"$REPORT" <<EOF
{
  "harness": "boot_image_perf",
  "machine": "raspberrypi4-64",
  "build_id": "$build_id",
  "artifacts_present": $artifacts_present,
  "wic_bytes": $wic_bytes,
  "squashfs_bytes": $squashfs_bytes,
  "verity_img_bytes": $verity_bytes,
  "rootfs_tar_bz2_bytes": $tarball_bytes,
  "manifest_entries": $manifest_entries,
  "roothash": "$roothash",
  "boot_ms": null,
  "boot_time_measured": false,
  "offline_buffer_full_measured": false,
  "scope": "host-built artifact sizes only; boot timing and offline-buffer-full behaviour are not measured; not a CM4 flash or latency claim",
  "utc_date": "$UTC_DATE",
  "timestamp": "$UTC_TS"
}
EOF

echo "boot_image_perf build=$build_id wic=${wic_bytes}B squashfs=${squashfs_bytes}B verity=${verity_bytes}B"
echo "wrote $REPORT"
