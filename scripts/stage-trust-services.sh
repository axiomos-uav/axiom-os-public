#!/usr/bin/env bash
# Cross-build aarch64 Trust Services and stage into the Yocto recipe files/bins.
# Prefers Docker (gcc-aarch64 + rust). Falls back to host linker if present.
#
# Lab staging uses the TPM simulator. Production staging requires tpm2-esapi and cross libtss2.
# Use AXIOM_STAGE_PROFILE=prod; this intentionally requires Docker in this script.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/yocto/meta-axiom/recipes-core/axiom-trust/files/bins}"
TARGET="${AXIOM_RUST_TARGET:-aarch64-unknown-linux-gnu}"
PROFILE="${AXIOM_STAGE_PROFILE:-lab}"
REVISION="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
TREE_STATE="$(if [[ -z "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]]; then echo clean; else echo dirty; fi)"
BINS=(axkey axld axsign axota axctl axverify axiom-demo)
# axconsole is a host-side Layer 5 SaaS gateway, not a device-image binary. It
# stays out of the device cross-build (and thus the image) while remaining a
# workspace member for host CI.

if [[ "$PROFILE" != lab && "$PROFILE" != prod ]]; then
  echo "AXIOM_STAGE_PROFILE must be lab or prod" >&2
  exit 2
fi

# S7.2: opt-in IOTA Stardust submit. CI and lab stay on the default build; live
# code is compiled only when explicitly requested for the prod profile.
AXLD_IOTA_LIVE="${AXIOM_AXLD_IOTA_LIVE:-0}"
if [[ "$AXLD_IOTA_LIVE" != 0 && "$AXLD_IOTA_LIVE" != 1 ]]; then
  echo "AXIOM_AXLD_IOTA_LIVE must be 0 or 1" >&2
  exit 2
fi
if [[ "$AXLD_IOTA_LIVE" == 1 && "$PROFILE" != prod ]]; then
  echo "AXIOM_AXLD_IOTA_LIVE=1 is prod-only (drop-in installs only in axiom-image-prod)" >&2
  exit 2
fi
AXLD_IOTA_LIVE_STATE="$([[ "$AXLD_IOTA_LIVE" == 1 ]] && echo enabled || echo disabled)"

if [[ "$PROFILE" == prod ]]; then
  STAGED_FEATURES="axkey/tpm2-esapi,no-softkey"
else
  STAGED_FEATURES="axkey/tpm2"
fi
# Keep `features=` stable for the image recipe check; the axld feature is a
# separate metadata line and a separate cargo feature list.
CARGO_FEATURES="$STAGED_FEATURES"
if [[ "$AXLD_IOTA_LIVE" == 1 ]]; then
  CARGO_FEATURES="$CARGO_FEATURES,axld/iota-live"
fi

mkdir -p "$OUT"
: > "$OUT/BUILD-METADATA"

stage_from_dir() {
  local srcdir="$1"
  local b
  for b in "${BINS[@]}"; do
    if [[ ! -x "$srcdir/$b" ]]; then
      echo "missing binary: $srcdir/$b" >&2
      return 1
    fi
    cp -f "$srcdir/$b" "$OUT/$b"
    echo "staged $OUT/$b"
  done
}

host_cross_ok() {
  command -v aarch64-linux-gnu-gcc >/dev/null || return 1
  echo 'int main(void){return 0;}' | aarch64-linux-gnu-gcc -x c - -o /tmp/axiom-cc-test.aarch64 2>/dev/null || return 1
  rm -f /tmp/axiom-cc-test.aarch64
  return 0
}

if [[ "$PROFILE" == prod ]] || { [[ "${AXIOM_STAGE_DOCKER:-auto}" != "0" ]] && command -v docker >/dev/null && { [[ "${AXIOM_STAGE_DOCKER:-auto}" == "1" ]] || ! host_cross_ok; }; }; then
  if ! command -v docker >/dev/null; then
    echo "Docker is required for AXIOM_STAGE_PROFILE=$PROFILE staging in this script." >&2
    exit 1
  fi
  echo "Staging via Docker (rust + aarch64-linux-gnu-gcc)…"
  docker run --rm \
    -v "$ROOT/rust:/src:rw" \
    -v "$OUT:/out:rw" \
    -e CARGO_HOME=/src/.cargo-docker \
    -e AXIOM_STAGE_PROFILE="$PROFILE" \
    -e AXIOM_AXLD_IOTA_LIVE="$AXLD_IOTA_LIVE" \
    rust:1.85-bookworm \
    bash -c '
      set -euo pipefail
      export PATH="/usr/local/cargo/bin:$PATH"
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq gcc-aarch64-linux-gnu >/dev/null
      FEATURES="axkey/tpm2"
      if [[ "$AXIOM_STAGE_PROFILE" == prod ]]; then
        dpkg --add-architecture arm64
        apt-get update -qq
        apt-get install -y -qq libtss2-dev:arm64 pkg-config >/dev/null
        export PKG_CONFIG_ALLOW_CROSS=1
        export PKG_CONFIG_PATH=/usr/lib/aarch64-linux-gnu/pkgconfig
        FEATURES="axkey/tpm2-esapi,no-softkey"
      fi
      if [[ "${AXIOM_AXLD_IOTA_LIVE:-0}" == "1" ]]; then
        FEATURES="$FEATURES,axld/iota-live"
      fi
      rustup target add aarch64-unknown-linux-gnu
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
      cd /src
      cargo build --release --workspace --exclude axconsole --target aarch64-unknown-linux-gnu --features "$FEATURES"
      for b in axkey axld axsign axota axctl axverify axiom-demo; do
        install -m 0755 "target/aarch64-unknown-linux-gnu/release/$b" "/out/$b"
        echo "staged /out/$b"
      done
    '
  printf 'profile=%s\nfeatures=%s\naxld_iota_live=%s\nrevision=%s\nworktree=%s\n' \
    "$PROFILE" "$STAGED_FEATURES" "$AXLD_IOTA_LIVE_STATE" "$REVISION" "$TREE_STATE" > "$OUT/BUILD-METADATA"
  exit 0
fi

if [[ "$PROFILE" == prod ]]; then
  echo "Production staging requires the cross libtss2 toolchain in Docker; refusing host fallback." >&2
  exit 1
fi

export PATH="${HOME}/.cargo/bin:${PATH}"
if ! command -v rustup >/dev/null; then
  echo "rustup not found and Docker staging unavailable." >&2
  exit 1
fi
if ! host_cross_ok; then
  echo "aarch64-linux-gnu-gcc not usable. Install via scripts/install-yocto-host-deps.sh or use Docker." >&2
  exit 1
fi

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
rustup target add "$TARGET"
cd "$ROOT/rust"
cargo build --release --workspace --exclude axconsole --target "$TARGET" --features "$CARGO_FEATURES"
stage_from_dir "target/${TARGET}/release"
printf 'profile=%s\nfeatures=%s\naxld_iota_live=%s\nrevision=%s\nworktree=%s\n' \
  "$PROFILE" "$STAGED_FEATURES" "$AXLD_IOTA_LIVE_STATE" "$REVISION" "$TREE_STATE" > "$OUT/BUILD-METADATA"
