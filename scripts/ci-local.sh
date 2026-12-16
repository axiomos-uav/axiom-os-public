#!/usr/bin/env bash
# Local mirror of .github/workflows/ci.yml rust job. Run before push.
# Usage: ./scripts/ci-local.sh [--sec] [--skip-deny]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUST="$ROOT/rust"
RUN_SEC=0
SKIP_DENY=0

for arg in "$@"; do
  case "$arg" in
    --sec) RUN_SEC=1 ;;
    --skip-deny) SKIP_DENY=1 ;;
    -h|--help)
      echo "Usage: $0 [--sec] [--skip-deny]"
      echo "  --sec         also run ./scripts/run-security-tests.sh"
      echo "  --skip-deny   skip cargo-deny (if not installed)"
      exit 0
      ;;
    *)
      echo "unknown arg: $arg" >&2
      exit 2
      ;;
  esac
done

cd "$RUST"
fail=0

step() { echo ""; echo "==> $*"; }

step "shell: terminal posture regression"
sh "$ROOT/tests/terminal/test-axiom-status-verity.sh"

step "fmt (cargo fmt --all -- --check)"
cargo fmt --all -- --check

step "clippy (-D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

step "test --workspace"
cargo test --workspace

step "test axkey --features tpm2"
cargo test -p axkey --features tpm2 --lib

if pkg-config --exists tss2-esapi; then
  step "build axkey --features tpm2-esapi"
  cargo build -p axkey --features tpm2-esapi
else
  echo ""
  echo "==> SKIP tpm2-esapi (libtss2-dev not installed; CI enforces)"
fi

if command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -qE '^1\.85(\.|-)'; then
  step "msrv check (rust 1.85, staging parity)"
  rustup run 1.85 cargo check --locked --workspace
else
  echo ""
  echo "==> SKIP msrv check (rustup toolchain 1.85 not installed; CI enforces)"
fi

if [[ "$SKIP_DENY" -eq 0 ]]; then
  # Match CI: --workspace, not --all-features (iota-live optional / Stardust advisories).
  step "cargo-deny check --workspace"
  if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny --workspace check
  else
    echo "ERROR: cargo-deny not installed (CI runs it)." >&2
    echo "  cargo install cargo-deny --locked" >&2
    echo "  or re-run with --skip-deny" >&2
    fail=1
  fi
else
  echo ""
  echo "==> cargo-deny SKIPPED (--skip-deny)"
fi

if [[ "$RUN_SEC" -eq 1 ]]; then
  step "host security suite"
  "$ROOT/scripts/run-security-tests.sh"
fi

if [[ "$fail" -ne 0 ]]; then
  echo ""
  echo "ci-local FAIL"
  exit 1
fi

echo ""
echo "ci-local PASS (matches CI rust job)"
