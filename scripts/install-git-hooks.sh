#!/usr/bin/env bash
# Point this repo at versioned hooks under scripts/git-hooks/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOOKS="$ROOT/scripts/git-hooks"

chmod +x "$HOOKS/pre-commit" "$HOOKS/pre-push" "$ROOT/scripts/ci-local.sh"
git -C "$ROOT" config core.hooksPath scripts/git-hooks

echo "Installed: core.hooksPath=scripts/git-hooks"
echo "  pre-commit → cargo fmt --check"
echo "  pre-push   → ./scripts/ci-local.sh"
echo "Bypass: AXIOM_SKIP_HOOKS=1 git commit|push ..."
