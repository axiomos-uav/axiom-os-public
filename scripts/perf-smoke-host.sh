#!/usr/bin/env bash
# Host perf smoke baselines (measure only; no hard fail thresholds).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
N="${AXIOM_PERF_N:-1000}"
EVIDENCE_DIR="${AXIOM_PERF_OUT:-$ROOT/perf-out}"
mkdir -p "$EVIDENCE_DIR"
OUT="$EVIDENCE_DIR/last-host-run.txt"

cd "$ROOT/rust"
export AXIOM_PERF_N="$N"
export AXIOM_ALLOW_SOFTKEY=1

{
  echo "# host perf smoke $(date -u +%Y-%m-%dT%H:%MZ) N=$N"
  cargo run -q -p axsign --example perf_smoke_axsign
  cargo run -q -p axld --example perf_smoke_axld
} | tee "$OUT"

# Keep SUMMARY.md as latest one-liner pointers (committed).
{
  echo "# Perf smoke (host)"
  echo
  echo "Last run: see \`last-host-run.txt\` (local; may be gitignored)."
  echo "Re-run: \`./scripts/perf-smoke-host.sh\` (optional \`AXIOM_PERF_N=5000\`)."
  echo
  echo '```'
  cat "$OUT"
  echo '```'
} > "$EVIDENCE_DIR/SUMMARY.md"

echo "perf-smoke-host PASS (baselines written)"
