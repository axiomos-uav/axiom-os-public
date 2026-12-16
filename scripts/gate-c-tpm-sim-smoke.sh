#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
cargo test -q -p axkey --features tpm2 --lib tpm2::tests::tpm_sim_roundtrip_sign -- --exact
echo "Gate C TPM sim smoke OK"
