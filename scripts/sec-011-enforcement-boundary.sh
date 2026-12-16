#!/usr/bin/env bash
# SEC-011: host unsigned/replay reject proof.
# The written boundary note is not part of this source tree; the proof is the axsign tests.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
cargo test -q -p axsign --lib
echo "SEC-011 PASS (axsign reject tests)"
