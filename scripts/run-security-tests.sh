#!/usr/bin/env bash
# Host-side security checks mapped to SEC-003..010
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
echo "SEC-003/004 axsign..."
cargo test -q -p axsign --lib
echo "SEC-005/006 axota..."
cargo test -q -p axota --lib
echo "SEC-007 axverify..."
"$ROOT/scripts/sec-007-event-gap.sh"
echo "SEC-008 key DAC / softkey ban..."
"$ROOT/scripts/sec-008-key-perms.sh"
echo "SEC-008b prod softkey absent (repo drop-ins)..."
"$ROOT/scripts/sec-008b-prod-softkey-absent.sh"
echo "SEC-008b self-test (commented-out ban)..."
"$ROOT/scripts/sec-008b-prod-softkey-absent.sh" --self-test
echo "SEC-009 (host reminder if not guest)..."
"$ROOT/scripts/sec-009-ro-rootfs.sh"
echo "SEC-010 offline order..."
"$ROOT/scripts/sec-010-offline-order.sh"
echo "SEC-011 enforcement boundary..."
"$ROOT/scripts/sec-011-enforcement-boundary.sh"
echo "SEC-013 mavlink-udp reject..."
"$ROOT/scripts/sec-013-mavlink-reject.sh"
echo "AXIOM-SEC-002 single audit writer (axld IPC)..."
"$ROOT/scripts/axsec-002-prod-units.sh"
"$ROOT/scripts/axsec-002-prod-units.sh" --self-test
"$ROOT/scripts/axsec-002-prod-units-restart.sh"
echo "AXIOM-SEC-003 operator command authority..."
"$ROOT/scripts/axsec-003-prod-operator-keys.sh"
"$ROOT/scripts/axsec-003-prod-operator-keys.sh" --self-test
echo "AXIOM-SEC-004 production ingress is explicit..."
"$ROOT/scripts/axsec-004-prod-ingress.sh"
"$ROOT/scripts/axsec-004-prod-ingress.sh" --self-test
echo "AXIOM-SEC-006 prod rollback counter policy..."
"$ROOT/scripts/axsec-006-prod-rollback-policy.sh"
"$ROOT/scripts/axsec-006-prod-rollback-policy.sh" --self-test
echo "AXIOM-SEC-012 prod key separation..."
"$ROOT/scripts/axsec-012-prod-key-separation.sh"
"$ROOT/scripts/axsec-012-prod-key-separation.sh" --self-test
echo "AXIOM-SEC-011 sshd posture fixtures..."
"$ROOT/scripts/axsec-011-sshd-posture.sh" --self-test
echo "AXIOM-SEC-013 prod softkey ban required..."
"$ROOT/scripts/axsec-013-prod-softkey-ban.sh"
"$ROOT/scripts/axsec-013-prod-softkey-ban.sh" --self-test
echo "AXIOM-SEC-014 prod FIT signing..."
"$ROOT/scripts/axsec-014-prod-fit-signing.sh"
"$ROOT/scripts/axsec-014-prod-fit-signing.sh" --self-test
echo "Host SEC suite OK (device: SEC-001/002 scripts; SEC-009 guest tick)"
