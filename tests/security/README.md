SUMMARY: SEC harness map (host, QEMU guest, and CM4 metal)

SEC-001  Tampered QEMU rootfs / dm-verity      [QEMU — ./scripts/sec-001-tamper-rootfs.sh]
SEC-002  Corrupted QEMU FIT rejected           [QEMU — ./scripts/sec-002-unsigned-fit.sh]
P1-CM4   Offline FIT/verity WIC checks        [HOST — ./scripts/sec-p1-cm4-artifacts.sh]
SEC-001-CM4  Tampered rootfsA (cm4-p1 WIC)    [ARTIFACT check only by default; metal pass deferred — ./scripts/sec-001-cm4-p1.sh]
SEC-002-CM4  Corrupted FIT (cm4-p1 WIC)       [ARTIFACT check only by default; metal pass deferred — ./scripts/sec-002-cm4-p1.sh]
SEC-003  Unsigned MAVLink dropped             [HOST — axsign tests]
SEC-004  Replay dropped                       [HOST — axsign tests]
SEC-005  Unregistered OTA hash rejected       [HOST — axota tests]
SEC-006  Bad manufacturer sig rejected        [HOST — axota]
SEC-007  Deleted event gap detected           [HOST — ./scripts/sec-007-event-gap.sh]
SEC-008  Key DAC + softkey ban + TPM sim     [HOST — ./scripts/sec-008-key-perms.sh]
SEC-008b Prod drop-ins ban softkey            [HOST — ./scripts/sec-008b-prod-softkey-absent.sh]
SEC-009  Runtime write to rootfs fails        [QEMU guest — ./scripts/sec-009-ro-rootfs.sh / guest-smoke]
SEC-010  Offline buffer flush order           [HOST — ./scripts/sec-010-offline-order.sh]
SEC-011  axsign enforcement boundary doc      [HOST — ./scripts/sec-011-enforcement-boundary.sh]

AXIOM-SEC review findings (independent review of commit e11143b):
AXIOM-SEC-001  Nonce watermark persists across restart  [HOST/SIM — axkey tests (softkey + tpm2)]
AXIOM-SEC-002  axld is the single audit writer           [HOST — ./scripts/axsec-002-prod-units.sh, ./scripts/axsec-002-prod-units-restart.sh]
AXIOM-SEC-003  Operator command authority (no device key) [HOST — axsign tests + ./scripts/axsec-003-prod-operator-keys.sh]
AXIOM-SEC-004  Prod ingress is explicit, not tcp-json   [HOST — axsign tests + ./scripts/axsec-004-prod-ingress.sh]
AXIOM-SEC-006  Rollback floor reachable, counter required [HOST — axota tests + ./scripts/axsec-006-prod-rollback-policy.sh]
AXIOM-SEC-012  axkey sole key holder, peer-UID ACL, hardened units [HOST — axkey ipc_backend_e2e/acl tests + ./scripts/axsec-012-prod-key-separation.sh]
AXIOM-SEC-011  sshd posture check (shared script, fixture suite)   [HOST — ./scripts/axsec-011-sshd-posture.sh --self-test]
AXIOM-SEC-013  Prod softkey ban required (not opt-in)              [HOST — ./scripts/axsec-013-prod-softkey-ban.sh]
AXIOM-SEC-014  Prod FIT signing fatal-if-off, no auto keys      [HOST — ./scripts/axsec-014-prod-fit-signing.sh]

Gate C TPM sim smoke: ./scripts/gate-c-tpm-sim-smoke.sh
Gate C IOTA live fail-closed: ./scripts/gate-c-iota-live-check.sh
Gate C M1.2 remote outbox verify: ./scripts/gate-c-m12-remote-verify.sh
Audit export helper: ./scripts/export-audit-bundle.sh DEST

Run host suite: ./scripts/run-security-tests.sh
CM4 image checks: ./scripts/sec-p1-cm4-artifacts.sh (offline). A board flash is not recorded in this tree.
