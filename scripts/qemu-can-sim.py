#!/usr/bin/env python3
"""QEMU CAN simulator: signed-frame-only semantics for EV profile dev without hardware.

S-EV Cluster 2. This simulates the CAN bus in-process (no kernel vcan, no
root) so signed-frame-only behaviour and a perf baseline can be exercised on
any host. ``--can-if`` is the interface label recorded in output/perf JSON;
a real SocketCAN binding is Cluster 3 (``axsign --ingress can``).

Crypto note (deliberate deviation, documented): axsign signs with Ed25519.
This simulator must run dependency-free (no cryptography/nacl on the host),
so it authenticates frames with HMAC-SHA256 over the same bound fields
(``can_id ‖ payload ‖ nonce ‖ ts``). It reproduces the *bus semantics* —
unsigned dropped, replay dropped, cross-ID replay fails because the ID is
bound — not cryptographic equivalence with axsign. Perf numbers therefore
measure simulator overhead shape, never target sign/verify latency
(GAP-PERF-01 target numbers are Cluster 6 / bench work).

Output tokens (one per frame, grep-able): ``SIGNED_OK``,
``UNSIGNED_DROPPED`` (with ``--reject-unsigned``), ``UNSIGNED_FORWARDED``
(without it — the insecure contrast mode), ``REPLAY_DROPPED``, and a final
``PERF sign_ms=<float> verify_ms=<float>`` line.
"""
import argparse
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

CAN_ID = 0x321  # example Class-A propulsion-request ID (profile §5.1)


def mac(key: bytes, can_id: int, payload: bytes, nonce: int, ts: int) -> bytes:
    msg = struct.pack("<I", can_id) + payload + struct.pack("<Qq", nonce, ts)
    return hmac.new(key, msg, hashlib.sha256).digest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--can-if", default="vcan0",
                    help="CAN interface label (simulated bus; default vcan0)")
    ap.add_argument("--frames", type=int, default=1000,
                    help="number of frames to generate (default 1000)")
    ap.add_argument("--reject-unsigned", action="store_true",
                    help="drop unsigned frames instead of forwarding them")
    ap.add_argument("--sign-with", help="file holding simulator key bytes")
    ap.add_argument("--inject-unsigned", action="store_true",
                    help="test hook: generated frames carry no MAC")
    ap.add_argument("--inject-replay", action="store_true",
                    help="test hook: re-inject frame 0 after the run")
    ap.add_argument("--perf-out", help="write perf JSON to this path")
    args = ap.parse_args()

    if args.frames < 1:
        ap.error("--frames must be >= 1")
    if args.sign_with:
        try:
            key = Path(args.sign_with).read_bytes()
        except OSError as e:
            print(f"cannot read --sign-with key: {e}", file=sys.stderr)
            return 2
        if not key:
            print("--sign-with key file is empty", file=sys.stderr)
            return 2
    else:
        key = os.urandom(32)  # ephemeral sim key; signer and receiver share it

    ts = int(time.time())
    sign_ms = verify_ms = total_ms = 0.0
    signed_ok = unsigned_dropped = unsigned_forwarded = replay_dropped = 0
    last_nonce = 0
    first_frame = None

    def receive(can_id, payload, nonce, tag):
        """Receiver (egress VCU stand-in): verify, then nonce-window check."""
        nonlocal last_nonce, signed_ok, unsigned_dropped
        nonlocal unsigned_forwarded, replay_dropped
        t0 = time.perf_counter()
        if tag is None:
            if args.reject_unsigned:
                unsigned_dropped += 1
                print("UNSIGNED_DROPPED")
            else:
                unsigned_forwarded += 1
                print("UNSIGNED_FORWARDED")
            return time.perf_counter() - t0, 0.0
        expected = mac(key, can_id, payload, nonce, ts)
        ok = hmac.compare_digest(expected, tag)
        verify_elapsed = time.perf_counter() - t0
        if not ok:
            # bad MAC (incl. cross-ID replay): same fail-closed drop as unsigned
            if args.reject_unsigned:
                unsigned_dropped += 1
                print("UNSIGNED_DROPPED")
            else:
                unsigned_forwarded += 1
                print("UNSIGNED_FORWARDED")
            return verify_elapsed, 0.0
        if nonce <= last_nonce:
            replay_dropped += 1
            print("REPLAY_DROPPED")
            return verify_elapsed, 0.0
        last_nonce = nonce
        signed_ok += 1
        print("SIGNED_OK")
        return verify_elapsed, 0.0

    start = time.perf_counter()
    for i in range(args.frames):
        nonce = i + 1
        payload = b"EVSIM" + struct.pack("<I", i)
        t0 = time.perf_counter()
        tag = None if args.inject_unsigned else mac(key, CAN_ID, payload, nonce, ts)
        sign_ms += (time.perf_counter() - t0) * 1000.0
        if first_frame is None:
            first_frame = (CAN_ID, payload, nonce, tag)
        verify_ms += receive(CAN_ID, payload, nonce, tag)[0] * 1000.0

    if args.inject_replay and first_frame is not None and first_frame[3] is not None:
        verify_ms += receive(*first_frame)[0] * 1000.0

    total_ms = (time.perf_counter() - start) * 1000.0
    print(f"PERF sign_ms={sign_ms:.3f} verify_ms={verify_ms:.3f}")

    if args.perf_out:
        report = {
            "can_if": args.can_if,
            "frames": args.frames,
            "signed_ok": signed_ok,
            "unsigned_dropped": unsigned_dropped,
            "unsigned_forwarded": unsigned_forwarded,
            "replay_dropped": replay_dropped,
            "reject_unsigned": args.reject_unsigned,
            "sign_ms": round(sign_ms, 3),
            "verify_ms": round(verify_ms, 3),
            "total_ms": round(total_ms, 3),
            "crypto": "hmac-sha256 (simulator stand-in; axsign uses Ed25519)",
        }
        out = Path(args.perf_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
