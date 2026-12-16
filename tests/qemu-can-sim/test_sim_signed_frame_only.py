"""Signed-frame-only semantics for scripts/qemu-can-sim.py (S-EV Cluster 2).

Stdlib unittest so the suite runs without pytest installed; pytest also
discovers these TestCase classes unchanged.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIM = ROOT / "scripts" / "qemu-can-sim.py"


def run_sim(args, expect_rc=0):
    result = subprocess.run(
        [sys.executable, str(SIM), *args],
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != expect_rc:
        raise AssertionError(
            f"sim exited {result.returncode} (want {expect_rc})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


class TestSignedFrameOnly(unittest.TestCase):
    def test_sim_drops_unsigned_frame(self):
        # simulator with --reject-unsigned must drop an unsigned CAN frame
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "sim.key"
            key.write_bytes(b"test-key-material-not-for-production")
            result = run_sim([
                "--reject-unsigned", "--frames", "1",
                "--inject-unsigned", "--sign-with", str(key),
            ])
        self.assertIn("UNSIGNED_DROPPED", result.stdout)
        self.assertNotIn("SIGNED_OK", result.stdout)

    def test_sim_accepts_signed_frames(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "sim.key"
            key.write_bytes(b"test-key-material-not-for-production")
            result = run_sim([
                "--reject-unsigned", "--frames", "3", "--sign-with", str(key),
            ])
        self.assertEqual(result.stdout.count("SIGNED_OK"), 3)
        self.assertNotIn("UNSIGNED_DROPPED", result.stdout)

    def test_sim_drops_replayed_frame(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "sim.key"
            key.write_bytes(b"test-key-material-not-for-production")
            result = run_sim([
                "--reject-unsigned", "--frames", "2",
                "--inject-replay", "--sign-with", str(key),
            ])
        self.assertIn("REPLAY_DROPPED", result.stdout)
        self.assertEqual(result.stdout.count("SIGNED_OK"), 2)

    def test_unsigned_forwarded_without_reject_flag(self):
        # contrast case: without --reject-unsigned the insecure mode is visible
        result = run_sim(["--frames", "1", "--inject-unsigned"])
        self.assertIn("UNSIGNED_FORWARDED", result.stdout)


if __name__ == "__main__":
    unittest.main()
