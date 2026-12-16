"""Perf-baseline shape for scripts/qemu-can-sim.py (S-EV Cluster 2).

Stdlib unittest so the suite runs without pytest installed; pytest also
discovers these TestCase classes unchanged.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIM = ROOT / "scripts" / "qemu-can-sim.py"


class TestSimPerfBaseline(unittest.TestCase):
    def test_sim_perf_baseline_records_rates(self):
        # AXIOM_PERF_N=1000 equivalent; writes perf JSON to a temp path
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "ev-perf.json"
            result = subprocess.run(
                [sys.executable, str(SIM),
                 "--frames", "1000", "--perf-out", str(out)],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PERF", result.stdout)
            data = json.loads(out.read_text())
        self.assertEqual(data["frames"], 1000)
        self.assertEqual(data["signed_ok"], 1000)
        self.assertGreater(data["sign_ms"], 0)
        self.assertGreater(data["verify_ms"], 0)


if __name__ == "__main__":
    unittest.main()
