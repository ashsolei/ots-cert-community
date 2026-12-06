import json
import subprocess
import sys
import unittest
from pathlib import Path


class BenchmarkTest(unittest.TestCase):
    def test_both_series_and_pairing(self):
        run = subprocess.run([sys.executable, "-m", "round4.benchmark", "--samples", "2",
                              "--large-samples", "1", "--warmups", "1"],
                             cwd=Path(__file__).resolve().parents[1],
                             check=True, capture_output=True, text=True)
        report = json.loads(run.stdout)
        small, large = (report["message_bytes"][key] for key in ("1024", "65536"))
        self.assertEqual(len(small), 7)
        self.assertEqual(set(large), {"ADJUSTED", "HINT", "SEARCH"})
        for series, count in ((small, 2), (large, 1)):
            self.assertTrue(all(row["samples"] == count for row in series.values()))
            self.assertEqual(series["SEARCH"]["signature_bytes_max"] + 1,
                             series["HINT"]["signature_bytes_min"])
            self.assertLessEqual(series["SEARCH"]["hypotheses_max"], 32)
            self.assertGreaterEqual(series["SEARCH"]["hypotheses_median"], 1)
