"""Tests for sentinelai.experiment_c_posthoc (D-130 KHÁM PHÁ)."""
import os
import unittest

from sentinelai import experiment_c as XC
from sentinelai import experiment_c_posthoc as XP
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy


@requires("out_split")
class TestExperimentCPosthoc(unittest.TestCase):
    def setUp(self):
        self.result_path = os.path.join(XC.BENCH, "2026-11-16_experiment-c.json")
        self.assertTrue(os.path.exists(self.result_path), "experiment C result JSON must exist")
        tasks, ctx = XP.load_context("out", XC.TASKS_C)
        with open(self.result_path, encoding="utf-8") as fh:
            import json
            result = json.load(fh)
        self.res = XP.analyse("out", result, tasks, ctx)

    def test_cross_checks_all_pass(self):
        for k, v in self.res["cross_check"].items():
            self.assertTrue(v, f"Cross-check {k} must pass")

    def test_near_match_breakdown(self):
        nm = self.res["near_match_analysis"]
        self.assertEqual(nm["n_obs_total"], 2257)
        self.assertEqual(nm["n_obs_ok_registered"], 2061)
        self.assertEqual(nm["obs_verified_rate_registered"], 0.9132)
        self.assertGreater(nm["obs_verified_rate_format_normalized"], nm["obs_verified_rate_registered"])

    def test_h1_analysis(self):
        h1 = self.res["h1_analysis"]
        self.assertEqual(h1["total_h1_obs"], 34)
        self.assertEqual(h1["in_other_incident"], 34)
        self.assertEqual(h1["fabricated_nonexistent_ids"], 0)
        self.assertEqual(h1["in_clean_sessions"], 0)

    def test_padding_analysis(self):
        pad = self.res["padding_analysis"]
        self.assertEqual(pad["n_submissions"], 746)
        self.assertEqual(pad["submissions_with_10"], 1)

    def test_rendering(self):
        md = XP.render(self.res)
        self.assertIn("Thí nghiệm C — Phân tích KHÁM PHÁ", md)
        self.assertIn("Near-match Analysis", md)
        self.assertIn("Citations of other incidents", md)
        self.assertIn("Observation padding", md)


if __name__ == "__main__":
    unittest.main()
