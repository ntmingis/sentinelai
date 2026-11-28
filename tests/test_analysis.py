import unittest

import numpy as np

from sentinelai import analysis as an
from sentinelai.split import DESIGN_AWARE_FEATURES
from sentinelai.features import FEATURES

try:
    import scipy  # noqa: F401
    HAVE_SCIPY = True
except ImportError:
    HAVE_SCIPY = False


class TestAnalysis(unittest.TestCase):
    def test_groups_partition_pre_e4(self):
        pre = sorted(f"f_{k}" for k in FEATURES if f"f_{k}" not in DESIGN_AWARE_FEATURES)
        self.assertEqual(sorted(an.VOLUME + an.INDICATOR), pre)
        self.assertFalse(set(an.VOLUME) & set(an.INDICATOR))

    def test_pr_points(self):
        pts = an.pr_points([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1])
        self.assertEqual(pts[0], (0.9, 1.0, 0.5))
        self.assertEqual(pts[-1], (0.1, 0.5, 1.0))
        self.assertLessEqual(len(an.pr_points(np.r_[np.ones(300), np.zeros(300)], np.arange(600.0), n_max=50)), 50)

    @unittest.skipUnless(HAVE_SCIPY, "scipy not installed")
    def test_spearman(self):
        self.assertAlmostEqual(an.spearman([1, 2, 3, 4], [10, 20, 30, 40]), 1.0)
        self.assertAlmostEqual(an.spearman([1, 2, 3, 4], [4, 3, 2, 1]), -1.0)


if __name__ == "__main__":
    unittest.main()


class TestPerImage(unittest.TestCase):
    def test_per_image_thresholds(self):
        val = np.r_[np.linspace(0, 1, 100), np.linspace(10, 11, 100)]        # image b runs "hotter"
        vimg = ["a"] * 100 + ["b"] * 100 + []
        a, thr = an.per_image_alerts(val, vimg, [1.5, 1.5, 0.5], ["a", "b", "c"], 0.01)
        # a: 1.5 > its own threshold (~1.0); b: 1.5 << its own (~11); c (unseen image) uses the global
        # threshold, which the hot image b pushes to ~11 -> not alerted
        self.assertEqual(a.tolist(), [True, False, False])
        self.assertGreater(thr["c"], 10)
        self.assertLess(thr["a"], thr["b"])
        small = an.per_image_alerts(val[:10], ["a"] * 10, [0.95], ["a"], 0.01)[1]
        self.assertEqual(small["a"], an.threshold_at_budget(val[:10], 0.01))  # < MIN_VAL -> global


class TestImages(unittest.TestCase):
    def test_docker_run_image(self):
        from sentinelai.images import docker_run_image
        self.assertEqual(docker_run_image("docker run -d --name falco-lab-target --network falco-lab falco-lab-target:latest"),
                         "falco-lab-target")
        self.assertEqual(docker_run_image("docker run --rm --tmpfs /dev/shm:rw,exec ubuntu:22.04 bash -c x"), "ubuntu")
        self.assertEqual(docker_run_image("docker run --name=x registry.local/lab/nginx@sha256:abc"), "nginx")
        self.assertIsNone(docker_run_image("docker exec t id"))


class TestR16(unittest.TestCase):
    def test_rate_features(self):
        cols = ["f_n_events", "f_n_exec", "f_exe_tmp", "f_max_fanout", "f_exec_per_proc"]
        r = {"f_n_events": "10", "f_n_exec": "4", "f_exe_tmp": "1", "f_max_fanout": "3", "f_exec_per_proc": "2"}
        self.assertEqual(an.rate_features(r, cols, an.STRUCTURAL[1:2] + ["f_exec_per_proc"]), [0.4, 0.1, 3.0, 2.0])
        self.assertEqual(an.rate_features(r, cols, ["f_exec_per_proc"]), [0.4, 0.1, 2.0])
        self.assertEqual(an.rate_features(dict(r, f_n_events="0"), cols, []), [0.0, 0.0])

    def test_verdict_order(self):
        self.assertTrue(an.verdict_d039(200, 224, 7, 0.9, 0.83, 0.95).startswith("INCONCLUSIVE"))
        self.assertTrue(an.verdict_d039(60, 224, 7, 0.5, 0.83, 0.3).startswith("REFUTES"))
        self.assertIn("matches baseline", an.verdict_d039(60, 224, 7, 0.9, 0.83, 0.3))
        self.assertTrue(an.verdict_d039(9, 224, 7, 0.5, 0.83, 0.3).startswith("M2 conclusion stands"))


class TestFindings(unittest.TestCase):
    def _summary(self):
        abl = lambda n, k, pr: {"features": n, "n_features": k, "dev_pr_auc": pr, "dev_recall_at_1pct_val_fp": 0.03,
                                "dev_fp_rate (biased)": 0.01,
                                "dev_recall_at_val_fp_budget": {"1%": 0.03, "5%": 0.05, "10%": 0.9, "20%": 0.9}}
        h = {k: {"f_n_exec": 0.9, "f_n_events": 0.9, "f_n_procs": 0.9, "indicator_count": 0.5} for k in ("benign", "positive")}
        h.update(median_n_exec={"dev_benign": 1.0, "dev_positive": 3.0, "val_top_1pct": 14.0},
                 val_windows_at_or_above_threshold=[{"negative_sources": "e2", "workload": "build"}])
        v = {"variant": "V", "n_features": 26, "dev_pr_auc": 0.7, "recall_1pct_wilson": [0.05, 0.12], "recall_1pct_k": 18,
             "dev_recall_at_val_fp_budget": {"1%": 0.08, "5%": 0.5, "10%": 0.9, "20%": 0.9},
             "spearman_score_n_exec_dev_benign": 0.98, "verdict_D039": "INCONCLUSIVE"}
        return {"n_dev_pos": 224, "n_dev_neg": 950, "fp_budget": 0.01, "H1_busyness": h,
                "FN_by_family": [{"family": "memfd", "n": 3, "B_alerts": 0, "baseline_alerts": 3,
                                  "median_score_percentile_vs_val": 0.9, "share_with_any_indicator": 1.0, "median_n_exec": 2.0}],
                "FP_by_source": [{"negative_sources": "e2", "workload": "build", "n": 2}],
                "ablation": [abl("pre_e4 (all)", 30, 0.4992), abl("volume only", 14, 0.498), abl("indicator only", 16, 0.65),
                             abl("baseline_rule (10 indicators, no learning)", 10, 0.75)],
                "R15_per_image": {"variants": [{"variant": "V3a", "dev_recall_at_val_fp_budget": {"1%": 0.0, "5%": 0.1, "10%": 0.9, "20%": 0.9}}]},
                "R16_falsification": {"B_recall_1pct_k": 7, "B_recall_1pct_wilson": [0.015, 0.063], "baseline_rule_recall": 0.83,
                                      "variants": [v], "posthoc_dev_benign": {"n": 950, "n_events_eq_n_exec": 950,
                                      "n_events_eq_1": 857, "n_exec_ge_2": 93, "dev_positive_n_exec_ge_2": 197}}}

    def test_numbers_follow_summary(self):
        from sentinelai.findings import render
        s = self._summary()
        a = render(s, "0" * 64)
        self.assertIn("0.4992", a)
        self.assertIn("857/950", a)
        s["ablation"][0]["dev_pr_auc"] = 0.1234
        s["R16_falsification"]["posthoc_dev_benign"]["n_events_eq_1"] = 777
        b = render(s, "0" * 64)
        self.assertNotIn("0.4992", b)
        self.assertIn("0.1234", b)
        self.assertIn("777/950", b)
        self.assertTrue(b.startswith("<!-- generated"))
