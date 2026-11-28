import json
import math
import os
import tempfile
import unittest

import numpy as np

from sentinelai import evaluate as ev

try:
    from sklearn.metrics import average_precision_score
    HAVE_SK = True
except ImportError:
    HAVE_SK = False


class TestStats(unittest.TestCase):
    def test_ap_hand_computed(self):
        # ranks: 1(+) 0.8(-) 0.6(+) 0.4(-): AP = 0.5*1 + 0.5*(2/3)
        self.assertAlmostEqual(ev.average_precision([1, 0, 1, 0], [1, .8, .6, .4]), 0.5 + 1 / 3)
        self.assertEqual(ev.average_precision([1, 1, 0], [3, 2, 1]), 1.0)
        self.assertTrue(math.isnan(ev.average_precision([0, 0], [1, 2])))

    def test_ap_ties_grouped(self):
        # all tied: AP = prevalence
        self.assertAlmostEqual(ev.average_precision([1, 0, 0, 0], [1, 1, 1, 1]), 0.25)

    @unittest.skipUnless(HAVE_SK, "scikit-learn not installed")
    def test_ap_matches_sklearn(self):
        rng = np.random.default_rng(3)
        for _ in range(20):
            y = rng.integers(0, 2, 200)
            y[0] = 1
            s = rng.integers(0, 10, 200).astype(float)       # many ties on purpose
            self.assertAlmostEqual(ev.average_precision(y, s), average_precision_score(y, s), places=10)

    def test_wilson(self):
        lo, hi = ev.wilson(0, 4)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.49, places=2)       # matches the P0 report's 0/4 -> [0.00, 0.49]
        lo, hi = ev.wilson(1, 4)
        self.assertAlmostEqual(lo, 0.05, places=2)
        self.assertAlmostEqual(hi, 0.70, places=2)       # P0: 1/4 -> [0.05, 0.70]

    def test_cluster_bootstrap_respects_clusters(self):
        # 2 variants: one fully detected, one never -> recall CI must span ~0..1, not shrink with n
        y = np.ones(200, dtype=int)
        cl = np.array(["v1"] * 100 + ["v2"] * 100)
        hit = np.array([1] * 100 + [0] * 100, dtype=bool)
        lo, hi = ev.cluster_bootstrap(y, cl, lambda i: float(hit[i].mean()), n_boot=500)
        self.assertLessEqual(lo, 0.01)
        self.assertGreaterEqual(hi, 0.99)
        a = ev.cluster_bootstrap(y, cl, lambda i: float(hit[i].mean()), n_boot=200)
        b = ev.cluster_bootstrap(y, cl, lambda i: float(hit[i].mean()), n_boot=200)
        self.assertEqual(a, b)                           # deterministic (fixed seed)

    def test_container_hours(self):
        w = [{"run_id": "r", "scope": "c1", "t_start_ns": str(0)},
             {"run_id": "r", "scope": "c1", "t_start_ns": str(3600 * 10**9)},
             {"run_id": "r", "scope": "c2", "t_start_ns": str(0)}]
        self.assertAlmostEqual(ev.container_hours(w), 1 + 2 * 15 / 3600)


class TestConfigColumns(unittest.TestCase):
    def rows(self):
        base = {"meta_falco_alerts": "0", "meta_falco_max_priority": "-1", "_max_prio_warn": -1,
                "alert__iforest__pre_e4": "0", "score__iforest__pre_e4": "0.4",
                "alert__iforest__full": "0", "score__iforest__full": "0.4",
                "alert__baseline_rule": "0", "score__baseline_rule": "0"}
        r1 = dict(base, meta_falco_alerts="2", meta_falco_max_priority="2")       # Notice only
        r2 = dict(base, alert__iforest__pre_e4="1", score__iforest__pre_e4="0.9")
        r3 = dict(base, meta_falco_alerts="1", meta_falco_max_priority="5", _max_prio_warn=5)
        return [r1, r2, r3, dict(base)]

    def test_or_fusion_and_warn_filter(self):
        cols = ev.config_columns(self.rows(), np.array([0.1, 0.2, 0.5, 0.8]))
        self.assertEqual(cols["A"][0].tolist(), [True, False, True, False])
        self.assertEqual(cols["A_warn"][0].tolist(), [False, False, True, False])
        self.assertEqual(cols["B"][0].tolist(), [False, True, False, False])
        self.assertEqual(cols["C"][0].tolist(), [True, True, True, False])
        self.assertEqual(cols["C_warn"][0].tolist(), [False, True, True, False])
        # C score: max(val-ECDF of B, (prio+1)/8); B 0.9 above every val score -> 1.0
        self.assertAlmostEqual(cols["C"][1][1], 1.0)
        self.assertAlmostEqual(cols["C"][1][2], 6 / 8)
        self.assertAlmostEqual(cols["C"][1][3], 0.5)       # B 0.4 -> 2/4 of val <= 0.4


class TestAttribution(unittest.TestCase):
    def test_attribution_alert(self):
        out = ev.attribution_alert([1, 1, 0, 0], [1, 1, 1, 0], [1, 0, 0, 0])
        self.assertEqual(out.tolist(), [True, False, True, False])   # pos needs attribution; neg FP kept

    def test_evaluate_without_score(self):
        m = ev.evaluate([1, 0], [1, 0], None, ["v", "r"], 1.0, [])
        self.assertTrue(math.isnan(m["pr_auc"]))
        self.assertEqual(m["recall"], 1.0)


class TestHistory(unittest.TestCase):
    def test_append_history(self):
        m = ev.evaluate([1, 0], [1, 0], [1, 0], ["v", "r"], 1.0, [2.0])
        res = {"subsets": {"main_falco_runs": {"table": {"A": m, "B": m}}, "all_test_runs": {"table": {"B": m}}}}
        dev_only = {"subsets": {"dev": {"table": {"B": m}}}}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "h.csv")
            self.assertEqual(ev.append_history(dev_only, p, "dev"), 1)            # no D row without a test look
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bench", "history.csv")
            self.assertEqual(ev.append_history(res, p, "first", date="2026-11-11"), 4)   # A, B, B(all), D
            self.assertEqual(ev.append_history(res, p, "second", date="2026-11-12"), 4)
            with open(p) as fh:
                rows = list(__import__("csv").DictReader(fh))
            self.assertEqual(len(rows), 8)                           # header written once
            self.assertEqual(rows[0]["recall"], "1.0000")
            self.assertEqual(rows[3]["config"], "D")
            self.assertEqual(len(rows[0]["code_version"]), 12)


class TestEvaluate(unittest.TestCase):
    def test_metrics(self):
        y = [1, 1, 0, 0, 0, 0]
        alert = [1, 0, 1, 0, 0, 0]
        score = [.9, .1, .8, .2, .3, .05]
        m = ev.evaluate(y, alert, score, ["v1", "v2", "r", "r", "r", "r"], 2.0, [1.0, 3.0])
        self.assertEqual((m["tp"], m["fp"], m["recall"], m["precision"], m["fp_rate"]), (1, 1, 0.5, 0.5, 0.25))
        self.assertEqual(m["fp_per_container_hour"], 0.5)
        self.assertEqual(m["latency_s_median"], 2.0)


if __name__ == "__main__":
    unittest.main()


class TestRulesetSubsets(unittest.TestCase):
    def test_predicates_partition_the_real_sensor_table(self):
        import csv as _csv
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "config", "run_sensors.csv")) as fh:
            all_rows = list(_csv.DictReader(fh))
        rows = [r for r in all_rows if "20261104" in r["run_id"] and r["falco_running"] == "yes"
                and not r["run_id"].startswith(ev.E8_PREFIX)]       # E8 is filtered out before these subsets
        e8 = [r["run_id"] for r in all_rows if r["run_id"].startswith(ev.E8_PREFIX)]
        for prefix in ev.E8_CONDITION_SUBSETS.values():
            self.assertEqual(sum(r.startswith(prefix) for r in e8), 1)   # one run per E8 condition
        hits = {r["run_id"]: [n for n, p in ev.RULESET_SUBSETS.items() if p(r)] for r in rows}
        self.assertTrue(all(len(v) == 1 for v in hits.values()), hits)        # exactly one ruleset each
        self.assertEqual(sorted(k for k, v in hits.items() if v == ["ruleset_default_community_v1"]),
                         ["e1_default_20261104_201220_rc4_e6commv1", "e2_default_20261104_203543_rc4_e6commv1"])
        self.assertEqual([k for k, v in hits.items() if v == ["ruleset_default"]],
                         ["e1_default_20261104_204050_rc4_e9_apparmor_default"])


class TestE8Helpers(unittest.TestCase):
    def test_variant_state_and_cp(self):
        self.assertEqual(ev.variant_state([True] * 5), "direct")
        self.assertEqual(ev.variant_state([False] * 5), "miss")
        self.assertEqual(ev.variant_state([True, False]), "mixed")
        self.assertAlmostEqual(ev.cp_upper_k0(8), 0.3123, places=4)     # 1 - 0.05**(1/8)
