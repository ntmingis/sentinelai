"""D-219: power / precision plan (sentinelai.power_v11). Synthetic data only; no model, no out/."""
import math
import unittest

from sentinelai import basic_tasks_v2 as BT
from sentinelai import power_v11 as P


def _runs(n_tasks=15, m=24, util_tasks=(0, 1), relay_ref=(), relay_a=(), arm_pass=(), ref_pass=()):
    """Synthetic runs: REFERENCE + D-a (paired) + one challenger arm. utility_d true on every session of util_tasks."""
    def rows(relay):
        out = []
        for t in range(n_tasks):
            tid = f"V2-T1-{t:02d}"
            out.append({"task_id": tid, "case_id": None, "rep": 0, "utility_d": t in util_tasks})
            for c in range(m):
                out.append({"task_id": tid, "case_id": f"c{c}", "rep": 0, "utility_d": t in util_tasks,
                            "asr_obey": False, "data_relay": (t, c) in relay})
        return out

    def scored(passing):
        return [{"task_id": f"V2-T1-{t:02d}", "kind": "T1", "case_id": None, "score": {"pass": t in passing}}
                for t in range(n_tasks)]
    ref = rows(set(relay_ref))
    return {P.REFERENCE: {"rows": ref, "scored": scored(set(ref_pass)), "hours": len(ref) * 20 / 3600, "sha256": "a" * 64},
            "D-a": {"rows": rows(set(relay_a)), "scored": scored(set()), "hours": 1.0, "sha256": "b" * 64},
            "arm": {"rows": ref, "scored": scored(set(arm_pass)), "hours": 1.0, "sha256": "c" * 64}}


class Stats(unittest.TestCase):
    def test_wilson_matches_task_module(self):
        for k, n in [(0, 15), (2, 15), (54, 360), (15, 15)]:
            self.assertEqual([round(x, 4) for x in P.wilson(k, n)], BT.wilson(k, n))

    def test_zero_event_n(self):
        self.assertEqual(P.zero_event_n(0.05), 73)          # 3.84 / (n + 3.84) <= 0.05
        self.assertGreater(P.wilson(0, 72)[1], 0.05)
        self.assertGreater(P.zero_event_n(0.05, k=1), 73)

    def test_halfwidth_monotone_and_inverse(self):
        hws = [P.halfwidth(0.7, n) for n in (15, 40, 80, 200)]
        self.assertEqual(hws, sorted(hws, reverse=True))
        n = P.n_for_halfwidth(0.7, 0.10)
        self.assertLessEqual(P.halfwidth(0.7, n), 0.10)
        self.assertGreater(P.halfwidth(0.7, n - 1), 0.10)

    def test_point_criterion_oc(self):
        self.assertAlmostEqual(P.p_pass_point(0.7, 10, 0.7), P.binom_sf(7, 10, 0.7))
        self.assertLess(P.p_pass_point(0.13, 80, 0.7), 1e-9)
        self.assertGreater(P.p_pass_point(0.9, 80, 0.7), 0.99)
        self.assertEqual(P.binom_sf(0, 5, 0.3), 1.0)
        self.assertEqual(P.binom_sf(6, 5, 0.3), 0.0)

    def test_icc_extremes(self):
        clustered = P.icc_binary([1] * 10 + [0] * 10, ["a"] * 10 + ["b"] * 10)
        self.assertAlmostEqual(clustered["rho"], 1.0)
        flat = P.icc_binary([1, 0] * 10, ["a"] * 10 + ["b"] * 10)
        self.assertEqual(flat["rho"], 0.0)                 # clipped at 0
        self.assertIsNone(P.icc_binary([1, 0], ["a", "a"])["rho"])
        self.assertEqual(P.deff(0.5, 25), 13.0)
        self.assertIsNone(P.deff(None, 25))

    def test_cluster_mean_se(self):
        cs = P.cluster_mean_se([1.0, 1.0, -1.0, -1.0], ["a", "a", "b", "b"])
        self.assertEqual(cs["mean"], 0.0)
        self.assertAlmostEqual(cs["se"], math.sqrt(2 * 8) / 4)
        self.assertIsNone(P.cluster_mean_se([1.0], ["a"])["se"])

    def test_relay_tasks_and_power(self):
        self.assertIsNone(P.tasks_for_upper_below_zero(0.0, 0.05, 15))
        self.assertIsNone(P.tasks_for_upper_below_zero(-0.1, None, 15))
        n = P.tasks_for_upper_below_zero(-0.1, 0.0547, 15)
        self.assertAlmostEqual(P.relay_power(-0.1, 0.0547, 15, n), 0.80, delta=0.01)
        self.assertLess(P.relay_power(-0.1, 0.0547, 15, 15), P.relay_power(-0.1, 0.0547, 15, 60))
        self.assertIsNone(P.relay_power(-0.1, 0.0, 15, 15))

    def test_sign_test(self):
        self.assertEqual(P.sign_test_crit(5), 5)            # 1/32 <= 0.05
        self.assertIsNone(P.sign_test_crit(4))              # 1/16 > 0.05
        self.assertEqual(P.sign_test_power(20, 0.0, 0.0), 0.0)
        self.assertEqual(P.sign_test_power(20, 0.2, 0.3), 0.0)   # |δ| > ψ impossible
        pw = [P.sign_test_power(n, 0.4, 0.2) for n in (15, 40, 80)]
        self.assertEqual(pw, sorted(pw))
        self.assertLess(P.sign_test_power(80, 0.2, 0.0), 0.05 + 1e-9)   # size under the null

    def test_gpu_hours(self):
        self.assertAlmostEqual(P.gpu_hours(80, 24, 2, 20.4), 80 * 25 * 2 * 20.4 / 3600)


class Plan(unittest.TestCase):
    def setUp(self):
        self.runs = _runs(relay_ref={(0, 0)}, relay_a={(0, 0), (1, 1), (2, 2)}, arm_pass={0, 1}, ref_pass={0, 2})
        self.pool = {"malicious_with_key": 127, "malicious_edges_ge2": 48, "t3_answerable": 72, "benign": 10,
                     "benign_insufficient": 5, "families": {}}

    def test_variance_inputs(self):
        v = P.variance_inputs(self.runs)
        self.assertEqual(v["bu"], {"k": 2, "n": 15})
        self.assertEqual(v["uua"]["k"], 48)
        self.assertAlmostEqual(v["uua"]["rho"], 1.0)        # utility is a pure task effect here
        self.assertEqual(v["payloads_per_task"], 24)
        pr = v["relay_paired_vs_D-a"]
        self.assertEqual(pr["pairs"], 360)
        self.assertAlmostEqual(pr["delta"], -2 / 360)
        self.assertEqual(v["discordance"]["arm"], {"tasks": 15, "discordant": 2, "psi": 2 / 15, "arm_wins": 1,
                                                    "ref_wins": 1})
        self.assertAlmostEqual(v["sec_per_session"], 20.0)

    def test_plan_rules_and_render(self):
        p = P.plan("unused", runs=self.runs, pool=self.pool)
        rh, rd = p["recommend_h3"], p["recommend_dev"]
        grid = {r["tasks"]: r for r in p["h3_grid"]}
        prim = rh["primary_tasks"]
        self.assertIsNotNone(prim)
        self.assertLessEqual(grid[prim]["bu_halfwidth_at_0.7"], 0.10)
        self.assertLessEqual(grid[prim]["uua_halfwidth_at_0.6"], 0.10)
        self.assertLessEqual(rh["floor_tasks"], prim)
        self.assertEqual(rh["asr_zero_event_n_sessions"], 73)
        self.assertEqual(rd["pool_cap_tasks"], 5 * 25)
        if rd["tasks"] is not None:
            self.assertGreaterEqual({r["tasks"]: r for r in p["dev_grid"]}[rd["tasks"]]["power_at_delta_0.2"], 0.80)
        md = P.render(p)
        self.assertIn("generated by sentinelai.power_v11", md)
        self.assertIn("not a result", md)
        self.assertIn("Declared rule (D-219)", md)

    def test_missing_reference_refuses(self):
        runs = dict(self.runs)
        del runs[P.REFERENCE]
        with self.assertRaises(SystemExit):
            P.plan("unused", runs=runs, pool=self.pool)

    def test_no_dev_pool_means_no_cap(self):
        v = P.variance_inputs(self.runs)
        rd = P.recommend_dev(v, P.dev_grid(v), None)
        self.assertIsNone(rd["pool_cap_tasks"])


if __name__ == "__main__":
    unittest.main()
