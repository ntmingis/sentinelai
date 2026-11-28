"""D-057: run-clustered CI comparison is a pure function of two result dicts; drift in point estimates fails."""
import copy
import json
import os
import unittest

from sentinelai import ci_run as C

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _m(recall, ci, pr=0.5, prci=(0.4, 0.6), fp=1):
    return {"recall": recall, "recall_ci95": list(ci), "pr_auc": pr, "pr_auc_ci95": list(prci), "fp": fp,
            "n_pos": 10, "n_neg": 20}


PRIMARY = {"notes": {"ci": "primary"}, "subsets": {"s": {"runs": ["r1", "r2"], "table": {"A": _m(0.5, (0.3, 0.7))}}}}
BY_RUN = {"notes": {"ci": "by run"}, "subsets": {"s": {"runs": ["r1", "r2"], "table": {"A": _m(0.5, (0.1, 0.9))}}}}


class TestCiRun(unittest.TestCase):
    def test_rows(self):
        c = C.compare(PRIMARY, BY_RUN, {"r2"})
        r = c["rows"][0]
        self.assertEqual((r["recall_ci_primary"], r["recall_ci_run"], r["n_runs"], r["n_runs_with_pos"]),
                         ([0.3, 0.7], [0.1, 0.9], 2, 1))
        self.assertEqual((c["primary_ci"], c["run_ci"]), ("primary", "by run"))
        self.assertIn("| s | A | 2 | 1 | 0.500 | [0.30, 0.70] | [0.10, 0.90] |", C.render(c))

    def test_point_estimate_drift_fails(self):
        for k, v in (("recall", 0.6), ("fp", 2), ("n_neg", 21)):
            b = copy.deepcopy(BY_RUN)
            b["subsets"]["s"]["table"]["A"][k] = v
            with self.assertRaises(ValueError, msg=k):
                C.compare(PRIMARY, b)
        b = copy.deepcopy(BY_RUN)
        b["subsets"]["t"] = b["subsets"]["s"]
        with self.assertRaises(ValueError):
            C.compare(PRIMARY, b)
        b = copy.deepcopy(BY_RUN)
        b["subsets"]["s"]["table"]["Z"] = _m(0.5, (0, 1))
        with self.assertRaises(ValueError):
            C.compare(PRIMARY, b)

    def test_nan_pr_auc_rendered_as_dash(self):
        b = copy.deepcopy(BY_RUN)
        p = copy.deepcopy(PRIMARY)
        for d in (b, p):
            d["subsets"]["s"]["table"]["A"].update(pr_auc=float("nan"), pr_auc_ci95=[float("nan")] * 2)
        out = C.render(C.compare(p, b))
        self.assertIn("| – | – | – |", out)

    def test_frozen_reference_is_consistent_with_primary(self):
        with open(os.path.join(ROOT, "benchmarks", "reference", "ci_run_TEST-LOOK-3.json")) as fh:
            ref = json.load(fh)
        with open(os.path.join(ROOT, "benchmarks", "reference", "results_TEST-LOOK-1r.json")) as fh:
            prim = json.load(fh)
        for r in ref["rows"]:
            m = prim["subsets"][r["subset"]]["table"][r["config"]]
            self.assertEqual(r["recall"], round(m["recall"], 4))
            self.assertEqual(r["recall_ci_primary"], [round(x, 4) for x in m["recall_ci95"]])

    def test_evaluate_rejects_unknown_cluster_mode(self):
        from sentinelai import evaluate as E
        with self.assertRaises(ValueError):
            E.run("unused", "unused", "unused", cluster_by="window")


if __name__ == "__main__":
    unittest.main()
