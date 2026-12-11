"""M6 / D-069: LOF protocol pieces — scaling, verdict logic, determinism, test windows refused (synthetic data)."""
import json
import os
import tempfile
import unittest
from unittest import mock

import numpy as np

from sentinelai import m6_lof as M


class TestScaling(unittest.TestCase):
    def test_zscore_uses_train_stats_and_keeps_constant_columns(self):
        tr = np.array([[1.0, 5.0], [3.0, 5.0]])
        t = M.zscore_fit(tr)
        np.testing.assert_allclose(t(tr), [[-1.0, 0.0], [1.0, 0.0]])
        np.testing.assert_allclose(t(np.array([[2.0, 7.0]])), [[0.0, 2.0]])

    def test_lof_deterministic_and_outlier_scores_higher(self):
        rng = np.random.default_rng(0)
        tr = rng.poisson(3, size=(200, 4)).astype(float)
        ev = np.vstack([tr[:5], [[40, 40, 40, 40]]])
        a, b = M.lof_scores(tr, ev, 20), M.lof_scores(tr, ev, 20)
        np.testing.assert_array_equal(a, b)
        self.assertGreater(a[-1], a[:5].max())


def fake_tree(root, dev_role="val"):
    out = os.path.join(root, "out")
    for d in ("features", "split", "models", "analysis"):
        os.makedirs(os.path.join(out, d))
    cols = ["f_n_exec", "f_x"]
    rng = np.random.default_rng(1)
    rows = []
    for i in range(300):
        role = "train" if i < 150 else ("val" if i < 250 else dev_role)
        y = 1 if i >= 280 else 0
        f = [rng.poisson(20 if y else 3), rng.poisson(15 if y else 2)]
        rows.append({"window_id": f"w{i:03d}", "y": str(y), "role": role, "dev": "1" if i >= 250 else "0",
                     "f_n_exec": f[0], "f_x": f[1]})
    with open(os.path.join(out, "features", "windows.csv"), "w") as fh:
        fh.write("window_id,y,f_n_exec,f_x\n" + "".join(f"{r['window_id']},{r['y']},{r['f_n_exec']},{r['f_x']}\n" for r in rows))
    with open(os.path.join(out, "split", "split.csv"), "w") as fh:
        fh.write("window_id,role,dev\n" + "".join(f"{r['window_id']},{r['role']},{r['dev']}\n" for r in rows))
    with open(os.path.join(out, "split", "split_manifest.json"), "w") as fh:
        json.dump({"feature_sets": {"pre_e4": cols}}, fh)
    with open(os.path.join(out, "models", "scores.csv"), "w") as fh:
        fh.write("window_id,role\n" + "".join(f"{r['window_id']},{r['role']}\n" for r in rows))
    with open(os.path.join(out, "analysis", "summary.json"), "w") as fh:
        json.dump({"ablation": [{"features": "pre_e4 (all)", "dev_recall_at_1pct_val_fp": 0.1, "dev_pr_auc": 0.3},
                                {"features": "baseline_rule (10 indicators)", "dev_recall_at_1pct_val_fp": 0.99,
                                 "dev_pr_auc": 0.99}]}, fh)
    return out


class TestEvaluate(unittest.TestCase):
    def test_verdicts_stable_and_rendered(self):
        with tempfile.TemporaryDirectory() as t:
            out = fake_tree(t)
            a, b = M.evaluate(out), M.evaluate(out)
            self.assertEqual(a, b)
            self.assertEqual(set(a["lof"]), {"k=20", "k=10", "k=50"})
            p = a["lof"]["k=20"]
            want = p["dev_recall_at_1pct_val_fp"] <= 0.99 and p["dev_pr_auc"] < 0.99
            self.assertEqual(a["H7"]["verdict"], "SUPPORTED" if want else "NOT SUPPORTED")
            self.assertIn(a["H7b"]["verdict"], ("SUPPORTED", "NOT SUPPORTED", "INCONCLUSIVE (undefined correlation)"))
            md = M.render(a)
            self.assertEqual(md, M.render(b))
            self.assertIn("not used to choose", md)

    def test_baseline_beaten_flips_verdict(self):
        with tempfile.TemporaryDirectory() as t:
            out = fake_tree(t)
            with open(os.path.join(out, "analysis", "summary.json"), "w") as fh:
                json.dump({"ablation": [{"features": "pre_e4 (all)", "dev_recall_at_1pct_val_fp": 0, "dev_pr_auc": 0},
                                        {"features": "baseline_rule (10)", "dev_recall_at_1pct_val_fp": 0.0,
                                         "dev_pr_auc": 0.0}]}, fh)
            self.assertEqual(M.evaluate(out)["H7"]["verdict"], "NOT SUPPORTED")

    def test_test_windows_refused(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(AssertionError):
                M.evaluate(fake_tree(t, dev_role="test"))

    def test_history_rows(self):
        with tempfile.TemporaryDirectory() as t:
            out = fake_tree(t)
            res = M.evaluate(out)
            h = os.path.join(t, "history.csv")
            with mock.patch("sentinelai.evaluate.git_commit", return_value="x"):
                M.append_history(res, h, date="2026-01-01")
            with open(h) as fh:
                lines = fh.read().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(all(",dev,LOF_k" in ln for ln in lines))
            self.assertIn(",primary,", lines[0])


if __name__ == "__main__":
    unittest.main()
