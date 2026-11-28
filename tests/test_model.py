import csv
import json
import os
import tempfile
import unittest

import numpy as np

from sentinelai import model as md
from sentinelai.split import DESIGN_AWARE_FEATURES

try:
    import sklearn  # noqa: F401
    HAVE_SK = True
except ImportError:
    HAVE_SK = False

FEATS = sorted(set(md.BASELINE_INDICATORS) | {"f_n_events", "f_n_exec"} | set(DESIGN_AWARE_FEATURES))


class TestThreshold(unittest.TestCase):
    def test_budget_respected_exactly(self):
        val = np.arange(1000, dtype=float)               # 0..999
        t = md.threshold_at_budget(val, 0.01)
        self.assertEqual((val > t).sum(), 10)
        self.assertLessEqual((val > t).mean(), 0.01)

    def test_ties_never_exceed_budget(self):
        val = np.array([5.0] * 50 + [1.0] * 950)
        t = md.threshold_at_budget(val, 0.01)
        self.assertLessEqual((val > t).mean(), 0.01)     # the 50 tied maxima cannot all pass

    def test_small_and_empty(self):
        self.assertEqual(md.threshold_at_budget([3.0, 1.0, 2.0], 0.01), 3.0)   # k=0 -> max
        with self.assertRaises(ValueError):
            md.threshold_at_budget([], 0.01)


class TestBaseline(unittest.TestCase):
    def test_indicator_count(self):
        cols = list(md.BASELINE_INDICATORS) + ["f_n_events"]
        X = np.zeros((3, len(cols)))
        X[1, cols.index("f_exe_memfd")] = 2
        X[2, cols.index("f_exe_memfd")] = 1
        X[2, cols.index("f_n_execveat")] = 1
        X[:, cols.index("f_n_events")] = 9               # not an indicator
        self.assertEqual(md.baseline_scores(X, cols).tolist(), [0.0, 1.0, 2.0])

    def test_indicators_are_not_design_aware(self):
        self.assertFalse(set(md.BASELINE_INDICATORS) & set(DESIGN_AWARE_FEATURES))


def write_fixture(d, n_train=60, n_val=60, n_test=30, test_y="?"):
    rng = np.random.default_rng(0)
    rows, split = [], []
    for role, n in (("train", n_train), ("val", n_val), ("test", n_test), ("unused_positive", 5)):
        for i in range(n):
            wid = f"{role}/{i}"
            f = {c: str(int(rng.poisson(1.0))) for c in FEATS}
            for c in md.BASELINE_INDICATORS:
                f[c] = "0"
            y = "1" if role == "unused_positive" else ("0" if role in ("train", "val") else test_y)
            if role == "test" and i < 5:
                f["f_exe_memfd"] = "1"
                f["f_n_exec"] = "30"
            rows.append({"window_id": wid, "y": y, **f})
            split.append({"window_id": wid, "role": role})
    os.makedirs(os.path.join(d, "split"))
    with open(os.path.join(d, "windows.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(d, "split", "split.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["window_id", "role"])
        w.writeheader()
        w.writerows(split)
    pre = [c for c in FEATS if c not in DESIGN_AWARE_FEATURES]
    with open(os.path.join(d, "split", "split_manifest.json"), "w") as fh:
        json.dump({"primary_feature_set": "pre_e4", "feature_sets": {"full": FEATS, "pre_e4": pre}}, fh)


class TestRunWithoutSklearn(unittest.TestCase):
    def test_baseline_only_and_test_labels_never_needed(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, test_y="?")                 # test labels unreadable on purpose
            info = md.run(os.path.join(d, "windows.csv"), os.path.join(d, "split"), os.path.join(d, "m"),
                          with_iforest=False)
            self.assertEqual(info["models"]["baseline_rule"]["val_fp_rate"], 0.0)
            with open(os.path.join(d, "m", "scores.csv")) as fh:
                rows = {r["window_id"]: r for r in csv.DictReader(fh)}
            self.assertEqual(rows["test/0"]["alert__baseline_rule"], "1")
            self.assertEqual(rows["test/9"]["alert__baseline_rule"], "0")

    def test_refuses_positive_in_train(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d)
            p = os.path.join(d, "windows.csv")
            with open(p) as fh:
                txt = fh.read().replace("train/0,0,", "train/0,1,", 1)
            with open(p, "w") as fh:
                fh.write(txt)
            with self.assertRaises(AssertionError):
                md.run(p, os.path.join(d, "split"), os.path.join(d, "m"), with_iforest=False)


@unittest.skipUnless(HAVE_SK, "scikit-learn not installed (use sentinel/.venv)")
class TestIForest(unittest.TestCase):
    def test_fit_calibrate_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d)
            outs = []
            for k in ("m1", "m2"):
                info = md.run(os.path.join(d, "windows.csv"), os.path.join(d, "split"), os.path.join(d, k))
                with open(os.path.join(d, k, "scores.csv")) as fh:
                    outs.append(fh.read())
            self.assertEqual(outs[0], outs[1])
            for key in ("iforest__pre_e4", "iforest__full"):
                self.assertLessEqual(info["models"][key]["val_fp_rate"], md.FP_BUDGET)
            with open(os.path.join(d, "m1", "scores.csv")) as fh:
                rows = {r["window_id"]: r for r in csv.DictReader(fh)}
            # the 5 injected anomalies rank above typical test windows
            hi = np.mean([float(rows[f"test/{i}"]["score__iforest__pre_e4"]) for i in range(5)])
            lo = np.mean([float(rows[f"test/{i}"]["score__iforest__pre_e4"]) for i in range(5, 30)])
            self.assertGreater(hi, lo)


if __name__ == "__main__":
    unittest.main()
