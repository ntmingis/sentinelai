import csv
import json
import os
import tempfile
import unittest

from sentinelai import split as sp

E1D = "e1_default_20261021_001604"
E1C = "e1_custom_20261021_010337"
E2D = "e2_default_20261021_010013"
RC4 = "e1_default_20261104_194512_rc4_e6comm"
RC4E2 = "e2_default_20261104_200837_rc4_e6comm"
FEATS = ["f_n_events", "f_argv0_mismatch", "f_interp_stdin", "f_exe_memfd"]


def row(run, n, y, scope=None, include="True", trial="", label=None, novelty=""):
    return {"window_id": f"{run}/{scope or 'container:c' + run[-4:]}/{n}", "run_id": run,
            "scope": scope or f"container:c{run[-4:]}", "y": str(y), "eval_include": include,
            "label": label or ("attack" if y else "benign"), "trial_ids": trial if y else "",
            "benign_trial_ids": "", "novelty": novelty, "tech_ids": "T1" if y else "", "families": "",
            "negative_sources": "" if y else "e1_background", **{f: "0" for f in FEATS}}


class TestRules(unittest.TestCase):
    def test_assign_run(self):
        self.assertEqual(sp.assign_run(E1D), "train")
        self.assertEqual(sp.assign_run(E1C), "val")
        self.assertEqual(sp.assign_run(RC4), "test")
        self.assertEqual(sp.assign_run("e2supp_custom_20261022_110602"), "val")

    def test_group_split_keeps_groups_whole(self):
        rows = [{"g": "a"}, {"g": "b"}, {"g": "a"}]
        calls = []
        sides = sp.group_split(rows, lambda r: r["g"], lambda g: calls.append(g) or "x")
        self.assertEqual(sides, {"a": "x", "b": "x"})
        self.assertEqual(calls, ["a", "b"])           # assign called once per group

    def test_window_role(self):
        self.assertEqual(sp.window_role(row(E1D, 1, 0), "train"), "train")
        self.assertEqual(sp.window_role(row(E1D, 1, 1), "train"), "unused_positive")
        self.assertEqual(sp.window_role(row(RC4, 1, 1), "test"), "test")
        self.assertEqual(sp.window_role(row(RC4, 1, 0, include="False"), "test"), "excluded")

    def test_feature_sets(self):
        fs = sp.feature_sets(["window_id"] + FEATS)
        self.assertEqual(fs["pre_e4"], ["f_n_events", "f_exe_memfd"])
        self.assertTrue(set(fs["pre_e4"]) < set(fs["full"]))
        with self.assertRaises(ValueError):
            sp.feature_sets(["f_n_events"])


class TestLeakChecks(unittest.TestCase):
    def roles(self, rows):
        for r in rows:
            r["role"] = sp.window_role(r, sp.assign_run(r["run_id"]))
        return rows

    def test_clean(self):
        rows = self.roles([row(E1D, 1, 0), row(E1C, 1, 0), row(E1D, 2, 1, trial="t1"), row(RC4, 1, 1, trial="t9"),
                           row(RC4E2, 1, 0)])
        rep = sp.check_no_leak(rows)
        self.assertEqual(rep["violations"], {})

    def test_run_in_both_sides(self):
        rows = self.roles([row(E1D, 1, 0), row(RC4, 1, 0)])
        rows[1]["role"] = "test"
        rows[1]["run_id"] = E1D                       # forged: same run on both sides
        with self.assertRaises(sp.LeakError):
            sp.check_no_leak(rows)

    def test_container_shared_with_test(self):
        rows = self.roles([row(E1D, 1, 0, scope="container:aaa"), row(RC4, 1, 0, scope="container:aaa")])
        with self.assertRaises(sp.LeakError):
            sp.check_no_leak(rows)
        rows = self.roles([row(E1D, 1, 0, scope="container:?"), row(RC4, 1, 0, scope="container:?")])
        sp.check_no_leak(rows)                         # generic bucket is not an identity

    def test_trial_shared_and_positive_in_train(self):
        rows = self.roles([row(E1D, 1, 1, trial="t1"), row(RC4, 1, 1, trial="t1")])
        with self.assertRaises(sp.LeakError):
            sp.check_no_leak(rows)
        rows = self.roles([row(E1D, 1, 1, trial="t1")])
        rows[0]["role"] = "train"
        with self.assertRaises(sp.LeakError):
            sp.check_no_leak(rows)

    def test_train_val_container_overlap_is_warning(self):
        rows = self.roles([row(E1D, 1, 0, scope="container:bbb"), row(E1C, 1, 0, scope="container:bbb")])
        rep = sp.check_no_leak(rows)
        self.assertEqual(rep["warnings"], {"containers shared train/val": 1})


class TestBuild(unittest.TestCase):
    def test_build_and_cli(self):
        rows = [row(E1D, 1, 0), row(E1C, 1, 0), row(E1D, 2, 1, trial="t1", novelty="known"),
                row(RC4, 1, 1, trial="t9", novelty="strict_unseen"), row(RC4E2, 1, 0),
                row(RC4, 2, 0, include="False", label="attempted_blocked")]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "windows.csv")
            with open(p, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
            out = os.path.join(d, "split")
            self.assertEqual(sp.main(["--windows", p, "--out", out]), 0)
            with open(os.path.join(out, "split_manifest.json")) as fh:
                m = json.load(fh)
            self.assertEqual(m["primary_feature_set"], "pre_e4")
            self.assertEqual(m["test_positives_by_novelty"], {"strict_unseen": 1})
            self.assertEqual(m["counts_by_role"]["unused_positive"], {"attack": 1})
            self.assertEqual(m["counts_by_role"]["excluded"], {"attempted_blocked": 1})
            with open(os.path.join(out, "split.csv")) as fh:
                roles = [r["role"] for r in csv.DictReader(fh)]
            self.assertEqual(roles, ["train", "val", "unused_positive", "test", "test", "excluded"])
            with open(os.path.join(out, "split.csv")) as fh:
                dev = [r["dev"] for r in csv.DictReader(fh)]
            self.assertEqual(dev, ["0", "1", "1", "0", "0", "0"])     # val + unused_positive only
            self.assertEqual(m["dev"]["counts"], {"attack": 1, "benign": 1})


if __name__ == "__main__":
    unittest.main()
