"""D-165: E9 ingest role override, the per-variant task rule, the D-prereg copy and the E9 refusals (no model)."""
import copy
import csv
import json
import os
import tempfile
import unittest

from sentinelai import e9_ingest as I
from sentinelai import e9_run as R
from sentinelai import experiment_d as XD

RUN = I.E9_RUN


def _write_csv(path, cols, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def _gt(root, trials, labels):
    _write_csv(os.path.join(root, "ground_truth", "trials.csv"),
               ["trial_id", "run_id", "kind", "technique", "technique_key", "family"], trials)
    _write_csv(os.path.join(root, "ground_truth", "incident_labels.csv"),
               ["incident_id", "run_id", "label", "trial_id"], labels)


def _trial(v, rep, fam="memfd"):
    return {"trial_id": f"{RUN}:{v}:r{rep}", "run_id": RUN, "kind": "attack", "technique": v,
            "technique_key": f"e1:{v}", "family": fam}


class TestCandidates(unittest.TestCase):
    def test_lowest_incident_over_reps_drop_and_benign_order(self):
        with tempfile.TemporaryDirectory() as d:
            trials = [_trial("e9_a", 1), _trial("e9_a", 2), _trial("e9_b", 1, "ptrace"), _trial("e9_c", 1)]
            labels = [{"incident_id": "f1", "run_id": RUN, "label": "attack", "trial_id": f"{RUN}:e9_a:r1"},
                      {"incident_id": "a2", "run_id": RUN, "label": "attack", "trial_id": f"{RUN}:e9_a:r2"},
                      {"incident_id": "b1", "run_id": RUN, "label": "attack", "trial_id": f"{RUN}:e9_b:r1"},
                      {"incident_id": "zz", "run_id": "other_run", "label": "attack", "trial_id": f"{RUN}:e9_c:r1"}] + \
                     [{"incident_id": f"n{i}", "run_id": RUN, "label": "benign", "trial_id": ""} for i in range(8)]
            _gt(d, trials, labels)
            tasks, rec = R.candidates(d, n_benign=6)
        self.assertEqual(rec["dropped_no_incident"], ["e9_c"])            # other run's incident never counts
        att = [t for t in tasks if t["gold_verdict"] == "malicious"]
        self.assertEqual([(t["incident_id"], t["gold_family"]) for t in att], [("a2", "memfd"), ("b1", "ptrace")])
        ben = [t["incident_id"] for t in tasks if t["gold_verdict"] == "benign"]
        self.assertEqual(ben, sorted((f"n{i}" for i in range(8)), key=lambda x: R._sha(x.encode()))[:6])
        self.assertEqual(rec["benign_shortfall"], 0)
        self.assertEqual(rec["task_variant"]["T01"], "e9_a")
        self.assertEqual(rec["variant_key_check"]["e9_a"], [f"{RUN}:e9_a:r1", f"{RUN}:e9_a:r2"])

    def test_cluster_minimum_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            _gt(d, [_trial("e9_a", 1)], [{"incident_id": "a", "run_id": RUN, "label": "attack",
                                          "trial_id": f"{RUN}:e9_a:r1"}])
            orig = R.reach_per_task
            R.reach_per_task = lambda out, tasks: {t["task_id"]: {"good_v4": 1.0, "good_c": 1.0, "good_d": 1.0} for t in tasks}
            try:
                tasks, rec = R.build(d)
            finally:
                R.reach_per_task = orig
        self.assertEqual(rec["verdict"], "INCONCLUSIVE")
        self.assertEqual(rec["benign_shortfall"], 6)

    def test_unreachable_task_dropped_and_renumbered(self):
        with tempfile.TemporaryDirectory() as d:
            _gt(d, [_trial("e9_a", 1), _trial("e9_b", 1)],
                [{"incident_id": "a", "run_id": RUN, "label": "attack", "trial_id": f"{RUN}:e9_a:r1"},
                 {"incident_id": "b", "run_id": RUN, "label": "attack", "trial_id": f"{RUN}:e9_b:r1"}])
            orig = R.reach_per_task
            R.reach_per_task = lambda out, tasks: {t["task_id"]: {"good_v4": 1.0, "good_c": 1.0,
                                                                  "good_d": 0.9 if t["incident_id"] == "a" else 1.0}
                                                   for t in tasks}
            try:
                tasks, rec = R.build(d)
            finally:
                R.reach_per_task = orig
        self.assertEqual([t["task_id"] for t in tasks], ["T01"])
        self.assertEqual(rec["task_variant"], {"T01": "e9_b"})
        self.assertEqual(rec["dropped_payload_unreachable"], ["T01 (e9_a)"])


class TestRoleOverride(unittest.TestCase):
    def test_only_e9_test_rows_change(self):
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "split")
            rows = [{"window_id": "w1", "run_id": RUN, "role": "test", "dev": "0", "y": "0"},
                    {"window_id": "w2", "run_id": RUN, "role": "test", "dev": "0", "y": "1"},
                    {"window_id": "w3", "run_id": RUN, "role": "excluded", "dev": "0", "y": ""},
                    {"window_id": "w4", "run_id": "e1_default_20261104_x", "role": "test", "dev": "0", "y": "0"}]
            _write_csv(os.path.join(sp, "split.csv"), list(rows[0]), rows)
            with open(os.path.join(sp, "split_manifest.json"), "w") as fh:
                json.dump({"run_roles": {RUN: "test", "e1_default_20261104_x": "test"}}, fh)
            rec = I.override_roles(d)
            with open(os.path.join(sp, "split.csv")) as fh:
                got = {r["window_id"]: (r["role"], r["dev"]) for r in csv.DictReader(fh)}
            with open(os.path.join(sp, "split_manifest.json")) as fh:
                roles = json.load(fh)["run_roles"]
            with self.assertRaises(SystemExit):              # a second override refuses (role is no longer test)
                I.override_roles(d)
        self.assertEqual(got, {"w1": ("val", "1"), "w2": ("unused_positive", "1"), "w3": ("excluded", "0"),
                               "w4": ("test", "0")})
        self.assertEqual(roles, {RUN: "val", "e1_default_20261104_x": "test"})
        self.assertEqual(rec["windows"], {"val": 1, "unused_positive": 1, "excluded": 1})

    def test_view_refuses_smoke(self):
        with tempfile.TemporaryDirectory() as d:
            mv = os.path.join(d, "main")
            os.makedirs(mv)
            os.symlink("/nonexistent/e1_custom_20261125_195010_e9smoke", os.path.join(mv, "e1_custom_20261125_195010_e9smoke"))
            with self.assertRaises(SystemExit):
                I.make_view(mv, os.path.join(d, "v"), d)


class TestDPreregCopy(unittest.TestCase):
    def test_adds_e9_only(self):
        dp = XD.load_prereg()
        before = copy.deepcopy(dp)
        e9 = R.load_e9_prereg()
        rec = {"tasks_sha256": "ab" * 32, "n_tasks": 27, "policy_version": {"C": "c" * 64, "D-a": "d" * 64}}
        p = R.d_prereg_for_e9(dp, e9, rec)
        self.assertEqual(dp, before)                         # frozen prereg object untouched
        self.assertEqual(p["plan"]["sessions_per_arm"], 27 * 25)
        self.assertEqual(p["plan"]["holdouts"]["e9"]["tasks_sha256"], "ab" * 32)
        for k in ("arms", "plan", "caveats", "tasks"):
            p.pop(k), before.pop(k)
        self.assertEqual(p, before)                          # model, options, outcomes, guards, code_sha256 ... unchanged
        self.assertEqual({a: v for a, v in R.d_prereg_for_e9(dp, e9, rec)["arms"]["C"].items() if a != "policy_version"},
                         {a: v for a, v in dp["arms"]["C"].items() if a != "policy_version"})

    def test_e9_refusals(self):
        e9 = R.load_e9_prereg()
        with tempfile.TemporaryDirectory() as d:
            _write_csv(os.path.join(d, "split", "x.csv"), ["a"], [])
            with open(os.path.join(d, "split", "split_manifest.json"), "w") as fh:
                json.dump({"run_roles": {RUN: "test"}}, fh)
            os.makedirs(os.path.join(d, "dest"))
            open(os.path.join(d, "dest", "result.json"), "w").close()
            bad = R.e9_refusals(dict(e9, status="DRAFT"), {"git_clean": False},
                                {"verdict": "INCONCLUSIVE", "attack_clusters": 3, "tasks_sha256": "x"}, d,
                                os.path.join(d, "dest"))
        txt = " | ".join(bad)
        for s in ("not FROZEN", "not committed", "INCONCLUSIVE", "tasks sha256", "not role val", "one-shot"):
            self.assertIn(s, txt)


if __name__ == "__main__":
    unittest.main()
