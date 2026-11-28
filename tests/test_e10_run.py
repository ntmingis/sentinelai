"""D-188: E10 prereg / scoring on SYNTHETIC attribution records (no lab data, no E10 data)."""
import copy
import json
import os
import shutil
import tempfile
import unittest

import yaml

from sentinelai import e10_parse as EP
from sentinelai import e10_run as R
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy

SPEC = EP.load_spec()
LAB = {"LAB Exec via proc fd in container"}


def trial(v, rep, rules=(), ok=True, execve=1, lost=0):
    s = SPEC[v]
    return {"variant": v, "rep": rep, "token": f"{v}_r{rep}_1795700000", "exit_code": 0 if ok else 1,
            "audit_lost_delta": lost, "falco_attributed": [[[r, "falco-lab-target"], 1] for r in rules],
            "falco_unattributed": [], "falco_capture_trigger": 1, "auditd_execve_with_token": execve,
            "behavior": s["behavior"], "field": s["field"], "payload": {"ok": ok}}


def att(trials):
    return {"trials": trials, "n_alerts": 99, "n_alerts_outside_every_window": 3}


def full(rule_of=lambda v, r: ["Other rule"], **kw):
    return [trial(v, r, rule_of(v, r), **kw) for v in SPEC for r in range(1, 6)]


class Score(unittest.TestCase):
    def test_all_detected_retention_one(self):
        s = R.score(att(full()), LAB)
        self.assertEqual(s["status"], "SCORED")
        p = s["primary"]
        self.assertEqual(p["detector"], "falco_live")
        self.assertEqual(p["retention"]["macro"], 1.0)
        self.assertEqual(p["read_with"]["n_eligible_behaviors"], 4)
        self.assertEqual(s["alerts"]["capture_trigger"], 50)
        self.assertIsNone(s["detectors"]["falco_lab_rules"]["robustness"]["retention"]["macro"])   # nothing lab: NOT_DEFINED
        self.assertEqual(s["detectors"]["falco_lab_rules"]["robustness"]["status"], "NOT_DEFINED")

    def test_rename_drops_detection(self):
        def rules(v, r):
            return [] if SPEC[v]["field"] == "proc_name" else ["LAB Exec via proc fd in container"]
        s = R.score(att(full(rules)), LAB)
        lab = s["detectors"]["falco_lab_rules"]["robustness"]
        self.assertEqual(lab["by_field"]["proc_name"]["retention_macro"], 0.0)
        self.assertEqual(lab["by_field"]["path"]["retention_macro"], 1.0)
        self.assertFalse(s["detectors"]["falco_nonlab_rules"]["robustness"]["base_recall"]["k"])

    def test_invalid_trials_excluded_then_inconclusive(self):
        t = full()
        for x in t[:5]:
            x["payload"]["ok"] = False
        s = R.score(att(t), LAB)
        self.assertEqual(s["status"], "SCORED")
        self.assertEqual(len(s["invalid_trials"]), 5)
        live = s["detectors"]["falco_live"]
        # t[:5] = the 5 reps of e10_ab16_base: its 10 renamed trials lose their pair and are dropped, never "not detected"
        self.assertEqual(len(live["unpaired_dropped"]), 10)
        self.assertEqual(live["n_trials"], 35)
        self.assertEqual(live["robustness"]["n_behaviors"], 3)
        for x in t[:11]:
            x["payload"]["ok"] = False
        self.assertEqual(R.score(att(t), LAB)["status"], "INCONCLUSIVE")     # 11/50 > 20 %

    def test_wrong_trial_count(self):
        self.assertEqual(R.score(att(full()[:-1]), LAB)["status"], "INVALID_RUN")

    def test_auditd_lost_events_unmeasurable(self):
        t = full()
        t[0]["audit_lost_delta"] = 3
        a = R.score(att(t), LAB)["detectors"]["auditd_execve"]
        self.assertEqual(len(a["unmeasurable_trials"]), 1)
        self.assertEqual(a["unpaired_dropped"], ["e10_ab16_path#1", "e10_ab16_proc_name#1"])
        self.assertEqual(a["n_trials"], 47)

    def test_render_has_primary_row(self):
        res = {"meta": {"date": "2026-11-27", "prereg_status": "FROZEN x", "prereg_sha256": "0" * 64}, "run": "r",
               "score": R.score(att(full()), LAB)}
        self.assertIn("| falco_live | 50 |", R.render(res))


@requires("lab_e10_script")
class Prereg(unittest.TestCase):
    def test_draft_on_disk_matches_inputs(self):
        p = R.load()
        self.assertEqual(p["inputs_sha256"], R.input_hashes())
        self.assertEqual(p["variants"]["ids"], list(SPEC))
        self.assertEqual(p["lab_rule_names"]["names"], R.lab_rule_names())
        self.assertIsNone(p["metric"]["threshold"])
        r4f = json.load(open(R.R4F_PREREG, encoding="utf-8"))
        self.assertEqual(p["replay_validity"]["C1a"], r4f["validity_per_capture"]["C1a"])
        self.assertIn("start_ts", p["replay_validity"]["known_deviation"])

    def test_refusals_on_draft(self):
        p = copy.deepcopy(R.load())
        p["status"] = "DRAFT"
        bad = R.refusals(p, {"tree_clean": True, "prereg_committed_unchanged": True}, "/nonexistent",
                         raw_path="/nonexistent/raw.json")
        self.assertIn("E10 prereg is not FROZEN", bad)
        self.assertTrue(any("raw record" in b for b in bad))
        self.assertTrue(any("R4F" in b for b in bad) or R.is_frozen(json.load(open(R.R4F_PREREG, encoding="utf-8"))))

    def test_freeze_needs_decision_entry(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "p.json")
        shutil.copy(R.PREREG, path)
        p = R.load(path)
        p["status"] = "DRAFT test"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh)
        with self.assertRaises(SystemExit) as cm:
            R.freeze("D-9999", path, committed_fn=lambda: True, static_fn=lambda: {"x": True})
        self.assertIn("no DECISIONS entry", str(cm.exception))
        with self.assertRaises(SystemExit) as cm:
            R.freeze("D-001", path, committed_fn=lambda: False, static_fn=lambda: {"h2_lab": False})
        self.assertIn("static check h2_lab FAIL", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
