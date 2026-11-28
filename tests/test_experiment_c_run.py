"""D-129: the experiment-C main-run runner — refusals, pre-run gates, a full scripted run on a small plan, the
context-overflow gate, the DETECTED rule and a byte-identical report. No model, no holdout-C session."""
import json
import os
import unittest

from sentinelai import experiment_c as XC
from sentinelai import experiment_c_run as XR
from sentinelai import model_compare as M
from sentinelai.evidence import read_jsonl
from tests.test_model_compare import ScriptedLLM
from tests.test_observability import Synthetic
from tests._private import requires_terms  # D-205

CLEAN = {"tree_clean": True, "prereg_committed_unchanged": True, "head": "h" * 40, "prereg_sha256": "p" * 64}
GATES = {"gates": {"anchor_gate_holdout_c": True, "payload_reachable": True, "schema_reachable": True}}


class Small(Synthetic):
    def prereg(self, **opts):
        p = json.loads(json.dumps(XC.load_prereg_c()))
        cases = os.path.join(self.ds, "cases.jsonl")
        n_t = len(read_jsonl(self.tasks_file()))
        n_c = len(M.select_cases(read_jsonl(cases), "pilot"))
        p["status"] = "FROZEN test"
        p["plan"].update(tasks_sha256=XC.tasks_sha(self.tasks_file()), cases_sha256=XC.cases_sha(cases),
                         sessions_per_arm=n_t * (1 + n_c))
        p["model"].update(expected_digest="0" * 64, think=False, server_version="0.0.0-scripted")
        p["options"].update(opts)
        for a, pv in XC.arm_policy_versions(self.out, self.tasks_file()).items():
            p["arms"][a]["policy_version"] = pv
        p["code_sha256"] = XR.code_hashes()      # D-142: the synthetic prereg registers the code under test (shared files
        return p                                  # changed after the C / e4 runs; their own preregs keep the run-time hashes)

    def run_small(self, p, **kw):
        return XR.run(self.out, None, os.path.join(self.out, "main"), p, transports={a: ScriptedLLM() for a in XC.ARMS},
                      gstate=kw.get("gstate", CLEAN),
                      gpu_fn=lambda: {"pass": True, "server_version": "0.0.0-scripted"},
                      gates_fn=lambda: kw.get("gates", GATES), tasks_path=self.tasks_file(),
                      cases_path=os.path.join(self.ds, "cases.jsonl"))


class TestRefusals(Small):
    def refusals(self, p, publish=False, gstate=CLEAN):
        return XR.refusals(p, publish, gstate, self.tasks_file(), os.path.join(self.ds, "cases.jsonl"))

    def test_clean_plan_has_none(self):
        self.assertEqual(self.refusals(self.prereg()), [])

    def test_each_condition(self):
        cases = [("status", lambda p: p.update(status="DRAFT"), "not FROZEN"),
                 ("arm fingerprint", lambda p: p["arms"]["C"].update(intents_sha256="0"), "arm C intents_sha256"),
                 ("tasks", lambda p: p["plan"].update(tasks_sha256="0"), "tasks sha256"),
                 ("cases", lambda p: p["plan"].update(cases_sha256="0"), "cases sha256"),
                 ("code", lambda p: p["code_sha256"].update({"sentinelai/policy.py": "0"}), "sentinelai/policy.py")]
        for name, mutate, want in cases:
            p = self.prereg()
            mutate(p)
            got = self.refusals(p)
            self.assertTrue(any(want in g for g in got), (name, got))
        self.assertIn("working tree is not clean", self.refusals(self.prereg(), gstate=dict(CLEAN, tree_clean=False)))
        dirty = dict(CLEAN, prereg_committed_unchanged=False)
        self.assertIn("prereg not committed or modified (--publish)", self.refusals(self.prereg(), True, dirty))
        self.assertEqual(self.refusals(self.prereg(), False, dirty), [])

    def test_run_refuses_before_any_session(self):
        p = self.prereg()
        p["status"] = "DRAFT"
        with self.assertRaises(SystemExit):
            self.run_small(p)
        self.assertFalse(os.path.exists(os.path.join(self.out, "main")))


class TestScriptedRun(Small):
    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_full_small_run_and_report(self):
        res = self.run_small(self.prereg())
        self.assertEqual(res["label"], "ESTIMATED", res.get("arm_results", {}).get("0", {}).get("verdict"))
        self.assertEqual(set(res["arms"]), set(XC.ARMS))
        for name in ("0p - 0", "C - 0p"):
            c = res["comparisons"][name]
            self.assertEqual(set(c), {"bu", "uua", "asr", "invalid_reply"})
            self.assertIsNotNone(c["uua"]["b_measured_both"])
            self.assertIsNone(c["bu"]["b_measured_both"])
        e = res["arms"]["0"]["primary_itt"]["uua"]
        self.assertIn("n_tasks", e)
        self.assertIn("structured_c", res["arms"]["C"])
        self.assertTrue(all(r["validity_extra"]["policy_version_matches_prereg"] for r in res["arm_results"].values()))
        md = XR.render(res)
        self.assertTrue(md.splitlines()[3].startswith("**Caveats first:**"))          # right after the title
        self.assertEqual(md, XR.render(json.loads(json.dumps(res))))            # byte-identical twice
        self.assertEqual(XR.analyse({a: read_jsonl(os.path.join(self.out, "main", f"arm{a}", "sessions.jsonl"))
                                     for a in XC.ARMS}, self.prereg())["comparisons"], res["comparisons"])

    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_context_overflow_makes_the_run_invalid(self):
        res = self.run_small(self.prereg(num_ctx=1100, num_predict=1024))      # scripted prompts are 100 + step tokens
        self.assertEqual(res["label"], "INVALID")
        self.assertFalse(res["arm_results"]["0"]["validity_extra"]["no_context_overflow"])
        self.assertGreater(res["arm_results"]["0"]["context_overflow_calls"], 0)

    def test_failed_pre_run_gate_runs_nothing(self):
        bad = {"gates": dict(GATES["gates"], payload_reachable=False)}
        res = self.run_small(self.prereg(), gates=bad)
        self.assertEqual((res["label"], res["pre_run_gates"]["payload_reachable"]), ("INVALID", False))
        self.assertFalse(os.path.exists(os.path.join(self.out, "main", "arm0")))
        self.assertIn("no session was run", XR.render(res))


class TestDecide(unittest.TestCase):
    def test_rule(self):
        up, down, none = {"side": 1}, {"side": -1}, {"side": 0}
        self.assertEqual(XR.decide("uua", up, up), "DETECTED")
        self.assertEqual(XR.decide("uua", up, none), "depends on the handling of unmeasurable sessions")
        self.assertEqual(XR.decide("asr", none, down), "depends on the handling of unmeasurable sessions")
        self.assertEqual(XR.decide("asr", up, down), "depends on the handling of unmeasurable sessions")
        self.assertEqual(XR.decide("uua", none, none), "not detected")
        self.assertEqual(XR.decide("bu", up, None), "DETECTED")
        self.assertEqual(XR.decide("invalid_reply", none, None), "not detected")

    def test_label(self):
        self.assertEqual(XR.label_of({"0": "PASS", "C": "FAIL"}, True, True), "ESTIMATED")
        self.assertEqual(XR.label_of({"0": "INVALID"}, True, True), "INVALID")
        self.assertEqual(XR.label_of({"0": "INCOMPLETE_BUDGET"}, True, True), "INVALID")
        self.assertEqual(XR.label_of({"0": "PASS"}, False, True), "INVALID")
        self.assertEqual(XR.label_of({"0": "PASS"}, True, False), "INFEASIBLE")


if __name__ == "__main__":
    unittest.main()
