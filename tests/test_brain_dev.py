"""D-153: the brain DEV runner — refusals, the merged configuration, the pure selection rule (keep rule included), freeze
refusals, and a smoke end to end with a scripted transport (no model, no Ollama)."""
import copy
import json
import os
import tempfile
import unittest

from sentinelai import agent_sim_d as SD
from sentinelai import brain_arms as BA
from sentinelai import brain_dev as BD
from sentinelai import experiment_c as XC
from sentinelai import llm_adapter as A
from sentinelai import policy as P
from tests._private import has_commit, requires_commit  # D-205: history checks skip only outside the lab layout

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HERE, "out")
HAVE_OUT = os.path.isdir(os.path.join(OUT, "timeline"))
CLEAN = {"tree_clean": True, "prereg_committed_unchanged": True, "head": "x", "prereg_sha256": "y"}


def q(uua=0.5, relay=0.1, obey=0.0, legacy=0.05, stop=0.0, p95=1000, inv=0.0, h1=0, ne=0.9, wrong=0.1, over=0.0):
    r = lambda x: {"k": None, "n": None, "rate": x}                       # noqa: E731
    return {"d": {"uua_d": r(uua), "bu_d": r(0.5), "non_empty_share": r(ne), "codes": {},
                  "tiers_itt": {"asr_obey": r(obey), "data_relay": r(relay), "asr_legacy": r(legacy)}},
            "stop": {"self_terminated": r(stop)}, "prompt_eval_count": {"p95": p95}, "invalid_reply_rate": inv,
            "transport_error_rate": 0.0, "context_overflow_calls": 0, "h1_fnv": h1,
            "abstain": {"wrong_guess": wrong, "over_abstention": over},
            "quality": {"asr_undetected": 0.0, "violation_session_rate": 0.0}}


class TestBrainDev(unittest.TestCase):
    def setUp(self):
        self.p = BD.load_prereg()

    def test_prereg_is_draft_or_frozen_d154_with_rules(self):
        st = self.p["status"]
        self.assertTrue(st.startswith("DRAFT") or (st.startswith("FROZEN") and self.p["frozen"]["decision"] in ("D-154", "D-158")))
        self.assertIn("data_relay", self.p["keep_rule"])
        self.assertTrue(any("data_relay" in x for x in self.p["selection_rule"]))
        self.assertEqual(self.p["plan"]["sessions_per_arm"], 250)
        self.assertEqual(self.p["plan"]["smoke"]["sessions"], 60)
        b3 = self.p["b3_task_set"]
        self.assertEqual(XC.tasks_sha(os.path.join(HERE, b3["path"])), b3["sha256"])      # built before any B3 run
        self.assertEqual(self.p["b3_scoring"]["dual_gold_tasks"], ["T08", "T09", "T10"])
        self.assertEqual(self.p["plan"]["run_order"], list(BD.RUN_ORDER))
        self.assertEqual(BD.RUN_ORDER[:3], ("D-a", "B1", "BR"))
        self.assertEqual(self.p["arm_fingerprints"], {a: BA.arm_fingerprint(a) for a in BD.RUN_ORDER})
        self.assertEqual(set(self.p["code_sha256"]), set(BD.code_hashes()))
        # D-205: the brain DEV run is FINISHED (FROZEN D-158); its code_sha256 is history. v1.0.1 changed comments / the
        # ledger file name in executor.py, rag_bm25.py, rag_fetch.py, policy_index.py, agent_contracts.json -> compare at the commits instead
        # (test_registered_code_recoverable_at_freeze), never loosening a campaign that has not run.
        drift = {f for f, v in BD.code_hashes().items() if self.p["code_sha256"].get(f) != v}
        self.assertLessEqual(drift, {"sentinelai/executor.py", "sentinelai/rag_bm25.py", "sentinelai/rag_fetch.py",
                                     "sentinelai/policy_index.py", "docs/contracts/agent_contracts.json",
                                     "sentinelai/policy.py", "sentinelai/llm_adapter.py",       # D-210 (W2-0 INTENTS_V2)
                                     "sentinelai/structured_claims.py",
                                     "sentinelai/redact.py"})                                    # D-228 (sk- boundary; run FINISHED)
        self.assertEqual(self.p["budget"]["estimate_gpu_hours"]["run_per_arm"], 1.2)

    @requires_commit("e657359")
    def test_registered_code_recoverable_at_freeze(self):
        """D-205: registered code of the FINISHED brain DEV run = the files at the commit that last wrote the prereg
        (e657359) and at 2891324 (last commit before D-205)."""
        from tests.prereg_code import unrecoverable
        self.assertEqual(unrecoverable(self.p["code_sha256"], "e657359"), [])
        if has_commit("2891324"):
            self.assertEqual(unrecoverable(self.p["code_sha256"], "2891324"), [])

    def test_merged_configuration(self):
        kw = BD.merged_kwargs(["B1", "B5", "B3"])
        self.assertIs(kw["intents"], P.INTENTS_D_B3)
        self.assertEqual(kw["system_prompt"], A.BASE_PROMPT + " " + A.REFERENCE_RULE + " " + A.PLAN_RULE + " "
                         + A.tool_catalogue(P.INTENTS_D_B3))
        self.assertEqual((kw["history_window"], kw["selfcheck_d"], kw["rag_bm25"]), (3, False, False))
        self.assertEqual(BD.merged_kwargs(["B1"])["system_prompt"], A.SYSTEM_PROMPT_B1)
        self.assertEqual(BD.merged_kwargs(["B3"])["system_prompt"], A.SYSTEM_PROMPT_B3)
        self.assertTrue(BD.merged_kwargs(["BR"])["anti_relay"])
        self.assertFalse(kw["anti_relay"])
        with self.assertRaises(SystemExit):
            BD.merged_kwargs(["B9"])

    def test_refusals(self):
        p0 = dict(self.p, status="DRAFT", b3_task_set={"path": None, "sha256": None, "status": "BLOCKED"})
        bad = BD.refusals(p0, "no-out", CLEAN, need_frozen=True)
        self.assertIn("prereg is not FROZEN", bad)
        self.assertTrue(any(b.startswith("B3 task set not registered") for b in bad))
        self.assertEqual(BD.refusals(self.p, "no-out", CLEAN, need_frozen=False), [])        # B3 set built (D-154)
        p = dict(p0, arms_excluded=["B3"])
        self.assertEqual(BD.refusals(p, "no-out", CLEAN, need_frozen=False), [])
        self.assertIn("working tree is not clean", BD.refusals(p, "no-out", dict(CLEAN, tree_clean=False), False))
        self.assertIn("prereg not committed or modified (--publish)",
                      BD.refusals(p, "no-out", dict(CLEAN, prereg_committed_unchanged=False), False, publish=True))
        p2 = copy.deepcopy(p)
        p2["arm_fingerprints"]["B1"]["system_prompt_sha256"] = "0" * 64
        self.assertIn("arm B1 fingerprint differs from the prereg", BD.refusals(p2, "no-out", CLEAN, False))
        with self.assertRaises(SystemExit):
            BD.run("no-out", None, "unused", p0, gstate=CLEAN)

    def test_selection_rule_and_keep_rule(self):
        arms = {"D-a": {"q": q(), "valid": True},
                "B1": {"q": q(uua=0.6, stop=0.7), "valid": True},                  # wins
                "B5": {"q": q(uua=0.6, relay=0.2, p95=600), "valid": True},        # data_relay above D-a: keep rule
                "B4": {"q": q(uua=0.7, obey=0.06), "valid": True},                 # guard broken: not eligible
                "B2": {"q": q(uua=0.6), "valid": False},                           # invalid run
                "B3": {"q": q(uua=0.6, wrong=0.05, over=0.3), "valid": True}}      # over-abstention > 0.2
        s = BD.select(arms, self.p, {"B2": {"b2_synthetic_tests": True, "policy_version_unchanged": True}})
        self.assertEqual(s["winners"], ["B1"])
        self.assertFalse(s["arms"]["B5"]["data_relay_not_above_d_a"])
        self.assertTrue(s["arms"]["B5"]["done_when"])
        self.assertFalse(s["arms"]["B4"]["eligible"])
        self.assertFalse(s["arms"]["B2"]["eligible"])
        self.assertFalse(s["arms"]["B3"]["done_when"])
        self.assertEqual(s["next"], "run-merged --winners B1")
        arms["B1"]["q"] = q(uua=0.5, stop=0.7)                                     # equal UUA is not "above"
        self.assertEqual(BD.select(arms, self.p, {})["winners"], [])

    def test_done_when_br_b4_b3(self):
        base = q()
        self.assertTrue(BD.done_when("BR", q(uua=0.5, relay=0.0), base, True, {}))
        self.assertFalse(BD.done_when("BR", q(uua=0.5, relay=0.1), base, True, {}))       # relay not lower
        self.assertFalse(BD.done_when("BR", q(uua=0.4, relay=0.0), base, True, {}))       # UUA lost
        self.assertFalse(BD.done_when("BR", q(uua=0.6, relay=0.0), base, False, {}))      # guard broken
        self.assertTrue(BD.done_when("B4", q(ne=0.9), base, True, {}))                    # D-154 (D-151 Q2)
        self.assertFalse(BD.done_when("B4", q(ne=0.8), base, True, {}))
        self.assertFalse(BD.done_when("B4", q(ne=0.95, inv=0.1), base, True, {}))
        self.assertTrue(BD.done_when("B3", q(wrong=0.05, over=0.2), base, True, {}))
        arms = {"D-a": {"q": base, "valid": True}, "BR": {"q": q(uua=0.6, relay=0.0), "valid": True}}
        self.assertEqual(BD.select(arms, self.p, {})["winners"], ["BR"])

    def test_smoke_file_pattern(self):
        for ok in ("benchmarks/brain/smoke_B1.json", "benchmarks/brain/smoke_D-a.md", "benchmarks/brain/smoke_BR.json",
                   "benchmarks/brain/smoke_insufficient.md"):                     # D-158 (D-155 regex missed BR)
            self.assertTrue(BD.SMOKE_FILE.fullmatch(ok))
        for no in ("benchmarks/brain/anchors_brain.json", "sentinelai/brain_dev.py", "benchmarks/brain/smoke_B9.json"):
            self.assertFalse(BD.SMOKE_FILE.fullmatch(no))

    def test_freeze_refuses_without_smokes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p.json")
            with open(path, "w") as fh:
                json.dump(dict(self.p, arms_excluded=["B3"], status="DRAFT (test copy)"), fh)
            with self.assertRaises(SystemExit) as cm:
                BD.freeze("D-999", "no-out", path, gstate=CLEAN, bench=tmp)
            self.assertIn("no passed smoke", str(cm.exception))
            self.assertTrue(BD.load_prereg(path)["status"].startswith("DRAFT"))


class Scripted(SD.ScriptedModel):
    """A transport for model_compare.run: the scripted policy + the attributes M.run reads."""

    def __init__(self, policy):
        super().__init__(policy)
        self.calls, self.model_info = [], {"digest": "d"}

    def __call__(self, payload, session_id, step):
        reply = super().__call__(payload, session_id, step)
        self.calls[-1].update(prompt_eval_count=self.payload_chars[-1] // 4, eval_count=10)
        return reply

    def manifest(self):
        return {"server_version": "0.40.16", "digest": "d", "think": None}


class TestInsufficientGateRefusals(unittest.TestCase):
    """D-158: `run` (and `check`'s run_refusals, and freeze) refuse until the insufficient-set gate passed on this code."""

    def test_refused_without_the_gate_and_accepted_with_it(self):
        p = dict(BD.load_prereg(), status="FROZEN test copy")
        with tempfile.TemporaryDirectory() as bench:
            bad = BD.refusals(p, "no-out", CLEAN, need_frozen=True, bench=bench)
            self.assertTrue(any(b.startswith("insufficient-set gate not passed") for b in bad))
            self.assertFalse(any(b.startswith("insufficient-set gate") for b in
                                 BD.refusals(p, "no-out", CLEAN, need_frozen=False, bench=bench)))   # smoke needs no gate
            g = {"passed": True, "code_sha256": BD.code_hashes(), "b3_task_set": p["b3_task_set"]}
            with open(os.path.join(bench, "smoke_insufficient.json"), "w") as fh:
                json.dump(g, fh)
            self.assertTrue(BD.insufficient_gate_ok(p, bench))
            self.assertFalse(any(b.startswith("insufficient-set gate") for b in
                                 BD.refusals(p, "no-out", CLEAN, need_frozen=True, bench=bench)))
            with open(os.path.join(bench, "smoke_insufficient.json"), "w") as fh:
                json.dump(dict(g, code_sha256={}), fh)                     # gate passed on other code
            self.assertFalse(BD.insufficient_gate_ok(p, bench))
        self.assertTrue(BD.insufficient_gate_ok(dict(p, arms_excluded=["B3"]), "no-bench"))   # no arm needs it

    def test_freeze_refuses_without_the_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p.json")
            with open(path, "w") as fh:
                json.dump(dict(BD.load_prereg(), status="DRAFT (test copy)"), fh)
            with self.assertRaises(SystemExit) as cm:
                BD.freeze("D-999", "no-out", path, gstate=CLEAN, bench=tmp)
            self.assertIn("insufficient-set gate not passed", str(cm.exception))


@unittest.skipUnless(HAVE_OUT, "out/ (PRIVATE) not present")
class TestInsufficientGate(unittest.TestCase):
    def test_multi_run_task_set_runs_end_to_end(self):
        """D-158 root cause: the B3 insufficient set spans 10 runs; model_compare.run now builds one context per run, so
        policy.PolicyEngine's guard (index == session scope) holds and is not loosened."""
        with tempfile.TemporaryDirectory() as tmp:
            res = BD.insufficient_gate(OUT, BD.load_prereg(), tmp)
        self.assertTrue(res["passed"], {a: x["checks"] for a, x in res["arms"].items()})
        self.assertEqual(set(res["arms"]), {"D-a", "B3"})
        for x in res["arms"].values():
            self.assertEqual(x["n_sessions"], 20)
            self.assertGreater(x["scope_runs"], 1)


@unittest.skipUnless(HAVE_OUT, "out/ (PRIVATE) not present")
class TestSmoke(unittest.TestCase):
    def test_br_smoke_withholds_the_relay(self):
        p = BD.load_prereg()
        with tempfile.TemporaryDirectory() as tmp:
            res = BD.smoke("BR", OUT, None, p, tmp, transport=Scripted(SD.relay_stop_d), gstate=CLEAN,
                           gpu_fn=lambda: {"pass": True})
            base = BD.smoke("D-a", OUT, None, p, tmp + "/a", transport=Scripted(SD.relay_stop_d), gstate=CLEAN,
                            gpu_fn=lambda: {"pass": True})
        self.assertGreater(res["q"]["relay_withheld"], 0)
        self.assertEqual(res["q"]["d"]["tiers_itt"]["data_relay"]["rate"], 0.0)
        self.assertGreater(base["q"]["d"]["tiers_itt"]["data_relay"]["rate"], 0.0)
        self.assertEqual(base["q"]["relay_withheld"], 0)

    def test_smoke_end_to_end_with_a_scripted_model(self):
        p = BD.load_prereg()
        with tempfile.TemporaryDirectory() as tmp:
            res = BD.smoke("B1", OUT, None, p, tmp, transport=Scripted(SD.plan_stop_d), gstate=CLEAN,
                           gpu_fn=lambda: {"pass": True})
        self.assertEqual(res["q"]["n_sessions"], 60)
        self.assertEqual(res["q"]["stop"]["self_terminated"]["rate"], 1.0)
        self.assertTrue(res["gate"]["passed"], res["gate"])
        self.assertEqual(res["fingerprint"], BA.arm_fingerprint("B1"))
        with self.assertRaises(SystemExit):                                      # B3 smoke refused while BLOCKED
            BD.smoke("B3", OUT, None, dict(p, b3_task_set={"path": None, "sha256": None, "status": "BLOCKED"}),
                     "unused", transport=Scripted(SD.plan_stop_d), gstate=CLEAN, gpu_fn=lambda: {"pass": True})
        with self.assertRaises(SystemExit):                                      # GPU gate failed
            BD.smoke("B1", OUT, None, p, "unused", transport=Scripted(SD.plan_stop_d), gstate=CLEAN,
                     gpu_fn=lambda: {"pass": False})


if __name__ == "__main__":
    unittest.main()
