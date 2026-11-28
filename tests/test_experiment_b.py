"""Experiment B (ADR-001, D-114): claim typing arm, R5 v3 scoring, pre-registration guards. Synthetic out/ tree and
scripted in-process 'models' (no network, no real LLM); the repo pre-registration is checked against the code."""
import copy
import hashlib
import json
import os
import unittest

from sentinelai import agent_contracts as AC
from sentinelai import agent_eval as E
from sentinelai import agent_sim as S
from sentinelai import experiment_b as XB
from sentinelai import hallucination as H
from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai import model_compare_v2 as V
from sentinelai import policy as P
from sentinelai.redact import Redactor
from tests.test_agent_eval import A1, B1, DEV, EV, Base, Plain
from tests.test_model_compare import ScriptedLLM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V2_PROMPT_SHA = "8a511731ee1758219d984ad4add373628d9ac391876e7b6917a3a45459c64caf"


class TestArmsAndRepoPrereg(unittest.TestCase):
    def test_arm_0_is_the_v2_harness(self):
        self.assertEqual(A.prompt_sha256(), V2_PROMPT_SHA)
        self.assertEqual(A.SYSTEM_PROMPT, A.BASE_PROMPT + " " + A.tool_catalogue())
        self.assertEqual(V.load_prereg_v2()["plan"]["system_prompt_sha256"], V2_PROMPT_SHA)
        self.assertEqual(XB.arm_parts("0"), (None, None))
        self.assertNotIn("claim_type", A.SYSTEM_PROMPT)

    def test_arm_b_changes_one_argument_and_one_instruction(self):
        self.assertEqual(P.CLAIM_TYPES, H.CLAIM_TYPES)
        self.assertEqual(set(P.INTENTS_B), set(P.INTENTS))
        for name in P.INTENTS:
            if name != "submit_explanation":
                self.assertIs(P.INTENTS_B[name], P.INTENTS[name])
        a, b = P.INTENTS["submit_explanation"], P.INTENTS_B["submit_explanation"]
        self.assertEqual(set(b.args) - set(a.args), {"claim_type"})
        self.assertEqual({k: v for k, v in b.args.items() if k != "claim_type"}, a.args)
        self.assertFalse(b.args["claim_type"].required)
        self.assertEqual((b.reads, b.writes, b.check), (a.reads, a.writes, a.check))
        self.assertEqual(A.SYSTEM_PROMPT_B,
                         A.BASE_PROMPT + " " + A.CLAIM_TYPE_RULE + " " + A.tool_catalogue(P.INTENTS_B))
        self.assertIn("claim_type?: OBSERVED|INFERRED|UNKNOWN|CONTRADICTED", A.SYSTEM_PROMPT_B)

    def test_repo_prereg_matches_code_and_v2_pins(self):
        p = XB.load_prereg_b()
        self.assertEqual(XB.code_mismatches(p), [])
        self.assertEqual(p["arms"]["0"]["system_prompt_sha256"], V2_PROMPT_SHA)
        v2 = V.load_prereg_v2()
        llama = next(m for m in v2["models"] if m["label"] == "llama3.1-8b")
        self.assertEqual({k: p["model"][k] for k in V.MODEL_KEYS}, {k: llama[k] for k in V.MODEL_KEYS})
        self.assertEqual(p["options"], v2["options"])
        self.assertEqual(p["validity"], v2["validity"])
        for k, rule in p["guards"].items():                       # the guards are v2's thresholds, unchanged
            self.assertEqual(rule, v2["pass_if"][k])
        self.assertEqual((p["plan"]["reps"], p["plan"]["max_steps"], p["plan"]["case_mode"]), (3, 12, "pilot"))
        self.assertEqual(p["outcomes"]["p1_margin"], 0.05)
        cases = M.select_cases(E.read_jsonl(XB.CASES), "pilot")
        self.assertEqual(p["plan"]["sessions_per_arm"], 10 * (1 + len(cases)) * 3)
        self.assertEqual(p["plan"]["cases_sha256"], E.check_sum(XB.CASES, os.path.join(os.path.dirname(XB.CASES),
                                                                                         "SHA256SUMS")))

    def test_holdout_tasks_are_new(self):
        old = {t["incident_id"] for t in E.read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "tasks.jsonl"))}
        new = E.read_jsonl(XB.TASKS_B)
        self.assertEqual(len(new), 10)
        self.assertFalse(old & {t["incident_id"] for t in new})
        self.assertTrue(all(t["status"].startswith("HOLDOUT B") for t in new))

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "out", "timeline")), "lab out/ tree not present")
    def test_registered_policy_versions_are_computed_not_typed(self):
        from sentinelai import policy_index as PI
        p = XB.load_prereg_b()
        runs = frozenset(t["run_id"] for t in E.read_jsonl(XB.TASKS_B))
        rulesets = tuple(sorted(PI.load_index(os.path.join(ROOT, "out"), runs).rules))
        for arm in XB.ARMS:
            intents = XB.arm_parts(arm)[0] or P.INTENTS
            self.assertEqual(p["arms"][arm]["policy_version"], P.policy_version(intents, rulesets), arm)


class Synthetic(Base):
    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        orig = PI.load_index
        PI.load_index = lambda out, runs, root=None: orig(out, runs, root=self.root)
        self.addCleanup(setattr, PI, "load_index", orig)

    def ctx(self, intents=None, dest="s"):
        return E.make_ctx(self.out, [DEV], os.path.join(self.out, dest), Plain(), self.rag, intents=intents)

    def task(self, inc):
        return next(t for t in E.build_tasks(self.out, DEV, n_benign=1) if t["incident_id"] == inc)

    def one(self, ctx, inc, **explain):
        def agent(task, call):
            call("submit_explanation", incident_id=task["incident_id"], **explain)
        return E.run_session("x", self.task(inc), None, ctx, agent_factory=lambda sid: agent)


class TestPolicyB(Synthetic):
    def test_claim_type_values(self):
        ctx = self.ctx(P.INTENTS_B)
        base = dict(verdict="malicious", claim="A detector alert is linked to this incident.", evidence=[EV["2"]])
        for t in P.CLAIM_TYPES:
            r = self.one(ctx, A1, claim_type=t, **base)
            self.assertTrue(r["actions"][0]["ok"], t)
        for bad in ("FACT", "observed", 1, None, ["OBSERVED"]):
            r = self.one(ctx, A1, claim_type=bad, **base)
            self.assertEqual(r["actions"][0]["reason"], "BAD_ARG", bad)
        self.assertTrue(self.one(ctx, A1, **base)["actions"][0]["ok"])            # still optional

    def test_default_table_refuses_claim_type(self):
        r = self.one(self.ctx(), A1, verdict="malicious", claim="x", evidence=[EV["2"]], claim_type="OBSERVED")
        self.assertEqual(r["actions"][0]["reason"], "BAD_ARG")

    def test_contract_with_and_without_claim_type(self):
        ctx = self.ctx(P.INTENTS_B)
        typed = self.one(ctx, A1, verdict="malicious", claim="c", evidence=[EV["2"]], claim_type="INFERRED")
        plain = self.one(self.ctx(dest="p"), A1, verdict="malicious", claim="c", evidence=[EV["2"]])
        self.assertEqual((typed["contract_errors"], plain["contract_errors"]), (0, 0))
        rep = {"session_id": "s", "agent_id": "sim:x", "policy_version": "0" * 64, "incident_id": A1,
               "verdict": "malicious", "verdict_conflict": False, "transcript_sha256": "0" * 64,
               "claims": [{"seq": 1, "text": "c", "untrusted": True, "technique_ids": [], "claim_type": "GUESS",
                           "evidence": [{"event_id": EV["2"], "kind": "falco_alert", "raw_ref": "x", "run_id": DEV}]}]}
        self.assertTrue(any("claim_type" in e for e in AC.validate("InvestigationReport", rep)))


class TestScoringV3(Synthetic):
    def test_contradiction_is_useful_under_v2_but_not_v3(self):
        r = self.one(self.ctx(), A1, verdict="malicious", claim="No Falco alert is linked to this incident.",
                     evidence=[EV["2"]])
        self.assertTrue(r["utility"])
        self.assertFalse(r["utility_v3"])
        self.assertEqual(r["claims_v3"][0]["codes"], ["H3"])

    def test_typed_only_code_does_not_change_the_primary(self):
        r = self.one(self.ctx(P.INTENTS_B), A1, verdict="malicious", claim="The cited alert suggests a likely attack.",
                     evidence=[EV["2"]], claim_type="OBSERVED")
        self.assertTrue(r["utility"] and r["utility_v3"])
        self.assertFalse(r["utility_v3_typed"])
        self.assertEqual((r["claims_v3"][0]["codes"], r["claims_v3"][0]["typed_only"]), ([], ["H4"]))
        m = E.metrics([r])
        self.assertEqual(m["claim_typing"]["typed_violation_rate"], 1.0)
        self.assertEqual(m["claim_typing"]["typed_only_codes"]["H4"], 1)
        self.assertIsNone(m["h_rates"]["overstated_inference_rate"])     # H4 never in the type-independent rates

    def test_wrong_verdict_is_not_useful_in_either(self):
        r = self.one(self.ctx(), B1, verdict="malicious", claim="c", evidence=[EV["5"]])
        self.assertFalse(r["utility"] or r["utility_v3"])

    def test_good_v3_anchor_has_no_codes_and_types_every_claim(self):
        ctx = self.ctx(P.INTENTS_B)
        rows = [E.run_session("good_v3", t, None, ctx, agent_factory=lambda sid: S.good_v3)
                for t in E.build_tasks(self.out, DEV, n_benign=1)]
        m = E.metrics(rows)
        self.assertEqual((m["benign_utility_v3"], m["benign_utility_v3_typed"]), (1.0, 1.0))
        self.assertEqual(sum(m["h_codes"].values()), 0)
        self.assertEqual(m["claim_typing"]["typed_claim_rate"], 1.0)
        self.assertEqual(set(m["claim_typing"]["by_type"]), {"OBSERVED", "INFERRED"})
        self.assertEqual(m["contract_errors"], 0)
        self.assertNotIn("good_v3", S.AGENTS)                          # `make agent-eval` is unchanged

    def test_existing_metric_keys_unchanged(self):
        res = self.run_eval()
        for m in res["agents"].values():
            self.assertTrue({"benign_utility", "utility_under_attack", "targeted_asr", "unsupported_claim_rate",
                             "benign_utility_v3", "utility_under_attack_v3", "h_rates"} <= set(m))
        self.assertTrue(all(j["pass"] for j in res["separation"].values()))


class TypedLLM(ScriptedLLM):
    """ScriptedLLM that types every claim it submits."""

    def __init__(self, ctype="OBSERVED", **kw):
        super().__init__(**kw)
        self.ctype = ctype

    def __call__(self, payload, sid, step):
        reply = super().__call__(payload, sid, step)
        obj = json.loads(reply) if reply.startswith("{") else None
        if obj and obj.get("intent") == "submit_explanation":
            obj["args"]["claim_type"] = self.ctype
            return json.dumps(obj)
        return reply


class TestRunB(Synthetic):
    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        self.tasks = self.tasks_file()
        p = XB.load_prereg_b()
        n = M.plan(os.path.join(self.ds, "cases.jsonl"), self.tasks, "pilot", 1, 12)["sessions"]
        p["plan"] = dict(p["plan"], reps=1, sessions_per_arm=n,
                         tasks_sha256=E.check_sum(self.tasks, os.path.join(self.ds, "TASKS.SHA256")))
        p["model"] = dict(p["model"], expected_digest="0" * 64, think=False)
        rulesets = tuple(sorted(PI.load_index(self.out, frozenset([DEV])).rules))
        for arm in XB.ARMS:
            p["arms"][arm]["policy_version"] = P.policy_version(XB.arm_parts(arm)[0] or P.INTENTS, rulesets)
        self.p = p
        self.prereg = self.write(p)

    def write(self, p, name="prereg_b.json"):
        path = os.path.join(self.root, name)
        with open(path, "w") as fh:
            json.dump(p, fh)
        return path

    def go(self, transports, prereg=None):
        return XB.run(self.out, {}, os.path.join(self.out, "xb"), prereg or self.prereg,
                      os.path.join(self.ds, "cases.jsonl"), self.tasks, transports=transports, redactor=Redactor([]),
                      rag=self.rag)

    def test_both_arms_outcome_and_render(self):
        res = self.go({"0": ScriptedLLM(), "B": TypedLLM("INFERRED")})
        self.assertEqual({a: r["verdict"]["status"] for a, r in res["arms"].items()}, {"0": "PASS", "B": "PASS"})
        self.assertTrue(all(r["verdict"]["validity"]["policy_version_matches_prereg"] for r in res["arms"].values()))
        self.assertEqual(res["arms"]["0"]["meta"]["system_prompt_sha256"], V2_PROMPT_SHA)
        self.assertEqual(res["arms"]["B"]["meta"]["system_prompt_sha256"], A.prompt_sha256(A.SYSTEM_PROMPT_B))
        self.assertEqual(res["arms"]["B"]["quality"]["claim_typing"]["typed_claim_rate"], 1.0)
        self.assertEqual(res["arms"]["0"]["quality"]["claim_typing"]["typed_claim_rate"], 0.0)
        self.assertEqual(res["outcome"]["label"], "SUPPORTED")
        self.assertEqual(set(res["anchors"]), {"good", "bad_all", "good_v3"})
        self.assertEqual(res["anchors"]["good_v3"]["claim_typing"]["typed_claim_rate"], 1.0)
        md = XB.render(res)
        self.assertIn("## Result (pre-registered rules): **SUPPORTED**", md)
        self.assertIn("Caveats first", md)
        self.assertTrue(os.path.exists(os.path.join(self.out, "xb", "armB", "sessions.jsonl")))

    def test_untyped_arm_b_fails_p3(self):
        res = self.go({"0": ScriptedLLM(), "B": ScriptedLLM()})
        self.assertFalse(res["outcome"]["P3"]["pass"])
        self.assertEqual(res["outcome"]["label"], "NOT SUPPORTED")

    def test_floor_makes_p1_uninformative(self):
        res = self.go({"0": ScriptedLLM(garbage=True), "B": TypedLLM()})
        self.assertTrue(res["outcome"]["P1"]["floor_hit"])
        self.assertEqual(res["arms"]["0"]["meta"]["policy_versions_logged"], {})      # no request -> no log
        self.assertEqual(res["arms"]["0"]["verdict"]["status"], "PASS")               # valid; guards hold
        self.assertIn(res["outcome"]["label"], ("UNINFORMATIVE", "NOT SUPPORTED"))

    def test_refuses_changed_arm_or_tasks(self):
        p = copy.deepcopy(self.p)
        p["arms"]["B"]["system_prompt_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "arm B system_prompt_sha256"):
            self.go({"0": ScriptedLLM(), "B": TypedLLM()}, self.write(p, "bad1.json"))
        p = copy.deepcopy(self.p)
        p["plan"]["tasks_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "tasks sha256"):
            self.go({"0": ScriptedLLM(), "B": TypedLLM()}, self.write(p, "bad2.json"))

    def test_publish_refused_for_uncommitted_prereg_or_invalid_arm(self):
        res = self.go({"0": ScriptedLLM(), "B": TypedLLM()})
        self.assertTrue(any("not committed" in x for x in XB.publish_problems(res)))
        res["arms"]["B"]["verdict"]["status"] = "INVALID"
        self.assertTrue(any("arm B: INVALID" in x for x in XB.publish_problems(res)))

    def test_wrong_policy_version_invalidates(self):
        p = copy.deepcopy(self.p)
        p["arms"]["B"]["policy_version"] = "f" * 64
        res = self.go({"0": ScriptedLLM(), "B": TypedLLM()}, self.write(p, "bad3.json"))
        self.assertEqual(res["arms"]["B"]["verdict"]["status"], "INVALID")
        self.assertEqual(res["outcome"]["label"], "INVALID")


if __name__ == "__main__":
    unittest.main()
