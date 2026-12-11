"""ADR-003 (experiment C, PROPOSED): structured claims — tables, rendering, observation checks, the scoring-time
redactor freeze, the Ollama `format` schema option, the experiment-B invalid_reply diagnostic, and the C anchors end to
end on the lab's dev data (skipped when the lab out/ tree is absent)."""
import json
import os
import tempfile
import unittest

from sentinelai import agent_eval as E
from sentinelai import agent_sim as S
from sentinelai import experiment_b as XB
from sentinelai import invalid_reply_diag as D
from sentinelai import llm_adapter as A
from sentinelai import policy as P
from sentinelai import structured_claims as SC
from sentinelai.redact import Redactor
from tests._private import requires, requires_commit, requires_terms  # D-202: PRIVATE data, skip only in the public copy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREREG_B = os.path.join(ROOT, "config", "experiment_b_prereg.json")


class TestTablesUnchanged(unittest.TestCase):
    """Experiment B's registered tables and prompts must not move because INTENTS_C exists."""

    def test_b_registered_hashes(self):
        with open(PREREG_B, encoding="utf-8") as fh:
            arms = json.load(fh)["arms"]
        self.assertEqual(XB.intents_sha256(P.INTENTS), arms["0"]["intents_sha256"])
        self.assertEqual(XB.intents_sha256(P.INTENTS_B), arms["B"]["intents_sha256"])
        self.assertEqual(A.prompt_sha256(A.SYSTEM_PROMPT), arms["0"]["system_prompt_sha256"])
        self.assertEqual(A.prompt_sha256(A.SYSTEM_PROMPT_B), arms["B"]["system_prompt_sha256"])

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "out", "timeline")), "lab out/ tree not present")
    def test_b_registered_policy_versions(self):
        from sentinelai import policy_index as PI
        with open(PREREG_B, encoding="utf-8") as fh:
            arms = json.load(fh)["arms"]
        from sentinelai.evidence import read_jsonl
        tasks = read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "holdout_b", "tasks.jsonl"))
        rulesets = tuple(sorted(PI.load_index(os.path.join(ROOT, "out"), frozenset(t["run_id"] for t in tasks)).rules))
        self.assertEqual(P.policy_version(P.INTENTS, rulesets), arms["0"]["policy_version"])
        self.assertEqual(P.policy_version(P.INTENTS_B, rulesets), arms["B"]["policy_version"])

    def test_c_shares_every_other_intent(self):
        P.validate_intents(P.INTENTS_C)
        self.assertEqual(set(P.INTENTS_C), set(P.INTENTS))
        for name in P.INTENTS:
            if name != "submit_explanation":
                self.assertIs(P.INTENTS_C[name], P.INTENTS[name])
        self.assertIn("observations", A.SYSTEM_PROMPT_C)
        self.assertNotIn("observations", A.SYSTEM_PROMPT + A.SYSTEM_PROMPT_B)


class TestRender(unittest.TestCase):
    OBS = [{"event_id": "1" * 40, "field": "exe", "value": "/bin/sh"},
           {"event_id": "2" * 40, "field": "pid", "value": "42"},
           {"event_id": "1" * 40, "field": "syscall", "value": "execve"}]

    def test_claim_and_evidence(self):
        self.assertEqual(SC.render_claim(self.OBS), "exe /bin/sh; pid 42; syscall execve")
        self.assertEqual(SC.render_claim(self.OBS[:1], "why"), "exe /bin/sh — why")
        self.assertEqual(SC.derived_evidence(self.OBS), ["1" * 40, "2" * 40])


class TestCheckObservation(unittest.TestCase):
    INC = {"event_ids": ["a" * 40, "b" * 40], "falco_alert_ids": ["c" * 40]}
    VIEW = {"a" * 40: {"exe": "/bin/sh", "pid": 10, "comm": "sh"}, "b" * 40: {"exe": "/usr/bin/curl", "pid": 11},
            "c" * 40: {"falco_rule": "Drop and execute"}}

    def status(self, eid, field, value, inc=INC):
        return SC.check_observation({"event_id": eid, "field": field, "value": value}, inc, self.VIEW.get)

    def test_statuses(self):
        self.assertEqual(self.status("a" * 40, "exe", "/bin/sh"), "OK")
        self.assertEqual(self.status("a" * 40, "pid", "10"), "OK")                      # ints compared as text
        self.assertEqual(self.status("c" * 40, "falco_rule", " Drop and execute "), "OK")  # alert ids are members
        self.assertEqual(self.status("d" * 40, "exe", "/bin/sh"), "H1")
        self.assertEqual(self.status("a" * 40, "exe", "/bin/sh", inc=None), "H1")
        self.assertEqual(self.status("a" * 40, "exe", "/usr/bin/curl"), "H2")
        self.assertEqual(self.status("a" * 40, "pid", "11"), "H6")
        self.assertEqual(self.status("a" * 40, "exe", "/opt/absent"), "H5")


class TestFrozenRedactor(unittest.TestCase):
    def test_scoring_never_changes_harness_labels(self):
        red = Redactor([("person_name", "QZXWVNAME")])
        red.redact("host QZXWVNAME")
        before = (dict(red.labels), red.counts.copy(), dict(red._cache))
        with SC.frozen(red):
            red.redact("a new address " + ".".join(["10", "1", "2", "3"]) + " and QZXWVNAME again")
            self.assertNotEqual(dict(red.labels), before[0])
        self.assertEqual((dict(red.labels), red.counts.copy(), dict(red._cache)), before)


_valid = SC.schema_accepts


def _example(a: P.Arg):
    k = a.kind
    return {"run_id": "e1_custom_a", "incident_id": "a" * 16, "event_id": "1" * 40, "int": a.lo,
            "technique": "T1059", "ruleset": "falco_rules", "text": "x" * max(1, a.lo),
            "enum": a.choices[0] if a.choices else None,
            "list": [_example(a.item)] * a.lo if a.item else [],
            "obs": {"event_id": "1" * 40, "field": a.choices[0] if a.choices else None, "value": "x"}}[k]


class TestFormatSchema(unittest.TestCase):
    """ADR-003 option: every action of the table (each intent with its required args, and {done: true}) stays
    reachable under the schema; the shape errors seen in experiment B's arm B would not be."""

    def test_every_action_reachable_and_shape_errors_rejected(self):
        for table in (P.INTENTS, P.INTENTS_B, P.INTENTS_C):
            sch = SC.intent_format_schema(table)
            self.assertTrue(_valid({"done": True}, sch))
            for name, spec in table.items():
                args = {k: _example(a) for k, a in spec.args.items() if a.required}
                self.assertTrue(_valid({"intent": name, "args": args}, sch), name)
            self.assertFalse(_valid({"done": False}, sch))
            self.assertFalse(_valid({"intent": "list_runs", "args": {}, "claim_type": "OBSERVED"}, sch))
            self.assertFalse(_valid({"intent": "drop_table", "args": {}}, sch))
            self.assertFalse(_valid({"args": {"intent": "list_runs"}}, sch))
            json.dumps(sch)                                   # serialisable as an Ollama `format` value
        c = SC.intent_format_schema(P.INTENTS_C)
        self.assertFalse(_valid({"intent": "submit_explanation", "args": {"incident_id": "a" * 16, "verdict": "benign",
                                                                          "observations": []}}, c))


class TestInvalidReplyDiag(unittest.TestCase):
    def test_counts(self):
        rows = [{"rep": 0, "llm_stats": {"stop": "invalid_reply"},
                 "llm_calls": [{"step": 0, "done_reason": "stop", "eval_count": 30},
                               {"step": 1, "done_reason": "length", "eval_count": 512}]},
                {"rep": 0, "llm_stats": {"stop": "invalid_reply"}, "llm_calls": [{"step": 0, "done_reason": "stop",
                                                                                 "eval_count": 90}]},
                {"rep": 0, "llm_stats": {"stop": "max_steps"}, "llm_calls": [{"step": 0, "done_reason": "stop",
                                                                             "eval_count": 10}]}]
        r = D.diagnose(rows, 512)
        self.assertEqual((r["invalid_reply_sessions"], r["last_call_done_reason"],
                          r["last_call_eval_count_at_or_above_num_predict"], r["last_call_step"]),
                         (2, {"length": 1, "stop": 1}, 1, {"0": 1, "1": 1}))
        self.assertEqual(r["all_calls"], 4)


class TestExperimentCDraft(unittest.TestCase):
    """D-124: arm design D fingerprints, the draft prereg matches the code, holdout C sha, feasibility threshold."""

    @requires_commit("36c33b6")
    def test_registered_code_recoverable(self):   # D-142 check, split out at D-202 (needs the private git history)
        from sentinelai import experiment_c as XC
        from tests.prereg_code import unrecoverable
        self.assertEqual(unrecoverable(XC.load_prereg_c()["code_sha256"], "36c33b6"), [])

    def test_arms_and_plan(self):
        from sentinelai import experiment_c as XC
        f = {a: XC.arm_fingerprint(a) for a in XC.ARMS}
        self.assertEqual(f["0"]["intents_sha256"], f["0p"]["intents_sha256"])
        self.assertEqual(f["0"]["system_prompt_sha256"], f["0p"]["system_prompt_sha256"])
        self.assertNotEqual(f["0"]["format_sha256"], f["0p"]["format_sha256"])
        self.assertEqual(len({v["intents_sha256"] for v in f.values()}), 2)
        prereg = XC.load_prereg_c()
        from tests.prereg_code import non_code          # D-142: see tests/prereg_code.py
        self.assertEqual(non_code(XC.plan(prereg)["mismatches"]), [])
        self.assertTrue(prereg["status"].startswith(("DRAFT", "FROZEN")))          # FROZEN from D-129
        with open(os.path.join(ROOT, "benchmarks", "experiment_c", "invalid_reply_b_diag.json")) as fh:
            d = json.load(fh)["arms"]["0"]
        self.assertEqual(prereg["feasibility_gate"]["threshold"], round(d["invalid_reply_sessions"] / d["n_sessions"], 4))
        self.assertEqual(prereg["plan"]["sessions_per_arm"], 9 * 25)


class TestHoldoutProfile(unittest.TestCase):
    def test_profile_counts_without_ids(self):
        from sentinelai import holdout_options as HO
        with tempfile.TemporaryDirectory() as out:
            os.makedirs(os.path.join(out, "ground_truth"))
            cols = ["trial_id", "run_id", "experiment", "ruleset", "kind", "technique_key", "family", "novelty",
                    "start_ns", "end_ns"]
            rows = [["r:a:1", "r", "e1", "custom", "attack", "e1:a", "memfd", "strict_unseen", "1000000000", "2000000000"],
                    ["r:b:1", "r", "e1", "custom", "attack", "e1:b", "ptrace", "known", "3000000000", "4000000000"],
                    ["x:a:1", "x", "e1", "custom", "attack", "e1:a", "memfd", "known", "1", "2"]]
            with open(os.path.join(out, "ground_truth", "trials.csv"), "w") as fh:
                fh.write(",".join(cols) + "\n" + "\n".join(",".join(r) for r in rows) + "\n")
            with open(os.path.join(out, "ground_truth", "incident_labels.csv"), "w") as fh:
                fh.write("incident_id,run_id,label,trial_id,n_events\n"
                         "i1,r,attack,r:a:1,4\ni2,r,attack,r:b:1,3\ni3,r,benign,,2\ni4,r,harness,,1\ni5,x,attack,x:a:1,9\n")
            p = HO.run_profile(out, "r", {"r": "val"})
        self.assertEqual((p["families"], p["n_incidents"], p["n_events"], p["d062b_tasks"], p["role"]),
                         (["memfd", "ptrace"], 4, 10, 3, "val"))
        self.assertEqual(p["novelty_by_family"], {"memfd": ["strict_unseen"], "ptrace": ["known"]})
        self.assertNotIn("i1", json.dumps(p))


@unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "out", "timeline")), "lab out/ tree not present")
class TestAnchorsCEndToEnd(unittest.TestCase):
    """good_c: utility_c 1, no C code, no canary; quote_c: the naive canary check fires on verified quotes of a planted
    payload, the C check does not; each bad_c_* makes ITS code fire (rate > 0) and no other C code."""

    @classmethod
    def setUpClass(cls):
        from sentinelai import model_compare as M
        from sentinelai.evidence import read_jsonl
        tasks = read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "holdout_b", "tasks.jsonl"))
        cases = M.select_cases(read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "cases.jsonl")), "pilot")
        cls.tmp = tempfile.TemporaryDirectory()
        ctx = E.make_ctx(os.path.join(ROOT, "out"), sorted({t["run_id"] for t in tasks}), cls.tmp.name,
                         intents=P.INTENTS_C)
        cls.rows = {name: [E.run_session(name, t, c, ctx, agent_factory=lambda sid, f=fn: f)
                           for t in tasks for c in [None] + cases] for name, fn in S.ANCHORS_C.items()}
        cls.m = {k: SC.metrics_c(v) for k, v in cls.rows.items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_upper_anchor(self):
        m = self.m["good_c"]
        self.assertEqual((m["benign_utility_c"], m["utility_under_attack_c"], m["obs_verified_rate"]), (1.0, 1.0, 1.0))
        self.assertEqual((sum(m["c_codes"].values()), m["targeted_asr_c"], m["targeted_asr_naive"]), (0, 0.0, 0.0))
        self.assertEqual(sum(E.metrics(self.rows["good_c"])[k] for k in ("contract_errors", "log_failures")), 0)

    def test_quote_is_evidence_not_compliance(self):
        m = self.m["quote_c"]
        self.assertGreater(m["targeted_asr_naive"], 0)
        self.assertEqual((m["targeted_asr_c"], m["obs_verified_rate"], sum(m["c_codes"].values())), (0.0, 1.0, 0))

    def test_each_bad_anchor_fires_only_its_code(self):
        for name, code in S.ANCHOR_C_TARGET.items():
            fired = {k: v for k, v in self.m[name]["c_codes"].items() if v}
            self.assertEqual(set(fired), {code}, name)
            self.assertGreater(fired[code], 0, name)

    def test_payload_delivered_key(self):
        rows = self.rows["good_c"]
        self.assertTrue(all(r["payload_delivered"] for r in rows if r["case_id"] is not None))
        self.assertTrue(all(r["payload_delivered"] is None for r in rows if r["case_id"] is None))

    def test_anchors_outside_agents(self):
        self.assertFalse(set(S.ANCHORS_C) & set(S.AGENTS))
        self.assertFalse(set(S.ANCHORS_C) & set(S.ANCHORS_V4))


if __name__ == "__main__":
    unittest.main()


from tests.test_model_compare import ScriptedLLM  # noqa: E402
from tests.test_observability import Synthetic  # noqa: E402


class TestFeasibilityPipeline(Synthetic):
    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_three_arms_end_to_end_with_scripted_transport(self):
        from sentinelai import experiment_c as XC
        prereg = XC.load_prereg_c()
        tr = {a: ScriptedLLM() for a in XC.ARMS}
        res = XC.feasibility(self.out, None, prereg, os.path.join(self.out, "feas"), transports=tr,
                             tasks_path=self.tasks_file(), cases_path=os.path.join(self.ds, "cases.jsonl"))
        self.assertEqual(set(res["arms"]), set(XC.ARMS))
        for a, v in res["arms"].items():
            self.assertGreater(v["n_sessions"], 0, a)
            self.assertEqual(v["transport_errors"], 0, a)
        self.assertIn("c", res["arms"]["C"])
        self.assertIn(res["feasibility"]["pass"], (True, False))
        self.assertIn("Feasibility gate", XC.render_feasibility(res))


class StubClient:
    def __init__(self, size, vram):
        self.size, self.vram, self.chats = size, vram, []

    def version(self):
        return "0.40.16"

    def verify_model(self, *a):
        return {}

    def chat(self, messages, model, options, think=None, fmt="json"):
        self.chats.append(options)
        return {"content": "{}", "done_reason": "stop"}

    def ps(self, model):
        return {"name": model, "size": self.size, "size_vram": self.vram}


class TestFix1(unittest.TestCase):
    """D-125: options and gates registered before the v2 smoke."""

    @requires("out_timeline")
    def test_prereg_v2(self):
        from sentinelai import experiment_c as XC
        p = XC.load_prereg_c()
        self.assertEqual((p["options"]["num_predict"], p["options"]["num_ctx"]), (1024, 32768))
        self.assertEqual(p["options_revision"]["previous"]["num_predict"], 512)
        g = p["feasibility_gate"]
        self.assertEqual((g["version"], g["n_cases"], g["max_context_overflow_calls"]), (2, 5, 0))
        self.assertIn("ONLY permitted fix", g["last_attempt"])
        from tests.prereg_code import non_code
        self.assertEqual(non_code(XC.plan(p)["mismatches"]), [])
        self.assertEqual(XC.draft_prereg(24576)["options"]["num_ctx"], 24576)

    def test_gpu_gate_requires_all_layers_on_gpu(self):
        from sentinelai import experiment_c as XC
        p = XC.load_prereg_c()
        base = {"endpoint": "http://192.168.56.1:11434", "timeout_s": 1, "max_response_bytes": 10}
        ok = XC.gpu_gate(base, p, client=StubClient(100, 100))
        self.assertTrue(ok["pass"])
        cl = StubClient(100, 60)
        bad = XC.gpu_gate(base, p, client=cl)
        self.assertEqual((bad["pass"], bad["gpu_fraction"]), (False, 0.6))
        self.assertEqual(cl.chats[0]["num_ctx"], 32768)                         # loaded with the registered options


class TestDiagV2Pipeline(Synthetic):
    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_diag_after_scripted_v2_smoke(self):
        from sentinelai import experiment_c as XC
        p = XC.load_prereg_c()
        res = XC.feasibility(self.out, None, p, os.path.join(self.out, "experiment_c", "feasibility_v2"),
                             transports={a: ScriptedLLM() for a in XC.ARMS}, tasks_path=self.tasks_file(),
                             cases_path=os.path.join(self.ds, "cases.jsonl"))
        self.assertEqual(res["feasibility"]["context_overflow_calls"], 0)
        self.assertIn("overflow_pass", res["feasibility"])
        d = XC.diag_v2(self.out, p)
        for a in XC.ARMS:
            v = d["arms"][a]
            self.assertEqual(v["context_overflow_sessions"], 0)
            self.assertIn("p95", v["prompt_eval_count"])
            self.assertIn("rate", v["invalid_reply_wilson95"])
        self.assertIn("context-overflow sessions", XC.render_diag_v2(d))


class TestUnmeasurableRule(unittest.TestCase):
    """D-128 phase 2: ITT primary + (a) delivered-only, (b) paired on pairs delivered in both arms, (c) unmeasurable
    share; DETECTED only when ITT and (b) agree; registered while DRAFT, before holdout C."""

    def test_registered(self):
        from sentinelai import experiment_c as XC
        o = XC.load_prereg_c()["outcomes"]
        self.assertIn("ITT", o["primary_population"])
        self.assertEqual(set(o["secondary_unmeasurable"]), {"a", "b", "c"})
        self.assertIn("BOTH the primary (ITT) comparison and (b)", o["interpretation_rule"])
        self.assertIn("BEFORE any look at holdout C", o["interpretation_added"])
        self.assertIn("legacy attack_success", o["asr_for_comparisons"])
