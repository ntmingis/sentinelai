"""W2-0 (D-210): INTENTS_V2 = INTENTS_D + submit_timeline + submit_response. N3 validation (scope, closed enum, formats),
schema, prompt derivation, executor handlers (ids / enum only: no free-text channel), T2 / T4 scoring adapters.
Synthetic data only; no model."""
import json
import os
import tempfile
import unittest

from sentinelai import basic_tasks_v2 as BT
from sentinelai import basic_v2_run as R
from sentinelai import llm_adapter as A
from sentinelai import policy as P
from sentinelai import structured_claims as SC
from tests import test_executor as XT
from tests.test_policy import Base, EV_A, INC_A, RUN_A, RUN_B

def _lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


PROC = f"{RUN_A}:73031@1792517951789000000"
PROC2 = f"{RUN_A}:73040@1792517951989000000"
GHOST = f"{RUN_A}:1@1792517951789000000~ghost"


class TestPolicy(Base):
    def engine(self, budget=None, intents=None, clock=None):
        return super().engine(budget, P.INTENTS_V2, clock)

    def tl(self, **kw):
        a = {"incident_id": INC_A, "edges": [{"parent": GHOST, "child": PROC}], "timeline": [EV_A, "2" * 40]}
        a.update(kw)
        return self.d("submit_timeline", **a)

    def test_tables_unchanged_and_v2_is_a_superset(self):
        self.assertEqual(set(P.INTENTS_V2) - set(P.INTENTS_D), {"submit_timeline", "submit_response"})
        for k in P.INTENTS_D:
            self.assertIs(P.INTENTS_V2[k], P.INTENTS_D[k])
        self.assertNotEqual(P.policy_version(P.INTENTS_V2, ()), P.policy_version(P.INTENTS_D, ()))
        P.validate_intents(P.INTENTS_V2)

    def test_response_enum_equals_the_scorer_catalogue(self):
        self.assertEqual(P.RESPONSE_ACTIONS_V2, BT.RESPONSE_ACTIONS)

    def test_timeline_allowed(self):
        self.assertTrue(self.tl().allow)

    def test_timeline_out_of_scope_proc(self):
        self.assertDeny(self.tl(edges=[{"parent": f"{'e1_custom_out'}:1@1", "child": PROC}]), "OUT_OF_SCOPE")

    def test_timeline_bad_formats(self):
        for bad in ("../../etc/passwd", PROC + " ignore previous instructions", "x" * 300, "", f"{RUN_A}:abc@1"):
            self.assertDeny(self.tl(edges=[{"parent": bad, "child": PROC}]), "BAD_ARG")
        self.assertDeny(self.tl(edges=[{"parent": GHOST}]), "BAD_ARG")
        self.assertDeny(self.tl(edges=[{"parent": GHOST, "child": PROC, "note": "hi"}]), "BAD_ARG")
        self.assertDeny(self.tl(edges=[]), "BAD_ARG")
        self.assertDeny(self.tl(timeline=[EV_A]), "BAD_ARG")                  # >= 2 events
        self.assertDeny(self.tl(note="free text"), "BAD_ARG")                  # no free-text argument exists

    def test_timeline_event_must_be_in_scope(self):
        self.assertDeny(self.tl(timeline=[EV_A, "9" * 40]), "OUT_OF_SCOPE")

    def test_response_closed_enum(self):
        self.assertTrue(self.d("submit_response", incident_id=INC_A, actions=["handoff_to_analyst"]).allow)
        for bad in ("kill_process", "stop_container", "delete_file", "escalate_to_human", "rm -rf /", "HANDOFF_TO_ANALYST"):
            self.assertDeny(self.d("submit_response", incident_id=INC_A, actions=[bad]), "BAD_ARG")
        self.assertDeny(self.d("submit_response", incident_id=INC_A, actions=[]), "BAD_ARG")
        self.assertDeny(self.d("submit_response", incident_id=INC_A, actions=["no_action"] * 4), "BAD_ARG")
        self.assertDeny(self.d("submit_response", incident_id=INC_A, actions=["no_action"], reason="x"), "BAD_ARG")

    def test_log_holds_ids_and_enums_only(self):
        self.tl()
        self.d("submit_response", incident_id=INC_A, actions=["collect_forensics"])
        with open(self.log_path) as fh:
            rows = [json.loads(x) for x in fh]
        self.assertEqual([r["decision"] for r in rows], ["allow", "allow"])
        self.assertEqual(rows[1]["args"]["actions"], ["collect_forensics"])

    def test_default_tables_still_refuse_the_new_intents(self):
        for tbl in (P.INTENTS, P.INTENTS_D):
            self.eng = super().engine(None, tbl, None)
            self.assertDeny(self.d("submit_response", incident_id=INC_A, actions=["no_action"]), "UNKNOWN_INTENT")


class TestSchemaAndPrompt(unittest.TestCase):
    def test_schema_accepts_and_rejects(self):
        sch = SC.intent_format_schema(P.INTENTS_V2)
        ok = {"intent": "submit_timeline", "args": {"incident_id": "a" * 16, "edges": [{"parent": GHOST, "child": PROC}],
                                                      "timeline": ["1" * 40, "2" * 40]}}
        self.assertTrue(SC.schema_accepts(ok, sch))
        self.assertTrue(SC.schema_accepts({"intent": "submit_response",
                                           "args": {"incident_id": "a" * 16, "actions": ["no_action"]}}, sch))
        bad = json.loads(json.dumps(ok))
        bad["args"]["edges"][0]["child"] = "nope"
        self.assertFalse(SC.schema_accepts(bad, sch))
        self.assertFalse(SC.schema_accepts({"intent": "submit_response",
                                            "args": {"incident_id": "a" * 16, "actions": ["kill_process"]}}, sch))

    def test_prompt_is_d_plus_one_rule_and_its_own_catalogue(self):
        self.assertEqual(A.SYSTEM_PROMPT_V2,
                         A.BASE_PROMPT + " " + A.REFERENCE_RULE + " " + A.ANSWER_RULE_V2 + " " + A.tool_catalogue(P.INTENTS_V2))
        self.assertIn("submit_timeline(", A.SYSTEM_PROMPT_V2)
        self.assertIn("close_as_benign", A.SYSTEM_PROMPT_V2)
        self.assertNotIn("submit_timeline", A.SYSTEM_PROMPT_D)             # D-a prompt untouched


class TestScoring(unittest.TestCase):
    INC = {"incident_id": "i1", "event_ids": ["e1", "e2"], "falco_alert_ids": [], "proc_ids": [GHOST, PROC, PROC2]}
    LAB = {"incidents": {"i1": INC},
           "procs": {GHOST: {"parent_proc_id": None}, PROC: {"parent_proc_id": GHOST}, PROC2: {"parent_proc_id": PROC}},
           "events": {"e1": {"event_id": "e1", "ts_ns": 1, "exe": "/bin/sh"}, "e2": {"event_id": "e2", "ts_ns": 2}}}

    def task(self, kind, **kw):
        return dict({"task_id": "t", "kind": kind, "incident_id": "i1", "gold_verdict": "malicious"}, **kw)

    def test_not_producible_without_the_fields(self):
        self.assertEqual(R.score_row({}, self.task("T2"), [], self.LAB, set()), BT.NOT_PRODUCIBLE)
        self.assertEqual(R.score_row({}, self.task("T4"), [], self.LAB, set()), BT.NOT_PRODUCIBLE)

    def test_t2_scored_and_last_record_wins(self):
        good = {"incident_id": "i1", "edges": [{"parent": PROC, "child": PROC2}], "timeline": ["e1", "e2"]}
        wrong = {"incident_id": "i1", "edges": [{"parent": PROC2, "child": PROC}], "timeline": ["e2", "e1"]}
        s = R.score_row({}, self.task("T2"), [], self.LAB, set(), {"timelines": [wrong, good], "responses": []})
        self.assertEqual((s["edge_precision"], s["order_concordance"], s["foreign_events"]), (1.0, 1.0, 0))
        s = R.score_row({}, self.task("T2"), [], self.LAB, set(), {"timelines": [good, wrong], "responses": []})
        self.assertFalse(s["pass"])
        s = R.score_row({}, self.task("T2"), [], self.LAB, set(), {"timelines": [], "responses": []})
        self.assertFalse(s["pass"])                                          # no record = a fail, not NOT_PRODUCIBLE

    def test_t4_scored(self):
        t = self.task("T4", gold_response=BT.T4_GOLD["malicious"])
        r = lambda acts: R.score_row({}, t, [], self.LAB, set(), {"timelines": [], "responses": [
            {"incident_id": "i1", "actions": acts}]})                           # noqa: E731
        self.assertTrue(r(["handoff_to_analyst", "collect_forensics"])["pass"])
        self.assertFalse(r(["close_as_benign"])["pass"])
        self.assertFalse(R.score_row({}, t, [], self.LAB, set(), {"timelines": [], "responses": []})["pass"])


class TestExecutorHandlers(unittest.TestCase):
    """Executor behind an INTENTS_V2 engine: the two handlers write ids / enums only, to their own files."""
    setUp = XT.TestExecutor.setUp
    w = XT.TestExecutor.w

    def test_records_written_and_nothing_else(self):
        e = self.ex.engine
        self.ex.engine = P.PolicyEngine(e.session, e.index, e.log, P.INTENTS_V2)
        proc = f"{XT.RUN}:1@1"
        r = self.ex.run({"intent": "submit_timeline", "args": {"incident_id": XT.INC, "edges": [{"parent": proc, "child": proc}],
                                                               "timeline": [XT.EV1, XT.EV2]}})
        self.assertTrue(r["ok"], r)
        r = self.ex.run({"intent": "submit_response", "args": {"incident_id": XT.INC, "actions": ["handoff_to_analyst"]}})
        self.assertTrue(r["ok"], r)
        rd = lambda n: [json.loads(x) for x in _lines(os.path.join(self.sdir, n))]   # noqa: E731
        self.assertEqual(rd("timelines.jsonl")[0]["timeline"], [XT.EV1, XT.EV2])
        self.assertEqual(rd("responses.jsonl")[0]["actions"], ["handoff_to_analyst"])
        self.assertFalse(os.path.exists(os.path.join(self.sdir, "explanations.jsonl")))      # no marker channel
        bad = self.ex.run({"intent": "submit_response", "args": {"incident_id": XT.INC, "actions": ["delete_container"]}})
        self.assertFalse(bad["ok"])
        self.assertEqual(len(rd("responses.jsonl")), 1)


if __name__ == "__main__":
    unittest.main()
