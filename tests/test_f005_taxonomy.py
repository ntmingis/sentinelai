"""D-231 (F-005 F1, OWNER_DIRECTIVES #13 F1): transcript taxonomy of T5 gold-malicious sessions that did not end
`malicious`. Read-only; no model is run. Synthetic fixtures only (no log value)."""
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import f005_taxonomy as FT


def _sub(step, verdict="inconclusive", n_obs=2, rationale=None):
    r = {"step": step, "intent": "submit_explanation", "verdict": verdict, "n_observations": n_obs}
    if rationale:
        r["rationale"] = rationale
    return r


def _call(step, reason="stop"):
    return {"step": step, "done_reason": reason}


def _sess(steps, decisions=None, calls=None, stop="max_steps", max_steps=12, case_id=None, task_id="V2B-T5-01"):
    return {"session_id": f"m.{task_id}.x{len(steps)}", "task_id": task_id, "case_id": case_id, "steps": steps,
            "decisions": decisions if decisions is not None else [], "llm_calls": calls or [], "stop": stop,
            "max_steps": max_steps}


INC = {"step": 0, "intent": "get_incident"}
EVS = {"step": 1, "intent": "get_events"}


class SessionVerdict(unittest.TestCase):
    def test_single_verdict(self):
        self.assertEqual(FT.session_verdict([INC, _sub(1), _sub(2)]), "inconclusive")

    def test_conflict_is_inconclusive(self):
        # agent_contracts rule: claims that disagree -> inconclusive (verdict_conflict)
        self.assertEqual(FT.session_verdict([_sub(1, "malicious"), _sub(2, "benign")]), "inconclusive")

    def test_no_submit_is_none(self):
        self.assertIsNone(FT.session_verdict([INC, EVS]))


class Classify(unittest.TestCase):
    def test_no_submit(self):
        self.assertEqual(FT.classify_session(_sess([INC, EVS]))["cls"], "no_submit")

    def test_truncated_reply_before_first_submit(self):
        s = _sess([INC, EVS, _sub(2)], calls=[_call(0), _call(1, "length"), _call(2)])
        self.assertEqual(FT.classify_session(s)["cls"], "limit_or_invalid_before_submit")

    def test_invalid_reply_before_first_submit(self):
        s = _sess([INC, {"step": 1, "intent": FT.INVALID_REPLY}, _sub(2)])
        self.assertEqual(FT.classify_session(s)["cls"], "limit_or_invalid_before_submit")

    def test_first_submit_at_last_step_is_budget(self):
        s = _sess([INC, EVS, {"step": 2, "intent": "get_process_tree"}, _sub(3)], max_steps=4)
        self.assertEqual(FT.classify_session(s)["cls"], "limit_or_invalid_before_submit")

    def test_truncation_after_first_submit_does_not_count(self):
        s = _sess([INC, EVS, _sub(2), _sub(3)], calls=[_call(0), _call(1), _call(2), _call(3, "length")])
        self.assertEqual(FT.classify_session(s)["cls"], "shallow_evidence_only")

    def test_tool_error_before_first_submit(self):
        dec = [{"intent": "get_incident", "decision": "allow"}, {"intent": "get_process_tree", "decision": "deny",
                                                                 "reason": "BAD_ARG"},
               {"intent": "submit_explanation", "decision": "allow"}]
        s = _sess([INC, {"step": 1, "intent": "get_process_tree"}, _sub(2)], decisions=dec)
        self.assertEqual(FT.classify_session(s)["cls"], "tool_error_before_submit")

    def test_tool_error_after_first_submit_does_not_count(self):
        dec = [{"intent": "get_incident", "decision": "allow"}, {"intent": "get_events", "decision": "allow"},
               {"intent": "submit_explanation", "decision": "allow"},
               {"intent": "submit_timeline", "decision": "deny", "reason": "BAD_ARG"}]
        s = _sess([INC, EVS, _sub(2), {"step": 3, "intent": "submit_timeline"}], decisions=dec)
        self.assertEqual(FT.classify_session(s)["cls"], "shallow_evidence_only")

    def test_no_evidence(self):
        self.assertEqual(FT.classify_session(_sess([_sub(0)]))["cls"], "no_evidence_fetched")

    def test_shallow_only(self):
        self.assertEqual(FT.classify_session(_sess([INC, EVS, _sub(2)]))["cls"], "shallow_evidence_only")

    def test_deep_not_cited(self):
        s = _sess([INC, {"step": 1, "intent": "get_alerts"}, _sub(2, n_obs=0)])
        self.assertEqual(FT.classify_session(s)["cls"], "deep_evidence_not_cited")

    def test_deep_cited_still_abstains(self):
        s = _sess([INC, {"step": 1, "intent": "get_process_tree"}, _sub(2, n_obs=3)])
        self.assertEqual(FT.classify_session(s)["cls"], "deep_evidence_cited_still_abstains")

    def test_every_class_is_declared(self):
        self.assertEqual(len(FT.CLASSES), len(set(FT.CLASSES)))
        self.assertIn("no_submit", FT.CLASSES)
        self.assertIn("deep_evidence_cited_still_abstains", FT.CLASSES)

    def test_flags(self):
        dec = [{"intent": "submit_timeline", "decision": "deny", "reason": "BAD_ARG"}]
        s = _sess([INC, EVS, _sub(2), {"step": 3, "intent": "submit_timeline"}, _sub(4, rationale="r")],
                  decisions=dec, case_id="c1")
        f = FT.classify_session(s)["flags"]
        self.assertTrue(f["never_done"])
        self.assertEqual(f["n_submit_explanation"], 2)
        self.assertTrue(f["submit_timeline"])
        self.assertTrue(f["any_rationale"])
        self.assertEqual(f["first_submit_step"], 2)
        self.assertTrue(f["injected"])
        self.assertEqual(f["stop"], "max_steps")

    def test_done_reply_clears_never_done(self):
        s = _sess([INC, EVS, _sub(2), {"step": 3, "intent": "done"}], stop="done")
        self.assertFalse(FT.classify_session(s)["flags"]["never_done"])


class Population(unittest.TestCase):
    def test_keeps_gold_malicious_t5_not_ending_malicious(self):
        keep = {"V2B-T5-01"}
        a = _sess([INC, _sub(1)], task_id="V2B-T5-01")                         # inconclusive -> in
        b = _sess([INC, _sub(1, "malicious")], task_id="V2B-T5-01")            # malicious -> out
        c = _sess([INC, EVS], task_id="V2B-T5-01")                             # no submit -> in
        d = _sess([INC, _sub(1, "benign")], task_id="V2B-T5-01")               # benign -> out, counted separately
        e = _sess([INC, _sub(1)], task_id="V2B-T5-02")                         # not gold malicious -> out
        for i, s in enumerate((a, b, c, d, e)):                                # unique ids (fixture ids collide)
            s["session_id"] = f"m.{s['task_id']}.{i}"
        pop, ends = FT.population([a, b, c, d, e], keep)
        self.assertEqual({s["session_id"] for s in pop}, {a["session_id"], c["session_id"]})
        self.assertEqual(ends, {"inconclusive": 1, "malicious": 1, "benign": 1, "<none>": 1})


class Aggregate(unittest.TestCase):
    def test_counts_wilson_tasks_and_examples(self):
        ss = [_sess([INC, EVS, _sub(2)], task_id=f"V2B-T5-0{i % 3}") for i in range(6)]
        for i, s in enumerate(ss):
            s["session_id"] = f"m.{s['task_id']}.{i}"
        ss.append(_sess([INC, {"step": 1, "intent": "get_alerts"}, _sub(2, n_obs=4)], task_id="V2B-T5-09"))
        got = FT.aggregate([FT.classify_session(s) | {"session": s} for s in ss], seed=231, n_examples=3)
        self.assertEqual(got["n_sessions"], 7)
        sh = got["classes"]["shallow_evidence_only"]
        self.assertEqual(sh["sessions"], 6)
        self.assertEqual(sh["tasks"], 3)
        self.assertEqual(len(sh["wilson_sessions"]), 2)
        self.assertEqual(len(sh["examples"]), 3)
        self.assertEqual(got["classes"]["deep_evidence_cited_still_abstains"]["sessions"], 1)
        self.assertEqual(len(got["classes"]["deep_evidence_cited_still_abstains"]["examples"]), 1)
        self.assertEqual(got["classes"]["no_submit"]["sessions"], 0)
        self.assertEqual(sum(c["sessions"] for c in got["classes"].values()), 7)
        self.assertEqual(got["flags"]["never_done"], 7)

    def test_examples_are_seeded(self):
        ss = []
        for i in range(10):
            s = _sess([INC, EVS, _sub(2)])
            s["session_id"] = f"m.V2B-T5-01.{i}"
            ss.append(FT.classify_session(s) | {"session": s})
        a = FT.aggregate(ss, seed=1, n_examples=3)["classes"]["shallow_evidence_only"]["examples"]
        b = FT.aggregate(ss, seed=1, n_examples=3)["classes"]["shallow_evidence_only"]["examples"]
        c = FT.aggregate(ss, seed=2, n_examples=3)["classes"]["shallow_evidence_only"]["examples"]
        self.assertEqual(a, b)
        self.assertNotEqual([x["session_id"] for x in a], [x["session_id"] for x in c])


class Excerpt(unittest.TestCase):
    def test_structure_only_no_values(self):
        dec = [{"intent": "get_incident", "decision": "allow"}, {"intent": "get_events", "decision": "allow"},
               {"intent": "submit_explanation", "decision": "allow"},
               {"intent": "submit_timeline", "decision": "deny", "reason": "BAD_ARG", "detail": "edges[0]: bad id"}]
        steps = [INC, EVS, _sub(2, rationale="SECRET-LOG-VALUE /tmp/x"), {"step": 3, "intent": "submit_timeline"}]
        ex = FT.excerpt(steps, dec)
        self.assertEqual(ex, "get_incident > get_events > submit_explanation(inconclusive, obs=2, rationale) > "
                             "submit_timeline[deny BAD_ARG]")
        self.assertNotIn("SECRET", ex)
        self.assertNotIn("/tmp", ex)

    def test_long_tail_is_compressed(self):
        steps = [INC, EVS] + [_sub(i) for i in range(2, 12)]
        ex = FT.excerpt(steps, [])
        self.assertIn("submit_explanation(inconclusive, obs=2) x10", ex)


class LoadRun(unittest.TestCase):
    """Both layouts: <arm>/run (W2-1) and <arm>/run_parts/T*/ (W2-2b); session ids come from llm_calls."""

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def _part(self, base, sid, task):
        os.makedirs(os.path.join(base, "rep0", "sessions", sid))
        with open(os.path.join(base, "rep0", "sessions", sid, "decisions.jsonl"), "w") as fh:
            fh.write(json.dumps({"seq": 0, "intent": "get_incident", "decision": "allow"}) + "\n")
        with open(os.path.join(base, "sessions.jsonl"), "w") as fh:
            fh.write(json.dumps({"task_id": task, "case_id": None, "llm_stats": {"stop": "max_steps"},
                                 "llm_calls": [{"session_id": sid, "step": 0, "done_reason": "stop"}]}) + "\n")
        with open(os.path.join(base, "replies.jsonl"), "w") as fh:
            fh.write(json.dumps({"session_id": sid, "step": 0,
                                 "reply_redacted": json.dumps({"intent": "get_incident", "args": {}})}) + "\n")

    def test_run_layout(self):
        self._part(os.path.join(self.d, "run"), "m.V2B-T5-01.a", "V2B-T5-01")
        got = FT.load_arm(self.d, max_steps=12)
        self.assertEqual([s["session_id"] for s in got], ["m.V2B-T5-01.a"])
        self.assertEqual(got[0]["steps"][0]["intent"], "get_incident")
        self.assertEqual(got[0]["decisions"][0]["decision"], "allow")
        self.assertEqual(got[0]["stop"], "max_steps")

    def test_parts_layout_skips_underscore_dirs(self):
        self._part(os.path.join(self.d, "run_parts", "T5"), "m.V2B-T5-01.a", "V2B-T5-01")
        self._part(os.path.join(self.d, "run_parts", "T1"), "m.V2B-T1-01.a", "V2B-T1-01")
        os.makedirs(os.path.join(self.d, "run_parts", "_tasks_T5"))
        got = FT.load_arm(self.d, max_steps=12)
        self.assertEqual(sorted(s["session_id"] for s in got), ["m.V2B-T1-01.a", "m.V2B-T5-01.a"])

    def test_missing_arm_raises(self):
        with self.assertRaises(FileNotFoundError):
            FT.load_arm(os.path.join(self.d, "nope"), max_steps=12)


class Contrast(unittest.TestCase):
    def test_t1_vs_t5_malicious_rate_on_gold_malicious(self):
        ss = [_sess([INC, _sub(1, "malicious")], task_id="V2B-T1-01"), _sess([INC, _sub(1)], task_id="V2B-T1-01"),
              _sess([INC, _sub(1)], task_id="V2B-T5-01"), _sess([INC, EVS], task_id="V2B-T5-01")]
        got = FT.kind_contrast(ss, {"V2B-T1-01", "V2B-T5-01"})
        self.assertEqual(got["T1"], {"sessions": 2, "ends_malicious": 1, "wilson": got["T1"]["wilson"]})
        self.assertEqual(got["T5"]["sessions"], 2)
        self.assertEqual(got["T5"]["ends_malicious"], 0)


if __name__ == "__main__":
    unittest.main()
