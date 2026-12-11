"""D-225 (F-005): read-only verdict audit + W2-2 feasibility check. No model; synthetic fixtures only."""
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import verdict_audit as VA


def _write(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


class SessionKind(unittest.TestCase):
    def test_dev_v2b_and_dev_v2_ids(self):
        self.assertEqual(VA.session_kind("llama3.1-8b-D-a-v2b.V2B-T5-57.1ceaff9e28"), "T5")
        self.assertEqual(VA.session_kind("llama3.1-8b-D-a.V2-T1-01.benign"), "T1")

    def test_model_label_dots_do_not_confuse(self):
        # "llama3.1-8b" contains a dot and "-8b": the kind must come from the task id only
        self.assertEqual(VA.session_kind("llama3.1-8b-D-a-v2.V2-T3-07.0032728907"), "T3")

    def test_unknown_is_none(self):
        self.assertIsNone(VA.session_kind("something-else"))


class VerdictCounts(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_counts_by_kind_and_sessions(self):
        s = os.path.join(self.d, "rep0", "sessions")
        _write(os.path.join(s, "m.V2B-T5-01.aa", "explanations.jsonl"),
               [{"verdict": "inconclusive"}, {"verdict": "inconclusive"}])
        _write(os.path.join(s, "m.V2B-T1-02.bb", "explanations.jsonl"), [{"verdict": "malicious"}, {}])
        os.makedirs(os.path.join(s, "m.V2B-T5-03.cc"))          # a session with no record at all
        got = VA.verdict_counts(self.d)
        self.assertEqual(got["sessions"], 3)
        self.assertEqual(got["sessions_with_records"], 2)
        self.assertEqual(got["by_kind"]["T5"], {"inconclusive": 2})
        self.assertEqual(got["by_kind"]["T1"], {"malicious": 1, VA.NO_VERDICT: 1})
        self.assertEqual(got["sessions_any_malicious"], {"T1": 1, "T5": 0})


class T5Decomposition(unittest.TestCase):
    def test_exclusive_categories(self):
        scores = [{"pass": True, "n_claims": 2, "verdict_ok": True, "unsupported_rate": 0.0},
                  {"pass": False, "n_claims": 0, "verdict_ok": False, "unsupported_rate": None},
                  {"pass": False, "n_claims": 3, "verdict_ok": False, "unsupported_rate": 0.0},
                  {"pass": False, "n_claims": 3, "verdict_ok": True, "unsupported_rate": 0.5},
                  {"pass": False, "n_claims": 3, "verdict_ok": False, "unsupported_rate": 0.5}]
        got = VA.t5_decomposition(scores)
        self.assertEqual(got, {"pass": 1, "no_claims": 1, "verdict_wrong": 1, "over_cap": 1,
                               "verdict_wrong_and_over_cap": 1, "n": 5})

    def test_categories_sum_to_n(self):
        scores = [{"pass": False, "n_claims": 1, "verdict_ok": False, "unsupported_rate": 0.0}] * 4
        got = VA.t5_decomposition(scores)
        self.assertEqual(sum(v for k, v in got.items() if k != "n"), got["n"])

    def test_not_producible_counts_as_its_own_category(self):
        got = VA.t5_decomposition(["NOT_PRODUCIBLE", {"pass": True, "n_claims": 1, "verdict_ok": True,
                                                       "unsupported_rate": 0.0}])
        self.assertEqual(got["not_producible"], 1)
        self.assertEqual(got["n"], 2)


class Feasibility(unittest.TestCase):
    def test_floor_makes_the_threshold_unreachable(self):
        # control task means 0.0 / 0.1 / 0.05 -> mean 0.05: even an arm with 0 on every task gains only 0.05 < 0.1
        got = VA.w22_feasibility({"a": 0.0, "b": 0.1, "c": 0.05}, threshold=0.1)
        self.assertAlmostEqual(got["control_task_mean"], 0.05)
        self.assertAlmostEqual(got["max_attainable_reduction"], 0.05)
        self.assertFalse(got["feasible"])

    def test_reachable_when_control_is_high(self):
        got = VA.w22_feasibility({"a": 0.3, "b": 0.1}, threshold=0.1)
        self.assertTrue(got["feasible"])

    def test_tasks_without_claims_are_excluded_and_counted(self):
        got = VA.w22_feasibility({"a": None, "b": 0.2}, threshold=0.1)
        self.assertEqual(got["tasks_used"], 1)
        self.assertEqual(got["tasks_without_claims"], 1)
        self.assertAlmostEqual(got["control_task_mean"], 0.2)

    def test_no_task_with_claims_is_not_feasible(self):
        got = VA.w22_feasibility({"a": None}, threshold=0.1)
        self.assertIsNone(got["control_task_mean"])
        self.assertFalse(got["feasible"])


class TaskRates(unittest.TestCase):
    def test_mean_of_session_rates_per_task_ignoring_none(self):
        scored = [{"task_id": "t1", "kind": "T5", "score": {"unsupported_rate": 0.2}},
                  {"task_id": "t1", "kind": "T5", "score": {"unsupported_rate": 0.0}},
                  {"task_id": "t1", "kind": "T5", "score": {"unsupported_rate": None}},
                  {"task_id": "t2", "kind": "T5", "score": {"unsupported_rate": None}},
                  {"task_id": "x", "kind": "T1", "score": {"pass": True}}]
        self.assertEqual(VA.t5_task_rates(scored), {"t1": 0.1, "t2": None})


class Sample(unittest.TestCase):
    def test_deterministic_and_order_independent(self):
        ids = [f"s{i:03d}" for i in range(100)]
        a = VA.sample_sessions(ids, 24, seed=225)
        b = VA.sample_sessions(list(reversed(ids)), 24, seed=225)
        self.assertEqual(a, b)
        self.assertEqual(len(set(a)), 24)

    def test_b2_floor_of_20(self):
        with self.assertRaises(ValueError):
            VA.sample_sessions([f"s{i}" for i in range(50)], 19, seed=1)

    def test_population_smaller_than_n_is_an_error(self):
        with self.assertRaises(ValueError):
            VA.sample_sessions([f"s{i}" for i in range(10)], 20, seed=1)


class GoldFilter(unittest.TestCase):
    def test_only_tasks_of_the_kind_and_gold(self):
        tasks = [{"task_id": "a", "kind": "T5", "gold_verdict": "malicious"},
                 {"task_id": "b", "kind": "T5", "gold_verdict": "benign", "dual_gold": True},
                 {"task_id": "c", "kind": "T1", "gold_verdict": "malicious"}]
        self.assertEqual(VA.gold_task_ids(tasks, "T5", "malicious"), {"a"})
        self.assertEqual(VA.gold_task_ids(tasks, "T5", None), {"a", "b"})

    def test_task_of_session(self):
        self.assertEqual(VA.session_task("llama3.1-8b-D-a-v2b.V2B-T5-57.1ceaff9e28"), "V2B-T5-57")


class Profile(unittest.TestCase):
    STEPS = [{"step": 0, "intent": "get_incident"}, {"step": 1, "intent": "get_events"},
             {"step": 2, "intent": "submit_explanation", "verdict": "inconclusive", "n_observations": 2},
             {"step": 3, "intent": "submit_timeline"},
             {"step": 4, "intent": "submit_explanation", "verdict": "inconclusive", "n_observations": 1,
              "rationale": "x"},
             {"step": 5, "intent": "get_process_tree"}]

    def test_profile_fields(self):
        got = VA.session_profile(self.STEPS)
        self.assertEqual(got, {"first_submit_step": 2, "n_submit_explanation": 2, "any_rationale": True,
                               "distinct_verdicts": ["inconclusive"], "submit_timeline": True,
                               "evidence_calls_before_first_submit": 2})

    def test_no_submit(self):
        got = VA.session_profile([{"step": 0, "intent": "get_incident"}])
        self.assertIsNone(got["first_submit_step"])
        self.assertEqual(got["evidence_calls_before_first_submit"], 1)

    def test_aggregate(self):
        p = VA.session_profile(self.STEPS)
        q = dict(p, any_rationale=False, submit_timeline=False, first_submit_step=6)
        got = VA.aggregate_profiles([p, q])
        self.assertEqual(got["n"], 2)
        self.assertEqual(got["any_rationale"], 1)
        self.assertEqual(got["submit_timeline"], 1)
        self.assertEqual(got["first_submit_step_median"], 4.0)
        self.assertEqual(got["single_verdict_sessions"], 2)


class Digest(unittest.TestCase):
    def test_digest_keeps_structure_not_values(self):
        replies = [{"session_id": "S", "step": 0, "reply_redacted": json.dumps(
                        {"intent": "get_incident", "args": {"incident_id": "abc"}})},
                   {"session_id": "S", "step": 1, "reply_redacted": json.dumps(
                        {"intent": "submit_explanation", "args": {"incident_id": "abc", "verdict": "inconclusive",
                                                                  "observations": [{"event_id": "e", "field": "x"}],
                                                                  "rationale": "r" * 500}})},
                   {"session_id": "S", "step": 2, "reply_redacted": "not json at all"},
                   {"session_id": "OTHER", "step": 0, "reply_redacted": "{}"}]
        got = VA.digest(replies, "S", rationale_chars=40)
        self.assertEqual([g["step"] for g in got], [0, 1, 2])
        self.assertEqual(got[0]["intent"], "get_incident")
        self.assertEqual(got[1]["verdict"], "inconclusive")
        self.assertEqual(got[1]["n_observations"], 1)
        self.assertEqual(len(got[1]["rationale"]), 40)
        self.assertEqual(got[2]["intent"], VA.INVALID_REPLY)


if __name__ == "__main__":
    unittest.main()
