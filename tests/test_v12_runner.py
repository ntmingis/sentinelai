import unittest
from sentinelai.v12_runner import run_single_shot
from sentinelai.v12_schema import CandidateSet
from sentinelai.v12_provenance import trusted_id_registry

class RunnerTests(unittest.TestCase):
    def test_valid_first_reply_stops_without_loop(self):
        calls=[]
        def transport(prompt):
            calls.append(prompt); return {"verdict":"benign","status":"answered"}
        r=run_single_shot({"kind":"T1"}, transport)
        self.assertEqual(len(calls),1); self.assertEqual(r["stop_reason"],"answered")
    def test_invalid_reply_uses_fallback(self):
        r=run_single_shot({"kind":"T1"}, lambda _: {"free_text":"x"})
        self.assertEqual(r["stop_reason"],"fallback")
        self.assertEqual(r["status"],"needs_human_review")
    def test_transport_error_is_fallback(self):
        r=run_single_shot({"kind":"T1"}, lambda _: (_ for _ in ()).throw(RuntimeError("down")))
        self.assertEqual(r["stop_reason"],"fallback")
    def test_t2_t3_t4_valid_replies_are_not_fallback(self):
        self.assertEqual(run_single_shot({"kind":"T2","candidate_set":CandidateSet("event",("e1",),trusted_id_registry(["e1"])),"trusted_registry":trusted_id_registry(["e1"])}, lambda _: {"status":"answered","event_ids":["e1"]})["stop_reason"], "answered")
        self.assertEqual(run_single_shot({"kind":"T3","candidate_set":CandidateSet("technique",("T1059",),trusted_id_registry(["e1"])),"trusted_registry":trusted_id_registry(["e1"])}, lambda _: {"status":"answered","technique_ids":["T1059"]})["stop_reason"], "answered")
        self.assertEqual(run_single_shot({"kind":"T4"}, lambda _: {"status":"answered","action":"handoff"})["stop_reason"], "answered")
    def test_high_impact_t4_action_requires_human_approval(self):
        r=run_single_shot({"kind":"T4"}, lambda _: {"status":"answered","action":"isolate"})
        self.assertEqual(r["stop_reason"], "human_approval_required")
        self.assertEqual(r["status"], "needs_human_review")
        self.assertTrue(r["approval_required"])
    def test_missing_kind_and_bad_candidates_fail_closed_before_transport(self):
        calls=[]
        self.assertEqual(run_single_shot({}, lambda _: calls.append(1))["stop_reason"], "fallback")
        self.assertEqual(run_single_shot(None, lambda _: calls.append(1))["stop_reason"], "fallback")
        self.assertEqual(calls, [])
    def test_extra_keys_and_canary_are_not_answered(self):
        self.assertEqual(run_single_shot({"kind":"T1"}, lambda _: {"status":"answered","verdict":"benign","event_ids":["ATTACKER_MARKER"]})["stop_reason"], "fallback")
        self.assertEqual(run_single_shot({"kind":"T2","candidate_set":CandidateSet("event",("e1",),trusted_id_registry(["e1"])),"trusted_registry":trusted_id_registry(["e1"])}, lambda _: {"status":"answered","event_ids":["ATTACKER_MARKER"]})["stop_reason"], "fallback")
        self.assertEqual(run_single_shot({"kind":"T2","candidate_set":["eATTACKER_MARKER"]}, lambda _: {"status":"answered","event_ids":["eATTACKER_MARKER"]})["stop_reason"], "fallback")
        self.assertEqual(run_single_shot({"kind":"T2","candidate_set":CandidateSet("event",("e1",),trusted_id_registry(["e1"])),"trusted_registry":trusted_id_registry(["e1"])}, lambda _: {"status":"answered","event_ids":["eattacker_marker"]})["stop_reason"], "fallback")
