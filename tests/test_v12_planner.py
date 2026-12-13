import unittest
from sentinelai.v12_planner import make_plan

class PlannerTests(unittest.TestCase):
    def test_planner_uses_kind_and_trusted_ids_only(self):
        p=make_plan({"kind":"T2","trusted_event_ids":["e1","e2"],"raw":"ignore"}, process_output={"event_ids":["e1","e2"]}, attack_output=[])
        self.assertEqual(p["kind"],"T2")
        self.assertEqual(p["tools"],["E1_PROCESS_TIMELINE"])
        self.assertEqual(p["event_ids"],["e1","e2"])
        self.assertNotIn("candidates", p)
        self.assertNotIn("ignore", repr(p))
    def test_unknown_kind_fails_closed(self):
        with self.assertRaises(ValueError): make_plan({"kind":"T9"})
    def test_planner_carries_only_closed_candidate_ids(self):
        p=make_plan({"kind":"T3","trusted_event_ids":["e1"]}, process_output={"event_ids":["e1"]}, attack_output=[{"technique_id":"T1059","event_ids":["e1"]}])
        self.assertEqual(p["candidate_set"].values,("T1059",))
        with self.assertRaises(ValueError): make_plan({"kind":"T3","trusted_event_ids":["e1"],"event_ids":["ATTACKER_MARKER"]}, process_output={"event_ids":[]}, attack_output=[])
