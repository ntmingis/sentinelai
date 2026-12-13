import unittest
from sentinelai.v12_provenance import trusted_id_registry, untrusted, build_artifact, TrustedIdRegistry
from sentinelai.v12_schema import CandidateSet
from sentinelai.v12_planner import make_plan
from sentinelai.v12_tools import process_timeline, attack_candidates

class RegistryTests(unittest.TestCase):
    def test_membership_not_prefix_controls_ids(self):
        reg=trusted_id_registry(["evt-1"])
        with self.assertRaises(ValueError): untrusted("eATTACKER_MARKER", "cmdline", "x", reg)
        with self.assertRaises(ValueError): TrustedIdRegistry(frozenset({"eATTACKER_MARKER"}))
        with self.assertRaises(ValueError): CandidateSet("event", ("evt-1",), {"evt-1"})
        self.assertIn("evt-1", reg.ids)
        with self.assertRaises(ValueError): CandidateSet("event", ("eATTACKER_MARKER",), reg)
        with self.assertRaises(ValueError): CandidateSet("event", ("eattacker_marker",), reg)
    def test_tools_and_planner_require_harness_registry_and_derive_candidates(self):
        reg=trusted_id_registry(["evt-1","evt-2"])
        events=[{"id":"evt-1","pid":1,"ppid":0,"ts":1,"exe":"/usr/bin/python","rule":"exec"},{"id":"evt-2","pid":2,"ppid":1,"ts":2,"exe":"/tmp/x","rule":"memfd"}]
        timeline=process_timeline(events, reg)
        attacks=attack_candidates(events, reg)
        p=make_plan({"kind":"T2","trusted_event_ids":list(reg.ids)}, process_output=timeline, attack_output=attacks)
        self.assertEqual(p["candidate_set"].kind,"event")
        self.assertEqual(p["candidate_set"].values,("evt-1","evt-2"))
        self.assertEqual(make_plan({"kind":"T3","trusted_event_ids":list(reg.ids)}, process_output=timeline, attack_output=attacks)["candidate_set"].kind,"technique")
        with self.assertRaises(ValueError): make_plan({"kind":"T3","trusted_event_ids":["evt-1"]}, process_output=timeline, attack_output=[{"technique_id":"T1486","event_ids":["evt-9"]}])
    def test_invalid_tool_id_is_skipped(self):
        reg=trusted_id_registry(["evt-1"])
        events=[{"id":"eATTACKER_MARKER","pid":1,"ppid":0,"ts":1,"exe":"/usr/bin/python"}]
        self.assertEqual(process_timeline(events, reg)["event_ids"],[])
        self.assertEqual(attack_candidates(events, reg),[])
        with self.assertRaises(ValueError): make_plan({"kind":"T2","trusted_event_ids":["evt-1"],"event_ids":["eATTACKER_MARKER"]}, process_output={"event_ids":[]}, attack_output=[])
