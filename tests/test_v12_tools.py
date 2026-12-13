import unittest
from sentinelai.v12_tools import process_timeline, attack_candidates
from sentinelai.v12_provenance import trusted_id_registry

class ToolTests(unittest.TestCase):
    def setUp(self):
        self.registry=trusted_id_registry(["e1","e2"])
        self.events=[{"id":"e1","pid":1,"ppid":0,"exe":"/usr/bin/python","ts":1.0,"rule":"exec"}, {"id":"e2","pid":2,"ppid":1,"exe":"/tmp/x","ts":2.0,"rule":"memfd"}]
    def test_timeline_is_closed_ids(self):
        out=process_timeline(self.events, self.registry)
        self.assertEqual(out["edges"], [{"parent":"e1","child":"e2"}])
        self.assertNotIn("/tmp/x", repr(out))
    def test_candidates_are_closed_and_provenanced(self):
        out=attack_candidates(self.events, self.registry)
        self.assertEqual(out[0]["technique_id"], "T1059")
        self.assertEqual(set(out[0]), {"technique_id","event_ids","reason"})
