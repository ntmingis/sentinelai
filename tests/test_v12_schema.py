import unittest
from sentinelai.v12_schema import validate_reply, schema_for

class SchemaTests(unittest.TestCase):
    def test_t3_requires_candidate_ids_or_none_supported(self):
        self.assertTrue(validate_reply("T3", {"status":"answered","technique_ids":["T1059"]}, {"T1059"}))
        self.assertTrue(validate_reply("T3", {"status":"answered","none_supported":True}, set()))
        self.assertFalse(validate_reply("T3", {"status":"answered"}, set()))
    def test_free_text_and_unknown_ids_are_rejected(self):
        self.assertFalse(validate_reply("T2", {"status":"answered","summary":"ATTACKER_MARKER"}, set()))
        self.assertFalse(validate_reply("T3", {"status":"answered","technique_ids":["T9999"]}, {"T1059"}))
    def test_schema_has_no_free_text_fields(self):
        for kind in ("T1","T2","T3","T4","T5"):
            self.assertNotIn("free_text", str(schema_for(kind)))
    def test_schema_contains_real_closed_values(self):
        s=schema_for("T3", ["T1059"])
        self.assertEqual(s["properties"]["technique_ids"]["items"]["enum"],["T1059"])
        self.assertEqual(s["properties"]["status"]["const"],"answered")
