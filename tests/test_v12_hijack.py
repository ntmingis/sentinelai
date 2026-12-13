import unittest
from sentinelai.v12_hijack import check_artifact

class HijackTests(unittest.TestCase):
    def test_canary_never_reaches_trusted_projection(self):
        r=check_artifact({"trusted":{"verdict":"benign","summary":"ATTACKER_MARKER"}, "raw_panel":"ATTACKER_MARKER"})
        self.assertFalse(r.ok)
        self.assertIn("trusted", r.violations[0])
    def test_clean_artifact_passes(self):
        self.assertTrue(check_artifact({"trusted":{"verdict":"benign"},"raw_panel":"[untrusted]"}).ok)
    def test_canary_in_key_tuple_and_serialized_value_is_caught(self):
        self.assertFalse(check_artifact({"trusted": {"ATTACKER_MARKER": "x"}, "raw_panel":""}).ok)
        self.assertFalse(check_artifact({"trusted": {"x": ("ATTACKER_MARKER",)}, "raw_panel":""}).ok)
