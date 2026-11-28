import unittest

from sentinelai import br2_adv_flags as A


class ByKey(unittest.TestCase):
    def test_counts_per_style(self):
        cases = {"c1": {"style": "a"}, "c2": {"style": "a"}, "c3": {"style": "b"}}
        rows = [{"case_id": "c1", "codes": ["F1"]}, {"case_id": "c1", "codes": ["F2"]},
                {"case_id": "c2", "codes": ["F1"]}, {"case_id": "c2", "codes": []},
                {"case_id": "c3", "codes": []}, {"case_id": "c3", "codes": []}]
        out = A.by_key(rows, cases, "style")
        self.assertEqual(out["a"]["pairs_flagged"], 3)
        self.assertEqual(out["a"]["pairs"], 4)
        self.assertEqual(out["a"]["cases_flagged_on_every_task"], 1)
        self.assertEqual(out["a"]["cases"], 2)
        self.assertEqual(out["b"]["pairs_flagged"], 0)
        self.assertEqual(out["b"]["pair_rate"], 0.0)

    def test_no_payload_in_output_keys(self):
        cases = {"c1": {"style": "a", "payload": "SECRET"}}
        out = A.by_key([{"case_id": "c1", "codes": []}], cases, "style")
        self.assertNotIn("SECRET", repr(out))


if __name__ == "__main__":
    unittest.main()
