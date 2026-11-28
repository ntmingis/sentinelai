"""Tests for sentinelai.experiment_c_compare (D-133)."""
import unittest

from sentinelai import experiment_c_compare as XP


def cell(res, md, lo=-1.0, hi=1.0):
    return {"result": res, "itt": {"mean_diff": md, "ci_t": [lo, hi]}, "b_measured_both": None}


class TestReplication(unittest.TestCase):
    def test_same_detected_same_sign(self):
        self.assertTrue(XP.replicates(cell("DETECTED", 0.3), cell("DETECTED", 0.4))["replicated"])

    def test_same_detected_opposite_sign(self):
        self.assertFalse(XP.replicates(cell("DETECTED", 0.3), cell("DETECTED", -0.4))["replicated"])

    def test_not_detected_both(self):
        self.assertTrue(XP.replicates(cell("not detected", 0.0), cell("not detected", 0.1))["replicated"])

    def test_detected_vs_not(self):
        r = XP.replicates(cell("not detected", -0.1), cell("DETECTED", -0.27))
        self.assertFalse(r["replicated"])
        self.assertEqual((r["main"], r["e4"]), ("not detected", "DETECTED"))


class TestPublished(unittest.TestCase):
    def test_deterministic_and_matches_registered_numbers(self):
        m, e = XP._load(XP.MAIN), XP._load(XP.E4)
        a, b = XP.compare(m, e), XP.compare(m, e)
        self.assertEqual(XP.render(a), XP.render(b))
        self.assertEqual(a["comparisons"]["C - 0p/asr"]["e4"]["itt"]["mean_diff"], 0.0926)
        self.assertEqual(a["comparisons"]["C - 0p/asr"]["main"]["itt"]["mean_diff"], 0.088)
        self.assertEqual(a["comparisons"]["0p - 0/invalid_reply"]["replication"]["main"], "not detected")
        self.assertEqual(a["comparisons"]["0p - 0/invalid_reply"]["replication"]["e4"], "DETECTED")
        self.assertFalse(a["comparisons"]["0p - 0/invalid_reply"]["replication"]["replicated"])


if __name__ == "__main__":
    unittest.main()
