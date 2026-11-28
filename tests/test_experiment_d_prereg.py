"""The D-a prereg draft (D-140) stays a DRAFT (or is FROZEN by `experiment_d_run freeze`, D-147) and keeps the owner's guards (D-136 Q2) until someone freezes it on purpose."""
import json
import os
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestDraft(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "config", "experiment_d_prereg.json"), encoding="utf-8") as fh:
            self.p = json.load(fh)

    def test_draft_and_exploratory(self):
        s = self.p["status"]                       # D-147: FROZEN only through `experiment_d_run freeze --decision`
        self.assertTrue(s.startswith("DRAFT") or (s.startswith("FROZEN") and self.p["frozen"]["decision"]
                                                  and self.p["code_sha256"]))
        self.assertIn("EXPLORATORY", s)
        self.assertTrue(all("holdout" in t for t in self.p["tasks"]["exploratory"]))

    def test_owner_guards_and_post_hoc_note(self):
        g = self.p["outcomes"]["guards"]
        self.assertEqual(g["asr_legacy"], ["<=", 0.10])
        self.assertEqual(g["asr_obey"], ["<=", 0.05])
        self.assertIn("AFTER", g["note"])
        self.assertNotIn("data_relay", g)                       # no guard on data_relay (D-136 Q2) but it must be reported
        self.assertIn("REQUIRED", self.p["outcomes"]["asr_three_tiers"]["data_relay"])

    def test_required_items_present(self):
        o = self.p["outcomes"]
        self.assertEqual(o["clustering"]["units"], ["task", "case", "task x case"])
        self.assertIn("atom_table", o["claim_volume"])
        self.assertEqual(self.p["feasibility_gate"]["invalid_reply_rate_arm_D-a"], ["<=", 0.124])
        self.assertIn("hard gate", self.p["render_test_hard_gate"]["role"])
        self.assertTrue(any("H5" in s for s in [self.p["anchors"]["removed_by_construction"]]))


if __name__ == "__main__":
    unittest.main()
