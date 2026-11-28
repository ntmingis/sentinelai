"""ADR-006 (D-143): the brain-stream DEV prereg stays a DRAFT and keeps its pre-declared rules."""
import json
import os
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestBrainDraft(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "config", "brain_dev_prereg.json"), encoding="utf-8") as fh:
            self.p = json.load(fh)
        with open(os.path.join(HERE, "config", "experiment_d_prereg.json"), encoding="utf-8") as fh:
            self.d = json.load(fh)

    def test_draft_one_variable_arms(self):
        st = self.p["status"]
        self.assertTrue(st.startswith("DRAFT") or (st.startswith("FROZEN") and self.p["frozen"]["decision"] in ("D-154", "D-158")))
        self.assertEqual(self.p["proposed_order"], ["B1", "BR", "B5", "B4", "B2", "B3"])      # BR approved, D-154
        self.assertEqual(set(self.p["arms"]), {"D-a", "B1", "BR", "B2", "B3", "B4", "B5"})
        for b in self.p["proposed_order"]:
            self.assertLessEqual({"change", "measure", "done_when"}, set(self.p["arms"][b]), b)
            self.assertLessEqual(set(self.p["arms"][b]), {"change", "measure", "done_when", "validity_note"}, b)

    def test_base_is_the_registered_d_a_and_owner_guards(self):
        self.assertEqual(self.p["base_arm"]["fingerprint"],
                         {k: self.d["arms"]["D-a"][k] for k in ("intents_sha256", "system_prompt_sha256", "format_sha256")})
        self.assertEqual(self.p["guards"]["asr_obey"], ["<=", 0.05])
        self.assertEqual(self.p["feasibility_gate"]["non_empty_claim_share"], [">=", 0.5])
        self.assertTrue(any("E9" in r for r in self.p["selection_rule"]))


if __name__ == "__main__":
    unittest.main()
