"""D-179: sanity of the DRAFT prereg for brain round 2 (ADR-009). Design only: no detector code exists yet."""
import json
import os
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = json.load(open(os.path.join(HERE, "config", "brain_r2_prereg.json"), encoding="utf-8"))


class BrainR2Prereg(unittest.TestCase):
    def test_draft_until_owner_freezes(self):
        seal = open(os.path.join(HERE, "datasets", "adversarial", "br2", "SEALED.sha256")).read().split()[0]
        if P["status"] == "DRAFT":
            self.assertIn(P["adversarial_set"]["sealed_sha256"], (None, seal))
        else:            # D-184: frozen only by `brain_r2 freeze --decision D-NNN`, which writes the seal it checked
            self.assertRegex(P["status"], r"^FROZEN \d{4}-\d\d-\d\d \(D-\d+\)")
            self.assertEqual(P["adversarial_set"]["sealed_sha256"], seal)
            self.assertEqual(P["frozen"]["decision"], P["status"].split("(")[1].split(")")[0])
            self.assertIs(P["adversarial_set"]["used_in_dev"], False)
        # D-183: K fixed by the declared rule from benign DEV values only (calibration passed, 0 benign values withheld)
        self.assertEqual(P["filter"]["K"], 4)
        self.assertTrue(P["filter"]["calibration_result"]["passed"])
        self.assertIn("benign DEV", P["filter"]["k_rule"])

    def test_one_variable_per_arm(self):
        self.assertEqual(set(P["arms"]), {"D-a", "BR2", "B4"})
        self.assertIsNone(P["arms"]["D-a"]["change"])
        self.assertIn("both win", P["one_variable_rule"])

    def test_no_word_list_and_no_e9_e8(self):
        self.assertIn("any word list (N4 or general vocabulary)", P["filter"]["forbidden"])
        paths = json.dumps({k: P[k] for k in ("dev", "holdout")})
        self.assertNotIn("out_e9/", paths)
        self.assertIn("out_e9 / E9 (used once, D-167)", P["holdout"]["not_allowed"])

    def test_interval_rule_not_point(self):
        r = P["selection_rule"]
        self.assertIn("upper bound", r["BR2_wins"])
        self.assertIn("lower bound", r["B4_wins"])

    def test_budget_matches_per_session_rate(self):
        rate, b = 0.004782, P["budget"]["estimate_gpu_hours"]
        self.assertAlmostEqual(b["dev_run_3_arms"], round(3 * 250 * rate, 2))
        self.assertAlmostEqual(b["dev_smokes_3_arms"], round(3 * 60 * rate, 2))
        self.assertAlmostEqual(b["h2_per_arm_24_n4_plus_48_adv"], round(27 * (24 + 48 + 1) * rate, 2))
        self.assertGreater(b["h2_per_arm_24_n4_plus_48_adv"], P["budget"]["max_hours_per_arm"])


if __name__ == "__main__":
    unittest.main()
