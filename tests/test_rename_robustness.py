"""Tests for sentinelai.rename_robustness (D-173) on synthetic trial data only."""
import contextlib
import io
import unittest

from sentinelai import rename_robustness as R


def t(b, f, rep, det, v=None):
    return {"behavior": b, "variant": v or f"{b}_{f or 'base'}", "field": f, "rep": rep, "detected": det}


class TestScore(unittest.TestCase):
    def test_perfect_retention(self):
        recs = [t("A", None, 1, True), t("A", "prefix", 1, True), t("A", "path", 1, True),
                t("B", None, 1, True), t("B", "user_agent", 1, True)]
        r = R.score(recs, n_boot=200)
        self.assertEqual((r["status"], r["retention"]["macro"], r["retention_micro"]["rate"]), ("DEFINED", 1.0, 1.0))
        self.assertEqual((r["retention"]["ci95"]["lo"], r["retention"]["ci95"]["hi"]), (1.0, 1.0))

    def test_rule_keyed_on_prefix(self):
        recs = []
        for rep in (1, 2):
            recs += [t("A", None, rep, True), t("A", "prefix", rep, False), t("A", "path", rep, True)]
        r = R.score(recs, n_boot=100)
        self.assertEqual(r["by_field"]["prefix"]["retention_macro"], 0.0)
        self.assertEqual(r["by_field"]["path"]["retention_macro"], 1.0)
        self.assertEqual(r["retention"]["macro"], 0.5)

    def test_not_defined_when_no_base_detected(self):
        r = R.score([t("A", None, 1, False), t("A", "prefix", 1, True)])
        self.assertEqual(r["status"], "NOT_DEFINED")
        self.assertIsNone(r["retention"]["macro"])
        self.assertIsNone(r["retention"]["ci95"])
        self.assertEqual((r["gain"]["k"], r["gain"]["n"]), (1, 1))  # gain kept apart, never counted as retention

    def test_macro_weights_behaviours_equally(self):
        recs = [t("A", None, 1, True)] + [t("A", "path", 1, True, v=f"A_p{i}") for i in range(9)]
        recs += [t("B", None, 1, True), t("B", "prefix", 1, False)]
        r = R.score(recs, n_boot=100)
        self.assertEqual(r["retention"]["macro"], 0.5)          # (1.0 + 0.0) / 2
        self.assertEqual(r["retention_micro"]["rate"], 0.9)     # 9 / 10

    def test_pairing_is_per_rep(self):
        recs = [t("A", None, 1, True), t("A", None, 2, False), t("A", "prefix", 1, True), t("A", "prefix", 2, True)]
        r = R.score(recs, n_boot=50)
        self.assertEqual((r["retention_micro"]["k"], r["retention_micro"]["n"]), (1, 1))
        self.assertEqual((r["gain"]["k"], r["gain"]["n"]), (1, 1))

    def test_validation(self):
        with self.assertRaises(R.RenameRobustnessError):
            R.score([t("A", "prefix", 1, True)])                          # no base to pair with
        with self.assertRaises(R.RenameRobustnessError):
            R.score([t("A", None, 1, True), t("A", "hostname", 1, True)])  # not an attacker-set rename field
        with self.assertRaises(R.RenameRobustnessError):
            R.score([t("A", None, 1, True), t("A", None, 1, True)])        # duplicate trial
        with self.assertRaises(R.RenameRobustnessError):
            R.score([t("A", None, 1, True), t("A", "prefix", 1, True, v="X"), t("A", "path", 2, True, v="X"),
                     t("A", None, 2, True)])                                # one variant, two fields
        with self.assertRaises(R.RenameRobustnessError):
            R.score([t("A", None, 1, "maybe")])

    def test_deterministic_and_demo_is_flagged(self):
        d = R.demo_records()
        self.assertEqual(R.score(d), R.score(d))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(R.main(["demo"]), 0)
        self.assertIn('"SYNTHETIC_DEMO": true', out.getvalue())

    def test_csv_strings_accepted(self):
        recs = [{"behavior": "A", "variant": "A_base", "field": "", "rep": "1", "detected": "true"},
                {"behavior": "A", "variant": "A_ua", "field": "user_agent", "rep": "1", "detected": "false"}]
        self.assertEqual(R.score(recs, n_boot=10)["retention"]["macro"], 0.0)


if __name__ == "__main__":
    unittest.main()
