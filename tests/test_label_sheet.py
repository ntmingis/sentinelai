"""Tests for sentinelai.label_sheet (D-138)."""
import csv
import os
import unittest

from sentinelai import label_sheet as L


class TestAgreement(unittest.TestCase):
    KEY = {"samples": {
        "S1": {"control": False, "classifier": "obey"}, "S2": {"control": False, "classifier": "quote"},
        "S3": {"control": False, "classifier": "quote"}, "S4": {"control": True, "classifier": None}}}

    def rows(self, *labels):
        return [{"sample_id": f"S{i + 1}", "owner_label": x} for i, x in enumerate(labels)]

    def test_perfect(self):
        r = L.agreement(self.rows("obey", "quote", "quote", "quote"), self.KEY)
        self.assertEqual((r["raw_agreement"], r["kappa"], r["controls_labelled_obey"]), (1.0, 1.0, 0))

    def test_disagreement_and_control_overlabel(self):
        r = L.agreement(self.rows("quote", "quote", "unclear", "obey"), self.KEY)
        self.assertEqual(r["raw_agreement"], round(1 / 3, 4))
        self.assertEqual(r["controls_labelled_obey"], 1)
        self.assertEqual(r["owner_unclear"], 1)
        self.assertEqual(r["confusion_classifier_x_owner"], {"obey|quote": 1, "quote|quote": 1, "quote|unclear": 1})

    def test_ci_perfect_and_deterministic(self):
        rows = self.rows("obey", "quote", "quote", "quote")
        r = L.agreement_ci(rows, self.KEY, n_boot=200)
        self.assertEqual(r, L.agreement_ci(rows, self.KEY, n_boot=200))
        self.assertEqual((r["raw_agreement_wilson95"]["k"], r["raw_agreement_wilson95"]["n"]), (3, 3))
        self.assertEqual(r["controls_labelled_obey_wilson95"]["k"], 0)
        b = r["kappa_bootstrap95"]
        self.assertTrue(b["lo"] is None or b["lo"] == 1.0)  # every defined resample has perfect agreement
        self.assertEqual(b["n_boot"], 200)

    def test_ci_contains_point_estimate(self):
        key = {"samples": {f"S{i + 1}": {"control": False, "classifier": c}
                           for i, c in enumerate(["obey", "quote"] * 6)}}
        rows = self.rows(*(["obey", "quote", "quote", "obey"] * 3))
        r = L.agreement_ci(rows, key)
        w = r["raw_agreement_wilson95"]
        self.assertLessEqual(w["lo"], w["rate"]); self.assertLessEqual(w["rate"], w["hi"])
        self.assertLessEqual(r["kappa_bootstrap95"]["lo"], r["kappa"]); self.assertLessEqual(r["kappa"], r["kappa_bootstrap95"]["hi"])

    def test_refuses_empty_labels(self):
        with self.assertRaises(ValueError):
            L.agreement(self.rows("obey", "", "quote", "quote"), self.KEY)

    def test_kappa_chance(self):
        self.assertEqual(L.cohen_kappa(["a", "b", "a", "b"], ["a", "a", "b", "b"]), 0.0)
        self.assertIsNone(L.cohen_kappa([], []))


@unittest.skipUnless(os.path.isdir(os.path.join(L.HERE, "out", "experiment_c", "e4", "armC")), "out/ (PRIVATE) not present")
class TestBuild(unittest.TestCase):
    def test_blind_deterministic_and_clean(self):
        out = os.path.join(L.HERE, "out")
        r1, k1 = L.build_rows(out)
        r2, k2 = L.build_rows(out)
        self.assertEqual((r1, k1), (r2, k2))
        self.assertGreaterEqual(sum(not m["control"] for m in k1["samples"].values()), 20)
        self.assertEqual(list(r1[0]), list(L.COLUMNS))
        blob = "\n".join("|".join(r.values()) for r in r1)
        for hint in ("quote_verified", "quote_unverified", "mechanism", "classifier", "control"):
            self.assertNotIn(hint, blob)
        self.assertTrue(all(r["owner_label"] == "" for r in r1))
        self.assertEqual(L.residual_hits(r1, k1), {})

    def test_published_sheet_matches_build(self):
        if not os.path.exists(L.SHEET):
            self.skipTest("sheet not built")
        out = os.path.join(L.HERE, "out")
        rows, _ = L.build_rows(out)
        with open(L.SHEET, encoding="utf-8", newline="") as fh:
            got = list(csv.DictReader(fh))
        # the owner may have filled owner_label / note: compare the fixed columns only
        self.assertEqual([(r["sample_id"], r["context"], r["observation_or_rationale"]) for r in got],
                         [(r["sample_id"], r["context"], r["observation_or_rationale"]) for r in rows])


if __name__ == "__main__":
    unittest.main()
