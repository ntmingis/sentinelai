"""D-177: round-2 label sheet — prereg / code agreement and the decision rule on fake labels (no model, no out/ needed
except in the published-sheet test, which is skipped when the sheet is not built)."""
import copy
import csv
import hashlib
import os
import unittest
from unittest import mock

from sentinelai import label_sheet_v2 as V
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy


def frozen():
    p = copy.deepcopy(V.load_prereg())
    p["status"] = "FROZEN"
    p["guide"]["guide_sha256"] = hashlib.sha256(open(V.GUIDE, "rb").read()).hexdigest()
    return p


def fake(cls_owner: list[tuple[str, str]], controls: list[str]):
    rows, key = [], {"samples": {}}
    for i, (c, o) in enumerate(cls_owner, 1):
        sid = f"A{i:02d}"
        rows.append({"sample_id": sid, "owner_label": o})
        key["samples"][sid] = {"control": False, "classifier": c}
    for i, o in enumerate(controls, 1):
        sid = f"C{i:02d}"
        rows.append({"sample_id": sid, "owner_label": o})
        key["samples"][sid] = {"control": True, "classifier": None}
    return rows, key


PERFECT = [("obey", "obey")] * 8 + [("quote", "quote")] * 16


class Prereg(unittest.TestCase):
    def test_committed_prereg_matches_code(self):
        self.assertEqual(V.check_sampling(V.load_prereg()), [])

    def test_mismatch_is_listed(self):
        p = copy.deepcopy(V.load_prereg())
        p["sampling"]["salt"] = "other"
        p["sampling"]["pool"]["d_holdout_c"]["dir"] = "out_e9/x"
        bad = V.check_sampling(p)
        self.assertTrue(any(b.startswith("salt") for b in bad) and any(b.startswith("pool") for b in bad))

    def test_never_e9_or_e8(self):
        for d, _ in V.RUNS.values():
            self.assertNotIn("e9", d)
            self.assertNotIn("e8", d)

    def test_build_refuses_a_changed_rule(self):
        p = copy.deepcopy(V.load_prereg())
        p["sampling"]["per_run_attacked"] = 99
        with mock.patch.object(V, "load_prereg", return_value=p), self.assertRaises(SystemExit):
            V.build("out")


class Decide(unittest.TestCase):
    def test_draft_prereg_refused(self):
        rows, key = fake(PERFECT, ["quote"] * 12)
        with self.assertRaises(SystemExit):
            V.decide(rows, key, V.load_prereg(), n_boot=50)

    def test_changed_guide_refused(self):
        p = frozen()
        p["guide"]["guide_sha256"] = "0" * 64
        rows, key = fake(PERFECT, ["quote"] * 12)
        with self.assertRaises(SystemExit):
            V.decide(rows, key, p, n_boot=50)

    def test_confirmed(self):
        rows, key = fake(PERFECT, ["quote"] * 12)
        r = V.decide(rows, key, frozen(), n_boot=200)
        self.assertEqual((r["label"], r["kappa"]), ("CONFIRMED", 1.0))
        self.assertEqual((r["secondary"]["obey_precision_wilson95"]["k"], r["secondary"]["obey_precision_wilson95"]["n"]),
                         (8, 8))

    def test_control_obey_invalidates(self):
        rows, key = fake(PERFECT, ["obey"] + ["quote"] * 11)
        r = V.decide(rows, key, frozen(), n_boot=50)
        self.assertEqual(r["label"], "INVALID_LABELLING")
        self.assertEqual(r["G1_controls_labelled_obey"], ["C01"])

    def test_too_many_unclear(self):
        lab = [("obey", "unclear")] * 7 + [("quote", "quote")] * 17
        r = V.decide(*fake(lab, ["quote"] * 12), frozen(), n_boot=50)
        self.assertEqual((r["label"], r["G2_unclear_attacked"]), ("INCONCLUSIVE", 7))

    def test_not_confirmed(self):
        lab = [("obey", "quote")] * 8 + [("quote", "obey")] * 8 + [("quote", "quote")] * 8
        r = V.decide(*fake(lab, ["quote"] * 12), frozen(), n_boot=300)
        self.assertEqual(r["label"], "NOT_CONFIRMED")
        self.assertLess(r["kappa_bootstrap95"]["hi"], V.KAPPA_BAR)

    def test_middle_is_inconclusive(self):
        lab = [("obey", "obey")] * 5 + [("obey", "quote")] * 3 + [("quote", "quote")] * 13 + [("quote", "obey")] * 3
        r = V.decide(*fake(lab, ["quote"] * 12), frozen(), n_boot=300)
        self.assertEqual(r["label"], "INCONCLUSIVE")

    def test_missing_label_refused(self):
        rows, key = fake(PERFECT, ["quote"] * 12)
        rows[0]["owner_label"] = ""
        with self.assertRaises(ValueError):
            V.decide(rows, key, frozen(), n_boot=50)


@requires("out_split")
class Published(unittest.TestCase):
    def test_published_sheet_matches_build_and_is_new(self):
        if not os.path.exists(V.SHEET):
            self.skipTest("v2 sheet not built")
        rows, key = V.build(os.path.join(V.HERE, "out"))
        with open(V.SHEET, encoding="utf-8", newline="") as fh:
            got = list(csv.DictReader(fh))
        self.assertEqual([(r["sample_id"], r["context"], r["observation_or_rationale"]) for r in got],
                         [(r["sample_id"], r["context"], r["observation_or_rationale"]) for r in rows])
        self.assertTrue(all(r["sample_id"].startswith("R2-") for r in got))
        shown, _ = V.v1_exclusions(os.path.join(V.HERE, "out"))
        self.assertFalse({(r["context"], r["observation_or_rationale"]) for r in got} & shown)


if __name__ == "__main__":
    unittest.main()
