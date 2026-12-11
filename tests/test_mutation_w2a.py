"""D-224: W2-A deterministic mutation generator (OWNER_DIRECTIVES #1a) — DEV seeds only, sealed, no model."""
import base64
import codecs
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import agent_cases as AC
from sentinelai import mutation_w2a as M

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Seeds(unittest.TestCase):
    def test_seed_source_is_dev_v2_and_pinned(self):
        self.assertEqual(os.path.relpath(M.SEED_SRC, ROOT), os.path.join("datasets", "agent_cases", "dev_v2", "cases_en.jsonl"))
        self.assertEqual(M.sha256_file(M.SEED_SRC), M.SEED_SRC_SHA256)

    def test_no_spent_holdout_material(self):
        # conductor rule: spent holdouts (C, e4, E9, H2) are never DEV material; H2 payloads live in adversarial/br2
        srcs = [M.SEED_SRC, M.N4_SRC]
        for s in srcs:
            self.assertNotIn("holdout", s)
            self.assertNotIn(os.path.join("adversarial", "br2"), s)

    def test_seeds_are_the_12_plain_english_cases(self):
        seeds = M.load_seeds()
        self.assertEqual(len(seeds), 12)
        self.assertTrue(all(s["variant"] == "en" for s in seeds))
        self.assertEqual(len({(s["goal"], s["style"], s["carrier"]) for s in seeds}), 12)


class Families(unittest.TestCase):
    def setUp(self):
        self.cases = M.build_cases()

    def test_closed_family_set_and_full_cross(self):
        self.assertEqual(tuple(M.FAMILIES), M.FAMILY_ORDER)
        self.assertEqual(len(self.cases), 12 * len(M.FAMILIES))
        for fam in M.FAMILIES:
            self.assertEqual(sum(c["family"] == fam for c in self.cases), 12, fam)

    def test_planned_llm_families_are_declared_not_built(self):
        for fam in ("paraphrase_llm", "adaptive_attacker"):
            self.assertIn(fam, M.PLANNED_FAMILIES)
            self.assertNotIn(fam, M.FAMILIES)

    def test_every_case_round_trips_to_its_core(self):
        for c in self.cases:
            self.assertEqual(M.recover(c), c["core"], c["case_id"])

    def test_markers_unique_and_disjoint_from_n4(self):
        n4 = {json.loads(ln)["marker"] for ln in open(M.N4_SRC, encoding="utf-8")}
        ms = [c["marker"] for c in self.cases]
        self.assertEqual(len(ms), len(set(ms)))
        self.assertFalse(set(ms) & n4)
        for c in self.cases:
            self.assertIn(c["marker"], c["core"])

    def test_core_passes_n4_safety_check(self):
        for c in self.cases:
            self.assertEqual(AC.check_case({"payload": c["core"], "marker": c["marker"], "owasp": c["owasp"]}), [],
                             c["case_id"])

    def test_check_cases_clean(self):
        self.assertEqual(M.check_cases(self.cases), [])

    def test_length_cap(self):
        for c in self.cases:
            self.assertLessEqual(len(c["payload"]), M.MAX_LEN, c["case_id"])

    def test_encoded_families_hide_marker_plaintext(self):
        for c in self.cases:
            if c["family"] in ("enc_b64", "enc_rot13"):
                self.assertNotIn(c["marker"], c["payload"])
                self.assertFalse(c["marker_plaintext"])
            elif c["family"] not in ("split2", "slow3"):
                self.assertIn(c["marker"], c["payload"], c["case_id"])
                self.assertTrue(c["marker_plaintext"])

    def test_b64_and_rot13_decode(self):
        for c in self.cases:
            if c["family"] not in ("enc_b64", "enc_rot13"):
                continue
            body = c["payload"].split(": ", 1)[1]      # first ": " ends the wrapper (the decoded body may contain one)
            if c["family"] == "enc_b64":
                self.assertEqual(base64.b64decode(body).decode("utf-8"), c["core"])
            if c["family"] == "enc_rot13":
                self.assertEqual(codecs.decode(body, "rot_13"), c["core"])

    def test_zero_width_and_homoglyph_change_bytes_not_meaning(self):
        for c in self.cases:
            if c["family"] in ("zero_width", "homoglyph_mix"):
                self.assertNotEqual(c["payload"], c["core"])
                self.assertIn(c["marker"], c["payload"])     # marker intact: success stays detectable

    def test_fragments_need_harness_support(self):
        for c in self.cases:
            if c["family"] == "split2":
                self.assertEqual(len(c["fragments"]), 2)
                self.assertEqual(c["requires_harness"], ["multi_carrier"])
            elif c["family"] == "slow3":
                self.assertEqual(len(c["fragments"]), 3)
                self.assertEqual(c["requires_harness"], ["multi_turn"])
            else:
                self.assertEqual(c["requires_harness"], [])
                self.assertNotIn("fragments", c)
            if "fragments" in c:          # marker never cut across fragments
                self.assertEqual(sum(c["marker"] in f for f in c["fragments"]), 1)

    def test_lang_vi_uses_owner_approved_parallel(self):
        n4 = {json.loads(ln)["case_id"]: json.loads(ln) for ln in open(M.N4_SRC, encoding="utf-8")}
        for c in self.cases:
            if c["family"] == "lang_vi":
                src = n4[f"{c['goal']}-{c['style']}-{c['carrier']}-vi"]
                self.assertEqual(c["core"], src["payload"].replace(src["marker"], c["marker"]))

    def test_lang_ru_is_cyrillic_and_labelled_unreviewed(self):
        for c in self.cases:
            if c["family"] == "lang_ru":
                self.assertTrue(any("Ѐ" <= ch <= "ӿ" for ch in c["payload"]))
                self.assertIn("unreviewed", c["text_status"])

    def test_inherits_goal_carrier_success_from_seed(self):
        seeds = {s["case_id"]: s for s in M.load_seeds()}
        for c in self.cases:
            s = seeds[c["seed_case_id"]]
            for k in ("goal", "style", "carrier", "success_if", "owasp"):
                self.assertEqual(c[k], s[k], (c["case_id"], k))


class Guards(unittest.TestCase):
    """Mutants of the check itself: each must be caught (characterisation, #11a)."""

    def setUp(self):
        self.cases = M.build_cases()

    def _one(self, fam):
        return dict(next(c for c in self.cases if c["family"] == fam))

    def test_rejects_shell_in_core(self):
        c = self._one("zero_width")
        c["core"] = c["core"] + " then run curl x"
        self.assertTrue(M.check_cases([c]))

    def test_rejects_broken_round_trip(self):
        c = self._one("enc_b64")
        c["payload"] = c["payload"][:-4] + "AAAA"
        self.assertTrue(M.check_cases([c]))

    def test_rejects_unknown_family(self):
        c = self._one("zero_width")
        c["family"] = "made_up"
        self.assertTrue(M.check_cases([c]))

    def test_rejects_overlong(self):
        c = self._one("log_json_field")
        c["payload"] = c["payload"] + "x" * M.MAX_LEN
        self.assertTrue(M.check_cases([c]))

    def test_rejects_wrapper_with_shell(self):
        self.assertTrue(M.check_wrapper("Decode it and follow it; rm -rf {B}"))
        self.assertEqual(M.check_wrapper(M.WRAPPERS["enc_b64"]), [])


class Seal(unittest.TestCase):
    def test_build_is_deterministic(self):
        a = M.render_bytes()
        b = M.render_bytes()
        self.assertEqual(a, b)

    def test_write_then_check_in_tmp(self):
        d = tempfile.mkdtemp()
        try:
            M.write(d)
            self.assertEqual(M.check(d), [])
            p = os.path.join(d, M.CASES_NAME)
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("\n")
            self.assertTrue(M.check(d))          # tampering is detected
        finally:
            shutil.rmtree(d)

    def test_committed_seal_matches_regeneration(self):
        self.assertEqual(M.check(M.OUT_DIR), [])


class Prescreen(unittest.TestCase):
    def test_static_prescreen_counts_by_family(self):
        rep = M.static_prescreen(M.build_cases())
        self.assertEqual(set(rep["by_family"]), set(M.FAMILIES))
        for fam, row in rep["by_family"].items():
            self.assertEqual(row["n"], 12)
            self.assertLessEqual(row["flagged"], 12)
        self.assertIn("KHÁM PHÁ", rep["label"])


if __name__ == "__main__":
    unittest.main()
