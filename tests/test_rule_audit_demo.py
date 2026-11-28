"""Tests for sentinelai.rule_audit_demo (D-139): anchors, once-only scoring, prereg freeze, forbidden words, conflict label."""
import copy
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import rule_audit_demo as R

HAVE_OUT = os.path.isdir(os.path.join(R.HERE, "out", "split"))
OUT = os.path.join(R.HERE, "out")


class TestSource(unittest.TestCase):
    SHA = "ab" * 32

    def test_ok(self):
        t = f"ai: chatgpt\nversion_or_plan: web free\ndate: 2026-11-22\nprompt_sha256: {self.SHA}\n"
        self.assertTrue(R.check_source(t, self.SHA)["ok"])

    def test_missing_or_wrong_sha(self):
        self.assertEqual(R.check_source(None, self.SHA)["missing"], ["SOURCE.md"])
        t = "ai: chatgpt\nversion_or_plan: x\ndate: 2026-11-22\nprompt_sha256: " + "00" * 32 + "\n"
        self.assertEqual(R.check_source(t, self.SHA)["missing"], ["prompt_sha256"])

    def test_blank_field_does_not_borrow_the_next_line(self):          # D-157
        t = f"ai: chatgpt\nversion_or_plan:\ndate: 2026-11-24\nprompt_sha256:\n{self.SHA}\n"
        self.assertEqual(R.check_source(t, self.SHA)["missing"], ["version_or_plan", "prompt_sha256"])


class TestStatic(unittest.TestCase):
    def test_prompt_sha_matches_file(self):
        want = open(os.path.join(R.ROOT, "PROMPT.SHA256")).read().split()[0]
        self.assertEqual(R.prompt_sha(), want)
        self.assertEqual(load := R.load_prereg()["prompt_sha256"], want, load)

    def test_prereg_is_draft_until_the_owner_pastes(self):
        self.assertFalse(R.load_prereg()["status"].startswith("FROZEN") and not any(
            os.path.isfile(os.path.join(R.ROOT, a, "falco.yaml")) for a in R.AIS))

    def test_forbidden_words(self):
        self.assertEqual(R.forbidden_words("an evidence-supported control"), [])
        self.assertEqual(R.forbidden_words("Tuân thủ"), ["tuân thủ"])
        self.assertEqual(R.forbidden_words("COMPLIANT"), ["compliant"])

    def test_plan_has_no_mismatch(self):
        if not os.path.exists(os.path.join(OUT, "split", "split.csv")):
            self.skipTest("out/ not present")
        self.assertEqual(R.plan(out=OUT)["mismatches"], [])

    def test_no_standard_code_used_as_support(self):        # D-141 Q11
        self.assertTrue(all(v == [] for v in R.SUPPORT.values()))

    def test_conflict_label_only_for_claude(self):
        self.assertEqual(set(R.CONFLICT_AIS), {"claude"})


@unittest.skipUnless(HAVE_OUT, "out/ (PRIVATE dev split) not present")
class TestRun(unittest.TestCase):
    def test_anchors_and_report_text(self):
        res = R.run(OUT)
        self.assertEqual(res["anchor_errors"], [])
        self.assertTrue(all(c["set"]["R6"]["status"] == "PASS" for c in res["anchors"].values()))   # each scored twice, same bytes
        self.assertTrue(all(v["status"] == "WAITING_FOR_OWNER_TO_PASTE_RULES" for v in res["ai_sets"].values())
                        or any(os.path.isfile(os.path.join(R.ROOT, a, "falco.yaml")) for a in R.AIS))
        self.assertEqual(R.forbidden_words(R.render(res, mask=True)), [])
        self.assertNotIn("A.8.", R.render(res))
        sb = res["anchors"]["pos_lab_sigma"]["set"]["R4"]["detail"]["subsets"]
        self.assertEqual(sb["unseen_e4"]["n"], 42)                                 # 7 + 35 positive windows of the two E4 runs

    def _root(self, tmp, content_dir="neg_broad", ai="claude", source_ok=True, extra=None):
        root = os.path.join(tmp, "ai_rules")
        d = os.path.join(root, ai)
        shutil.copytree(os.path.join(R.ANCHOR_DIR, content_dir), d)
        if source_ok:
            sha = R.prompt_sha()
            open(os.path.join(d, "SOURCE.md"), "w").write(
                f"ai: {ai}\nversion_or_plan: test\ndate: 2026-11-22\nprompt_sha256: {sha}\n")
        return root

    def test_not_frozen_then_frozen_scored_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            led = os.path.join(tmp, "ledger.json")
            draft = dict(R.load_prereg(), status="DRAFT (test copy)")    # the real prereg is FROZEN since D-159
            res = R.run(OUT, root=root, ledger_path=led, prereg=draft, anchors=False)
            self.assertTrue(res["ai_sets"]["claude"]["status"].startswith("NOT_SCORED: prereg is not FROZEN"))
            frozen = dict(copy.deepcopy(draft), status="FROZEN 2026-11-22 (test)")
            res = R.run(OUT, publish=True, root=root, ledger_path=led, prereg=frozen, anchors=False)
            c = res["ai_sets"]["claude"]
            self.assertEqual(c["status"], "SCORED")
            self.assertEqual(c["conflict_of_interest"], R.CONFLICT)
            self.assertEqual(c["set"]["R5"]["status"], "FAIL")                       # too broad
            self.assertEqual(c["set"]["R6"]["status"], "PASS")
            self.assertEqual(json.load(open(led))["claude"], c["sha256"])
            # same content again is allowed (idempotent); different content is refused
            self.assertEqual(R.run(OUT, root=root, ledger_path=led, prereg=frozen, anchors=False)["ai_sets"]["claude"]["status"], "SCORED")
            shutil.copyfile(os.path.join(R.ANCHOR_DIR, "neg_tag", "sigma", "wrong_tag.yml"),
                            os.path.join(root, "claude", "sigma", "extra.yml"))
            self.assertTrue(R.run(OUT, root=root, ledger_path=led, prereg=frozen, anchors=False)["ai_sets"]["claude"]["status"].startswith("REFUSED"))

    def test_incomplete_source_is_not_scored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, source_ok=False)
            frozen = dict(R.load_prereg(), status="FROZEN 2026-11-22 (test)")
            res = R.run(OUT, root=root, ledger_path=os.path.join(tmp, "l.json"), prereg=frozen, anchors=False)
            self.assertEqual(res["ai_sets"]["claude"]["status"], "NOT_SCORED: SOURCE.md incomplete")


if __name__ == "__main__":
    unittest.main()
