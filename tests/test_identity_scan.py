"""D-178: identity scan for text we write. Synthetic terms only (fictional login "thanh": "thành" = become,
"thanh toán" = payment). redact.py (pinned by frozen preregs) is not changed: its residual() keeps folding."""
import os
import tempfile
import unittest

from sentinelai import identity_scan as S
from sentinelai import precommit as PC
from sentinelai import redact as R

TERMS = [("hostname", "thanh-pc"), ("username", "thanh"), ("name", "Nguyễn Thị Lan")]


def sc(phrases=()):
    return S.Scanner(R.Redactor(TERMS, machine_id=""), phrases)


def hits(s, text):
    return dict(s.residual(text))


class Identifier(unittest.TestCase):
    def test_word_with_diacritics_is_not_the_login(self):
        for t in ("thành công", "Thành phố", "thành", "thanh̀"):
            with self.subTest(t=t):
                self.assertEqual(hits(sc(), t), {})

    def test_redact_residual_unchanged_still_folds(self):
        self.assertEqual(dict(R.residual(R.Redactor(TERMS, machine_id=""), "thành công")), {"term:username": 1})

    def test_login_still_caught(self):
        for t in ("user=thanh", "THANH ran it", "/srv/thanh/x", "by thanh."):
            with self.subTest(t=t):
                self.assertEqual(hits(sc(), t), {"term:username": 1})

    def test_longest_identifier_wins_whatever_the_order(self):
        s = S.Scanner(R.Redactor(list(reversed(TERMS)), machine_id=""))
        self.assertEqual(hits(s, "host thanh-pc up"), {"term:hostname": 1})

    def test_human_names_keep_folding(self):
        for t in ("Nguyen Thi Lan", "nguyễn thị lan", "NGUYEN_THI_LAN"):
            with self.subTest(t=t):
                self.assertEqual(hits(sc(), t), {"term:name": 1})

    def test_name_category_is_not_an_identifier(self):
        s = S.Scanner(R.Redactor([("name", "Thanh")], machine_id=""))
        self.assertEqual(hits(s, "thành công"), {"term:name": 1})
        self.assertFalse(S.is_identifier("username", "thanh nguyen"))
        self.assertFalse(S.is_identifier("username", "thành"))

    def test_other_kinds_counted_as_redact_does(self):
        text = "mail a.b" + "@" + "example.com from " + ".".join(["8"] * 4)  # synthetic, built at run time
        self.assertEqual(hits(sc(), text), {"email": 1, "ipv4": 1})


class Phrases(unittest.TestCase):
    def test_exact_phrase_exempts_only_inside_it(self):
        s = sc(["thanh toán"])
        for t in ("đã thanh toán xong", "Thanh Toán", "thanh  toán"):
            with self.subTest(t=t):
                self.assertEqual(hits(s, t), {})
        self.assertEqual(hits(s, "thanh toan"), {"term:username": 1})            # without diacritics: not the phrase
        self.assertEqual(hits(s, "thanh toán; user=thanh"), {"term:username": 1})
        self.assertEqual(hits(s, "thanh toánx"), {"term:username": 1})
        self.assertEqual(hits(s, "thanh toán"), {"term:username": 1})      # non-NFC: no exemption

    def test_phrase_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, S.PHRASES_NAME)
            self.assertEqual(S.load_phrases(p), [])                               # missing file: no exemption
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("# comment\nthanh toán\n")
            self.assertEqual(S.load_phrases(p), ["thanh toán"])
            for bad in ("thanh\n", "thanh toán\n"):
                with self.subTest(bad=bad), open(p, "w", encoding="utf-8") as fh:
                    fh.write(bad)
                with self.subTest(bad=bad), self.assertRaises(S.PhrasesFileError):
                    S.load_phrases(p)

    def test_phrase_file_sits_next_to_the_private_term_list(self):
        self.assertEqual(S.phrases_file("/x/config/anonymization_terms.PRIVATE.txt"),
                         "/x/config/not_identity_phrases.PRIVATE.txt")
        self.assertTrue(PC.PRIVATE.search(S.PHRASES_NAME))                        # can never be committed


class Precommit(unittest.TestCase):
    def test_precommit_uses_the_scanner(self):
        block, warn = PC.identity_hits({"a.md": "đã thành công", "b.md": "user=thanh"}, R.Redactor(TERMS, machine_id=""))
        self.assertEqual((block, warn), ({"b.md": {"term:username": 1}}, {}))   # D-182: username blocks
        block, _ = PC.identity_hits({"c.md": "Nguyen Thi Lan"}, sc())
        self.assertEqual(block, {"c.md": {"term:name": 1}})


if __name__ == "__main__":
    unittest.main()
