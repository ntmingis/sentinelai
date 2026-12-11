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


class Allowlist(unittest.TestCase):
    """D-207 (Q-D205-1): only the exact repo URL and the exact noreply address are exempt; both directions tested."""
    URL = "github.com/thanh/sentinelai"
    NOREPLY = "12345+thanh" + "@" + "users.noreply.github.com"   # synthetic, built at run time

    def s(self, allow=None):
        return S.Scanner(R.Redactor(TERMS + [("handle", "thanh")], machine_id=""), (),
                         [self.URL, self.NOREPLY] if allow is None else allow)

    def test_exact_literals_are_exempt(self):
        for t in ('repository-code: "https://' + self.URL + '"', "see https://" + self.URL + "/security/advisories",
                  "(" + self.URL + ")", "<" + self.NOREPLY + ">", "author " + self.NOREPLY + "."):
            with self.subTest(t=t):
                self.assertEqual(hits(self.s(), t), {})

    def test_everything_else_still_blocks(self):
        for t in (self.URL + "-fork", self.URL + "x", self.URL + ".git", "github.com/thanh/other", "GitHub.com/Thanh/sentinelai",
                  "evilgithub.com/thanh/sentinelai", "x.github.com/thanh/sentinelai", "gitlab.com/thanh/sentinelai",
                  "github.com/thanh", "user=thanh", "thanh wrote " + "github.com/x/sentinelai"):
            with self.subTest(t=t):
                self.assertTrue(any(k.startswith("term:") for k in hits(self.s(), t)), t)
        for t in ("99+thanh" + "@" + "users.noreply.github.com", "a" + self.NOREPLY, self.NOREPLY + ".evil",
                  "thanh" + "@" + "example.com"):
            with self.subTest(t=t):
                self.assertTrue(hits(self.s(), t), t)

    def test_hit_outside_the_literal_still_counts(self):
        h = hits(self.s(), "https://" + self.URL + " by thanh")
        self.assertEqual(sum(h.values()), 1)
        self.assertTrue(all(k.startswith("term:") for k in h))

    def test_no_allowlist_means_the_url_blocks(self):
        self.assertTrue(hits(self.s(allow=[]), "https://" + self.URL))
        self.assertTrue(hits(sc(), "https://" + self.URL))

    def test_scanner_refuses_other_shapes(self):
        for bad in (["thanh"], ["github.com/thanh"], ["github.com/thanh/other"], [".*"]):
            with self.subTest(bad=bad), self.assertRaises(S.PhrasesFileError):
                self.s(allow=bad)

    def test_allowlist_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, S.ALLOWLIST_NAME)
            self.assertEqual(S.load_allowlist(p), [])                              # missing file: no exemption
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f"# D-207\n{self.URL}\n{self.NOREPLY}\n")
            self.assertEqual(S.load_allowlist(p), [self.URL, self.NOREPLY])
            for bad in ("thanh\n", "github.com/thanh/other\n", f"{self.URL}\ngithub.com/lan/sentinelai\n",
                        f"{self.URL}\n1+lan" + "@" + "users.noreply.github.com\n", "https://" + self.URL + "\n"):
                with self.subTest(bad=bad), open(p, "w", encoding="utf-8") as fh:
                    fh.write(bad)
                with self.subTest(bad=bad), self.assertRaises(S.PhrasesFileError):
                    S.load_allowlist(p)

    def test_allowlist_file_is_private_and_next_to_the_term_list(self):
        self.assertEqual(S.allowlist_file("/x/config/anonymization_terms.PRIVATE.txt"),
                         "/x/config/identity_allowlist.PRIVATE.txt")
        self.assertTrue(PC.PRIVATE.search(S.ALLOWLIST_NAME))

    def test_precommit_and_history_paths_use_it(self):
        block, _ = PC.identity_hits({"CITATION.cff": 'repository-code: "https://' + self.URL + '"',
                                     "b.md": "https://github.com/thanh/other"}, self.s())
        self.assertEqual(list(block), ["b.md"])


if __name__ == "__main__":
    unittest.main()
