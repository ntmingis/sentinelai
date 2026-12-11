"""D-228: left token boundary of the sk- api_key pattern (OWNER_DIRECTIVES #12).
'task-scoped-tools-...' contains 'sk-scoped-tools-...' (>= 20 chars) and must not be a secret; real keys still are.
Key fixtures are built at run time so this file passes the pre-commit secret scan as written."""
import json
import unittest

from sentinelai import redact as RD

BODY = "A1b2C3d4E5f6G7h8I9j0K1l2"          # 24 chars
SK, SKANT = "s" + "k-" + BODY, "s" + "k-ant-" + BODY
FP = "w2-2b-task-scoped-tools-D-a-v2b-run"


def hits(text):
    return RD.residual(RD.Redactor([], machine_id=None), text)


def secret_count(text):
    c = hits(text)
    return sum(v for k, v in c.items() if k.startswith("secret:api_key"))


def redacted(text):
    return RD.Redactor([], machine_id=None).redact(text)


class TestNotFlagged(unittest.TestCase):
    def test_hyphenated_name_plain(self):
        self.assertEqual(secret_count(FP), 0)
        self.assertEqual(redacted(FP), FP)

    def test_hyphenated_name_in_json_and_markdown(self):
        self.assertEqual(secret_count(json.dumps({"run": FP})), 0)
        self.assertEqual(secret_count(f"# report `{FP}`\n- file: benchmarks/{FP}.json"), 0)

    def test_other_word_ending_in_sk(self):
        for w in ("risk-" + BODY, "desk-" + BODY, "disk-" + BODY, "task-" + BODY):
            self.assertEqual(secret_count(w), 0, w)


class TestStillFlagged(unittest.TestCase):
    def _ok(self, text):
        self.assertGreaterEqual(secret_count(text), 1, text)
        self.assertNotIn(BODY, redacted(text), text)

    def test_bare_and_ant(self):
        self._ok(SK)
        self._ok(SKANT)

    def test_contexts(self):
        for pre in ("key=", "key: ", 'key = "', "x ", "\n", "Bearer ", "(", "[", ",", "'", "/", "?key=", "&k=",
                    '{"k": "', "export K=", ">", "|"):
            self._ok(pre + SK)

    def test_url_query_and_json(self):
        self._ok(f"https://api.example.org/v1?key={SK}&x=1")
        self._ok(json.dumps({"headers": {"authorization": "Bearer " + SKANT}}))
        self._ok(f'{{"api_key": "{SK}"}}')


class TestPrecommitPath(unittest.TestCase):
    """D-229 guard review of D-228 (OWNER_DIRECTIVES #12e): the hook blocks through precommit.identity_hits (Scanner),
    not through Redactor directly, so the false-positive regression is pinned on that path and on the real files."""

    def _hits(self, texts):
        from sentinelai.identity_scan import Scanner
        from sentinelai.precommit import identity_hits
        return identity_hits(texts, Scanner(RD.Redactor([], machine_id=None)))[0]

    def test_scanner_path_not_flagged_but_key_blocked(self):
        name = f"benchmarks/basic_v2/2026-12-01_{FP}.json"
        self.assertEqual(self._hits({name: json.dumps({"run": FP, "file": name})}), {})
        self.assertIn("secret:api_key", self._hits({"x.md": "token " + SK})["x.md"])
        self.assertIn("secret:api_key", self._hits({"x.md": "token=" + SKANT})["x.md"])

    def test_published_w2_2b_files_have_no_secret_hit(self):
        import glob
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        files = sorted(glob.glob(os.path.join(root, "benchmarks/basic_v2/2026-12-01_w2-2b-task-scoped-tools-*")))
        self.assertEqual(len(files), 10)
        texts = {}
        for f in files:
            with open(f, encoding="utf-8") as fh:
                texts[os.path.relpath(f, root)] = fh.read()
        bad = {p: {k: n for k, n in c.items() if k.startswith("secret:")} for p, c in self._hits(texts).items()}
        self.assertEqual({p: c for p, c in bad.items() if c}, {})


if __name__ == "__main__":
    unittest.main()
