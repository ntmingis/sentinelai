import hashlib
import os
import tempfile
import unittest

from sentinelai import rag_fetch as rf

HDR = "id\tkind\trepo\tref\tcommit\tpath\tlicense\tnote\n"
FULL = "a" * 40


class TestRagFetch(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.lab = os.path.join(self.d, "lab")
        os.makedirs(os.path.join(self.lab, "rules"))
        self.local = b"- rule: x\n"
        with open(os.path.join(self.lab, "rules", "c.yaml"), "wb") as fh:
            fh.write(self.local)
        self.local_sha = hashlib.sha256(self.local).hexdigest()

    def manifest(self, rows):
        p = os.path.join(self.d, "sources_manifest.tsv")
        with open(p, "w") as fh:
            fh.write(HDR + "".join("\t".join(r) + "\n" for r in rows))
        return p

    def fake_download(self, url, dest):
        self.urls.append(url)
        with open(dest, "wb") as fh:
            fh.write(url.encode())

    def run_fetch(self, rows):
        self.urls = []
        raw, led = os.path.join(self.d, "raw"), os.path.join(self.d, "sources_ledger.tsv")
        out = rf.fetch(self.manifest(rows), raw, led, self.lab, download=self.fake_download, now="T")
        return out, raw, led

    def test_remote_url_pins_commit_and_ledger_hashes(self):
        out, raw, led = self.run_fetch([["doc", "remote", "o/r", "v1", FULL, "a/b.md", "MIT", ""]])
        self.assertEqual(self.urls, [f"https://raw.githubusercontent.com/o/r/{FULL}/a/b.md"])
        self.assertEqual(out[0]["sha256"], hashlib.sha256(self.urls[0].encode()).hexdigest())
        self.assertEqual(rf.read_tsv(led)[0]["sha256"], out[0]["sha256"])
        self.assertEqual(rf.verify(raw, led), [])

    def test_short_commit_refused(self):
        with self.assertRaises(ValueError):
            self.run_fetch([["doc", "remote", "o/r", "v1", "abc123", "a.md", "MIT", ""]])

    def test_local_copy_checks_pinned_prefix(self):
        out, _, _ = self.run_fetch([["lab", "local", "lab", "v1", self.local_sha[:8], "rules/c.yaml", "lab", ""]])
        self.assertEqual(out[0]["url"], "lab:rules/c.yaml")
        self.assertEqual(self.urls, [])  # never downloaded
        with self.assertRaises(ValueError):
            self.run_fetch([["lab", "local", "lab", "v1", "deadbeef", "rules/c.yaml", "lab", ""]])

    def test_verify_detects_tamper_and_missing(self):
        _, raw, led = self.run_fetch([["a", "remote", "o/r", "v", FULL, "x", "L", ""],
                                      ["b", "remote", "o/r", "v", FULL, "y", "L", ""]])
        with open(os.path.join(raw, "a"), "ab") as fh:
            fh.write(b"!")
        os.remove(os.path.join(raw, "b"))
        self.assertEqual(sorted(rf.verify(raw, led)), ["a: sha256 mismatch", "b: missing"])

    def test_duplicate_ids_refused(self):
        with self.assertRaises(ValueError):
            self.run_fetch([["a", "remote", "o/r", "v", FULL, "x", "L", ""]] * 2)


if __name__ == "__main__":
    unittest.main()
