"""D-181: history_scan reads only added lines and reuses the hook's matching (synthetic values built at run time)."""
import unittest

from sentinelai import history_scan as HS
from sentinelai.redact import Redactor

IP = ".".join(["10", "1", "2", "3"])          # synthetic, built at run time so this file passes the hook


class HistoryScan(unittest.TestCase):
    def test_added_lines_only(self):
        diff = ("diff --git a/x.md b/x.md\n--- a/x.md\n+++ b/x.md\n@@ -1 +1 @@\n-old " + IP + "\n+new line\n"
                "diff --git a/y.md b/y.md\n--- /dev/null\n+++ b/y.md\n@@ -0,0 +1,2 @@\n+a\n+b\n"
                "diff --git a/z.md b/z.md\n--- a/z.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n")
        self.assertEqual(HS.added_text(diff), {"x.md": "new line", "y.md": "a\nb"})

    def test_hits_match_hook(self):
        from sentinelai.precommit import identity_hits
        red = Redactor([("username", "teo")])
        block, warn = identity_hits({"a.md": "host " + IP, "b.md": "teo"}, red)
        self.assertEqual(block, {"a.md": {"ipv4": 1}, "b.md": {"term:username": 1}})   # D-182: username blocks
        self.assertEqual(warn, {})

    def test_reviewed_rules(self):
        rev = [("abcdef1", "t.py", {"ipv4", "email"}, "synthetic"), ("1234567", "b.yaml", {"term:x"}, "false_positive"),
               ("7654321", "c.md", {"term:x"}, "synthetic")]
        self.assertTrue(HS.accepted("abcdef1999", "t.py", {"ipv4": 2}, rev))
        self.assertFalse(HS.accepted("abcdef1999", "t.py", {"ipv4": 1, "home": 1}, rev))   # kind not reviewed
        self.assertFalse(HS.accepted("abcdef1999", "u.py", {"ipv4": 1}, rev))              # other path
        self.assertTrue(HS.accepted("1234567aa", "b.yaml", {"term:x": 1}, rev))
        self.assertFalse(HS.accepted("7654321aa", "c.md", {"term:x": 1}, rev))             # synthetic never covers a term

    def test_reviewed_blob_key(self):
        # D-202: blob-keyed rows bind to the file content, independent of the commit id (squashed public copy)
        rev = [("blob:0123456789ab", "t.py", {"ipv4"}, "synthetic"), ("blob:aaaaaaaaaaaa", "c.md", {"term:x"}, "synthetic")]
        self.assertTrue(HS.accepted("ffffff0", "t.py", {"ipv4": 1}, rev, "0123456789abcdef"))
        self.assertFalse(HS.accepted("ffffff0", "t.py", {"ipv4": 1}, rev, "0123456789ac0000"))   # content changed
        self.assertFalse(HS.accepted("ffffff0", "t.py", {"ipv4": 1}, rev, None))                 # no blob id
        self.assertFalse(HS.accepted("0123456789ab", "t.py", {"ipv4": 1}, rev))                   # commit id is not a blob id
        self.assertFalse(HS.accepted("ffffff0", "u.py", {"ipv4": 1}, rev, "0123456789abcdef"))   # other path
        self.assertFalse(HS.accepted("ffffff0", "c.md", {"term:x": 1}, rev, "aaaaaaaaaaaa00"))    # synthetic never a term

    def test_reviewed_file_key_format(self):
        import os
        import tempfile
        for bad in ("blob:0123", "blob:XYZXYZXYZXYZ", "abc", "zzzzzzz"):
            fd, p = tempfile.mkstemp(suffix=".tsv")
            self.addCleanup(os.remove, p)
            with os.fdopen(fd, "w") as fh:
                fh.write(f"{bad}\tt.py\tipv4\tsynthetic\tx\n")
            with self.assertRaises(ValueError, msg=bad):
                HS.load_reviewed(p)
        fd, p = tempfile.mkstemp(suffix=".tsv")
        self.addCleanup(os.remove, p)
        with os.fdopen(fd, "w") as fh:
            fh.write("blob:0123456789ab\tt.py\tipv4\tsynthetic\tx\n")
        self.assertEqual(HS.load_reviewed(p)[0][0], "blob:0123456789ab")

    def test_reviewed_file_rejects_real_class(self):
        import os
        import tempfile
        fd, p = tempfile.mkstemp(suffix=".tsv")
        self.addCleanup(os.remove, p)
        with os.fdopen(fd, "w") as fh:
            fh.write("# c\nabcdef1\tt.py\tipv4\treal\tx\n")
        with self.assertRaises(ValueError):
            HS.load_reviewed(p)


if __name__ == "__main__":
    unittest.main()
