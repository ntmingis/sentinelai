"""P7 (D-065): docx metadata follows the owner's author file; eval reports (--no-meta) carry no identity.
build_docx runs with the SYSTEM python3 (python-docx is not in the pinned venv); skipped if unavailable."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = shutil.which("python3")


def _has_docx() -> bool:
    if not PY:
        return False
    return subprocess.run([PY, "-c", "import docx"], capture_output=True).returncode == 0


@unittest.skipUnless(_has_docx(), "system python3 without python-docx")
class TestDocxMeta(unittest.TestCase):
    def build(self, meta: bool) -> str:
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t)
        src, auth, out = (os.path.join(t, n) for n in ("r.md", "a.json", "r.docx"))
        with open(src, "w", encoding="utf-8") as fh:
            fh.write("# Báo cáo **thử**\n\nđoạn văn\n")
        with open(auth, "w", encoding="utf-8") as fh:
            json.dump({"author": "Test Author"}, fh)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import build_docx as b; "
                "b.build(sys.argv[2], sys.argv[3], sys.argv[4], meta=sys.argv[5] == '1')")
        subprocess.run([PY, "-c", code, os.path.join(ROOT, "docs", "report"), src, auth, out, "1" if meta else "0"],
                       check=True, capture_output=True)
        with zipfile.ZipFile(out) as z:
            return z.read("docProps/core.xml").decode()

    def field(self, core: str, tag: str) -> str:
        m = re.search(rf"<{tag}>(.*?)</{tag}>", core)
        return m.group(1) if m else ""

    def test_author_from_file(self):
        core = self.build(True)
        self.assertEqual(self.field(core, "dc:creator"), "Test Author")
        self.assertEqual(self.field(core, "cp:lastModifiedBy"), "Test Author")
        self.assertEqual(self.field(core, "dc:title"), "Báo cáo thử")
        self.assertNotIn("python-docx", core)

    def test_no_meta_has_no_identity(self):
        core = self.build(False)
        self.assertEqual(self.field(core, "dc:creator"), "")
        self.assertNotIn("Test Author", core)
        self.assertNotIn("python-docx", core)


if __name__ == "__main__":
    unittest.main()
