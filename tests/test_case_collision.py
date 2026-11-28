"""D-205: no two tracked paths may differ only in letter case.

`rag/sources.tsv` and `rag/SOURCES.tsv` (two different files) collided on case-insensitive file systems (macOS, Windows):
a checkout there keeps one of them. They are now `rag/sources_manifest.tsv` and `rag/sources_ledger.tsv`. The same check
runs as a gate in tools/build_public_copy.sh before the public commit.
"""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def case_collisions(paths: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    dup = []
    for p in paths:
        k = p.lower()
        if k in seen and seen[k] != p:
            dup.append(f"{seen[k]} <-> {p}")
        seen.setdefault(k, p)
    return dup


class TestCaseCollision(unittest.TestCase):
    def test_helper_finds_a_collision(self):
        self.assertEqual(case_collisions(["rag/sources.tsv", "rag/SOURCES.tsv", "a"]),
                         ["rag/sources.tsv <-> rag/SOURCES.tsv"])
        self.assertEqual(case_collisions(["rag/sources_manifest.tsv", "rag/sources_ledger.tsv"]), [])

    def test_tracked_paths_do_not_collide(self):
        r = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True, timeout=60)
        paths = [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0") if p]
        self.assertTrue(paths)
        self.assertEqual(case_collisions(paths), [])

    def test_rag_sources_have_distinct_names(self):
        rag = os.path.join(ROOT, "rag")
        self.assertTrue(os.path.isfile(os.path.join(rag, "sources_manifest.tsv")))
        self.assertTrue(os.path.isfile(os.path.join(rag, "sources_ledger.tsv")))
        names = set(os.listdir(rag))
        self.assertNotIn("sources.tsv", names)
        self.assertNotIn("SOURCES.tsv", names)

    def test_public_build_script_has_the_gate(self):
        with open(os.path.join(ROOT, "tools", "build_public_copy.sh"), encoding="utf-8") as fh:
            s = fh.read()
        self.assertIn("tr '[:upper:]' '[:lower:]' | sort | uniq -d", s)
        self.assertIn("refuse: tracked paths collide when case is ignored", s)


if __name__ == "__main__":
    unittest.main()
