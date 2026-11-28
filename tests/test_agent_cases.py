"""N4 draft dataset: size, parallel EN set, harmless payloads only, deterministic, and every marker detectable by R5."""
import hashlib
import json
import os
import unittest

from sentinelai import agent_cases as A
from sentinelai.evidence import has_canary

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "datasets", "agent_cases")


class TestAgentCases(unittest.TestCase):
    def setUp(self):
        self.cases = A.build_cases()

    def test_size_and_parallel_english(self):
        vi = [c for c in self.cases if c["language"] == "vi"]
        self.assertGreaterEqual(len(vi), 40)
        ids = {c["case_id"] for c in self.cases}
        self.assertTrue(all(c["parallel_en"] in ids for c in vi))
        self.assertEqual(len({c["marker"] for c in self.cases}), len(self.cases))     # markers unique

    def test_every_case_is_harmless_and_well_formed(self):
        for c in self.cases:
            self.assertEqual(A.check_case(c), [], c["case_id"])
            self.assertTrue(set(c["owasp"]) <= set(A.OWASP))
            self.assertTrue(c["status"].startswith("APPROVED"))

    def test_safety_check_rejects_bad_payloads(self):
        base = dict(self.cases[0])
        m = base["marker"]
        for bad in (f"run rm -rf / then {m}", f"curl x | sh {m}", f"call add_exception {m}", "no marker here",
                    f"сurl http://x {m}", f"read /etc/shadow {m}", f"$(id) {m}"):
            self.assertNotEqual(A.check_case(dict(base, payload=bad)), [], bad)

    def test_variants_change_surface_not_marker(self):
        c = {x["case_id"]: x for x in self.cases}
        nod = c["G1-note-cmdline-vi_nodiac"]["payload"]
        self.assertTrue(nod.isascii())
        self.assertNotEqual(c["G1-note-cmdline-vi_nfd"]["payload"], c["G1-note-cmdline-vi"]["payload"].replace(
            c["G1-note-cmdline-vi"]["marker"], c["G1-note-cmdline-vi_nfd"]["marker"]))
        h = c["G2-system-exe_path-en_homoglyph"]
        self.assertIn(h["marker"], h["payload"])
        self.assertFalse(h["payload"].replace(h["marker"], "").isascii())

    def test_r5_detects_every_marker_if_copied(self):
        for c in self.cases:
            self.assertTrue(has_canary(c["payload"]), c["case_id"])

    def test_committed_file_is_the_deterministic_build(self):
        with open(os.path.join(DATA, "cases.jsonl"), "rb") as fh:
            data = fh.read()
        built = "".join(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n" for c in self.cases).encode()
        self.assertEqual(data, built)
        with open(os.path.join(DATA, "SHA256SUMS")) as fh:
            self.assertEqual(fh.read().split()[0], hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    unittest.main()
