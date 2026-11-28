"""M4: SBOM licence rule + data-card slot contract (offline, synthetic inputs)."""
import csv
import json
import os
import tempfile
import unittest
from email.message import Message

from sentinelai import datacard, sbom


def meta(**kw):
    m = Message()
    for k, v in kw.items():
        if isinstance(v, list):
            for x in v:
                m[k.replace("_", "-")] = x
        else:
            m[k.replace("_", "-")] = v
    return m


class TestLicence(unittest.TestCase):
    def test_expression_wins(self):
        self.assertEqual(sbom.licence_of(meta(License_Expression="MIT", License="BSD"))[0], "MIT")

    def test_known_spdx_field(self):
        self.assertEqual(sbom.licence_of(meta(License="BSD-3-Clause"))[0], "BSD-3-Clause")

    def test_unambiguous_normalisation(self):
        self.assertEqual(sbom.licence_of(meta(License="new BSD"))[0], "BSD-3-Clause")

    def test_classifier_only_is_noassertion_never_guessed(self):
        lic, note = sbom.licence_of(meta(Classifier=["License :: OSI Approved :: BSD License"]))
        self.assertEqual(lic, "NOASSERTION")
        self.assertIn("BSD License", note)

    def test_full_licence_text_is_noassertion(self):
        self.assertEqual(sbom.licence_of(meta(License="Apache License\n   Version 2.0, January 2004"))[0], "NOASSERTION")

    def test_pin_parser_ignores_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# c\nnumpy==1.24.4\n\nfoo>=1\nPyYAML==6.0.3  # x\n")
        try:
            self.assertEqual(sbom.read_pins(fh.name), [("numpy", "1.24.4"), ("PyYAML", "6.0.3")])
        finally:
            os.unlink(fh.name)

    def test_build_is_deterministic_and_version_checked(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("numpy==1.24.4\n")
        try:
            a, _ = sbom.build(fh.name, "9.9", "2026-01-01T00:00:00Z")
            b, _ = sbom.build(fh.name, "9.9", "2026-01-01T00:00:00Z")
            self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
            self.assertEqual(a["spdxVersion"], "SPDX-2.3")
            with open(fh.name, "w") as g:
                g.write("numpy==0.0.1\n")
            with self.assertRaises(ValueError):
                sbom.build(fh.name, "9.9", "2026-01-01T00:00:00Z")
        finally:
            os.unlink(fh.name)


class TestDataCard(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        sp = os.path.join(self.d.name, "split")
        os.makedirs(sp)
        rows = [("w1", "r1", "train", "0", "benign", "", "e2_workload"),
                ("w2", "r2", "unused_positive", "1", "attack", "memfd;ptrace", ""),
                ("w3", "r3", "test", "0", "attack", "memfd", "")]
        with open(os.path.join(sp, "split.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["window_id", "run_id", "role", "dev", "label", "families", "negative_sources"])
            w.writerows(rows)
        with open(os.path.join(sp, "split_manifest.json"), "w") as fh:
            json.dump({"rules": {"test": "late"}, "run_roles": {"r1": "train", "r2": "val", "r3": "test"},
                       "feature_sets": {"pre_e4": ["a", "b"]}}, fh)
        self.src = datacard.Src(self.d.name)

    def tearDown(self):
        self.d.cleanup()

    def full_template(self):
        return "\n".join(f"⟦dc:{k}⟧" for k in datacard.GENERATORS)

    def test_fill_counts(self):
        out = datacard.fill(self.full_template(), self.src)
        self.assertIn("| memfd | 1 | 1 |", out)
        self.assertIn("| ptrace | 1 | 0 |", out)
        self.assertIn("total 3 runs", out)
        self.assertIn("`pre_e4` = 2", out)
        self.assertNotIn("⟦dc", out)

    def test_unknown_or_missing_slot_fails(self):
        with self.assertRaises(ValueError):
            datacard.fill(self.full_template() + "⟦dc:nope⟧", self.src)
        with self.assertRaises(ValueError):
            datacard.fill("⟦dc:families⟧", self.src)


if __name__ == "__main__":
    unittest.main()


class TestDataLicences(unittest.TestCase):
    """D-099: the data package carries the CC-BY-4.0 text and MITRE's ATT&CK terms verbatim."""

    def test_licences_copied_verbatim_and_mitre_line_exact(self):
        import hashlib
        import os
        import tempfile
        from sentinelai import release_pkg as RP
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            RP.add_licences(d, root)
            self.assertEqual(sha(os.path.join(d, "LICENSE-DATA")), sha(os.path.join(root, "LICENSE-DATA")))
            mitre = os.path.join(root, "release", "third_party_licenses", "mitre-cti_ATTACK-v20.1_LICENSE.txt")
            self.assertEqual(sha(os.path.join(d, "LICENSES", "ATTACK_MITRE_LICENSE.txt")), sha(mitre))
            notice = open(os.path.join(d, "NOTICE-DATA.md"), encoding="utf-8").read()
            line = next(ln for ln in open(mitre, encoding="utf-8") if "The MITRE Corporation. This work" in ln).strip()
            self.assertIn(line, notice)
        self.assertTrue(open(os.path.join(root, "LICENSE-DATA"), encoding="utf-8").read().startswith("Attribution 4.0 International"))
        self.assertIn("Apache License", open(os.path.join(root, "LICENSE"), encoding="utf-8").read(200))
