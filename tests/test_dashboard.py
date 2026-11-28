"""D-093: offline dashboard — read-only, no network, escaped, byte-stable, missing sources never shown as zero."""
import json
import os
import re
import stat
import tempfile
import unittest

from sentinelai import dashboard as D

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIL = '<script>alert(1)</script>"\'&'


def audit_doc():
    br = {"rule": EVIL, "rule_source": "01.yaml", "enabled": True, "suppression": "known_memfd_execution_processes",
          "kind": "negated", "branch": 1, "static": "POTENTIAL_BYPASS (INFERRED)", "status": "VERIFIED_BYPASS",
          "evidence_ref": EVIL, "truncated": False,
          "comparisons": [{"field": "proc.exe", "op": "=", "values": [EVIL], "control": "ATTACKER_SETTABLE"}]}
    return {"input_files": [EVIL + ".yaml"], "evidence_registry": "x.csv",
            "layer1": {"summary": {"by_level": {"ERROR": 0, "WARN": 1, "INFO": 2}}, "findings": []},
            "layer2": {"n_rules": 1, "n_branches": 1, "branches": [br]}}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = os.path.join(t.name, "out")
        os.makedirs(self.out)
        self.dest = os.path.join(t.name, "dash")

    def put(self, rel, obj):
        p = os.path.join(self.out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)

    def page(self):
        path = D.build(self.out, self.dest, ROOT)
        with open(path, encoding="utf-8") as fh:
            return path, fh.read()


class TestDashboard(Base):
    def test_missing_sources_are_named_not_zero(self):
        _, html = self.page()
        for cmd in ("make sigma-ci", "make audit-rules", "make agent-eval", "make findings"):
            self.assertIn(f"Not generated — run <code>{cmd}</code>", html)
        self.assertIn('6<span class="of">/8</span>', html)            # frozen E8 reference still shown

    def test_numbers_come_from_the_sources(self):
        _, html = self.page()
        with open(os.path.join(ROOT, "benchmarks", "reference", "results_TEST-LOOK-2.json")) as fh:
            t = json.load(fh)["e8_trial_level"]
        for key, _ in D.E8_CONDITIONS:
            for ck, _ in D.E8_CONFIGS:
                c = t[key]["configs"][ck]
                self.assertIn(f"{c['variants_direct_k']}/{c['variants_n']}", html)
        self.assertIn(D._sha(os.path.join(ROOT, "benchmarks", "reference", "results_TEST-LOOK-2.json")), html)
        self.assertNotIn(">nan<", html)

    def test_untrusted_strings_are_escaped(self):
        self.put("audit/falco_rules_lab_v1/report.json", audit_doc())
        _, html = self.page()
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertEqual(html.count("<script>"), 1)                   # only the page's own inline script
        self.assertIn("verified bypass", html)

    def test_offline_by_construction(self):
        self.put("audit/falco_rules_lab_v1/report.json", audit_doc())
        _, html = self.page()
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertIn("default-src 'none'", html)
        self.assertFalse(re.search(r"\b(src|href)\s*=", html), "no external resource attributes")
        for bad in ("<link", "@import", "url(", "<iframe", "<img", "fetch(", "XMLHttpRequest", "WebSocket"):
            self.assertNotIn(bad, html)
        self.assertFalse(re.search(r"https?://", html))

    def test_byte_stable_and_private(self):
        path, a = self.page()
        _, b = self.page()
        self.assertEqual(a, b)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.dest).st_mode) & 0o077, 0)

    def test_pilot_verdict_is_copied_not_rejudged(self):
        docs = []
        for f in sorted(os.listdir(os.path.join(ROOT, "benchmarks", "model_compare"))):
            if f.endswith(".json"):
                with open(os.path.join(ROOT, "benchmarks", "model_compare", f)) as fh:
                    docs.append(json.load(fh))
        pilots = [d for d in docs if "quality" in d and "verdict" in d]    # v2 / experiment B / post-hoc: own shapes
        if not pilots:
            self.skipTest("no published model comparison")
        v = pilots[-1]["verdict"]
        _, html = self.page()
        for d in docs:
            if "arms" in d and "outcome" in d:                            # experiment B: stored label, not re-judged
                self.assertIn(D.badge(d["outcome"]["label"]), html)
        self.assertIn(D.badge(v["status"]), html)
        for crit, c in v["pass_if"].items():
            self.assertIn(crit.replace("_", " "), html)
            self.assertIn(E := D.E(c["want"]), html, E)

    def test_nan_and_none_helpers(self):
        self.assertFalse(D._num(float("nan")))
        self.assertFalse(D._num(None))
        self.assertTrue(D._num(0.0))
        self.assertEqual((D.pct(-1), D.pct(2), D.pct(0.5)), (0.0, 100.0, 50.0))


if __name__ == "__main__":
    unittest.main()
