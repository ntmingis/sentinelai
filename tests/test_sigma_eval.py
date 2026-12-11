import json
import os
import tempfile
import unittest

try:
    import sigma  # noqa: F401
    HAVE_SIGMA = True
except ImportError:
    HAVE_SIGMA = False

RULE = """title: t {name}
id: 5b0d6f0e-2f5e-4c3a-9a51-6c1f6c8a0b{n:02d}
status: experimental
description: test
author: test
date: 2026-11-12
tags:
  - {tag}
logsource:
  product: linux
  service: auditd
detection:
  selection:
    {sel}
  condition: selection
level: high
"""

# minimal STIX bundle: enough for pySigma's tag validator (one tactic, one technique), offline
STIX = {"type": "bundle", "objects": [
    {"type": "x-mitre-tactic", "name": "Stealth", "x_mitre_shortname": "stealth",
     "external_references": [{"source_name": "mitre-attack", "external_id": "TA0005"}]},
    {"type": "attack-pattern", "name": "Reflective Code Loading",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1620"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}]}]}


@unittest.skipUnless(HAVE_SIGMA, "pySigma not installed")
class TestSigmaEval(unittest.TestCase):
    def setUp(self):
        from sentinelai import sigma_eval as se
        self.se = se
        self.d = tempfile.mkdtemp()
        self.attack = os.path.join(self.d, "attack.json")
        with open(self.attack, "w") as fh:
            json.dump(STIX, fh)
        se.use_pinned_attack(self.attack, os.path.join(self.d, "cache"))

    def rules(self, specs):
        rd = os.path.join(self.d, "rules")
        os.makedirs(rd, exist_ok=True)
        for i, (name, sel, tag) in enumerate(specs):
            with open(os.path.join(rd, name + ".yml"), "w") as fh:
                fh.write(RULE.format(name=name, n=i, sel=sel, tag=tag))
        return self.se.load_rules(rd)

    def db(self):
        rows = [{"event_id": "e1", "window_id": "w_pos1", "exe": "/memfd:x (deleted)", "cmdline": "x"},
                {"event_id": "e2", "window_id": "w_pos2", "exe": "/bin/sh", "cmdline": "curl u | /bin/bash -s"},
                {"event_id": "e3", "window_id": "w_neg", "exe": "/usr/bin/make", "cmdline": "make | tee log"}]
        return self.se.connect(rows)

    def test_sql_conversion_and_regexp(self):
        r = self.rules([("pipe", "cmdline|re: '\\|\\s*(?:/\\S*/)?(?:ba|da|z)?sh\\b'", "attack.t1620"),
                        ("memfd", "exe|startswith: ['memfd:', '/memfd:']", "attack.stealth")])
        hits = {n: {w for (w,) in self.db().execute(self.se.to_sql(c))} for n, c in r}
        self.assertEqual(hits, {"pipe": {"w_pos2"}, "memfd": {"w_pos1"}})  # 'make | tee' is not a shell
        self.assertIn("SELECT DISTINCT window_id FROM logs WHERE", self.se.to_sql(r[0][1]))
        self.assertTrue(self.se.to_spl(r[1][1]).strip())

    def test_posthoc_rules_never_loaded_for_dev_eval(self):
        rd = os.path.join(self.d, "rules")
        self.rules([("v1", "exe|startswith: 'memfd:'", "attack.t1620")])
        os.makedirs(os.path.join(rd, "posthoc"))
        with open(os.path.join(rd, "posthoc", "v2.yml"), "w") as fh:
            fh.write(RULE.format(name="v2", n=9, sel="syscall: memfd_create", tag="attack.t1620"))
        self.assertEqual([n for n, _ in self.se.load_rules(rd)], ["v1"])   # D-044: v2 is not run on dev

    def test_unknown_field_is_an_error_not_a_crash(self):
        import sqlite3
        r = self.rules([("typo", "image|startswith: 'memfd:'", "attack.t1620")])
        with self.assertRaises(sqlite3.OperationalError):
            list(self.db().execute(self.se.to_sql(r[0][1])))

    def test_lint_flags_unknown_attack_tag(self):
        r = self.rules([("ok", "exe|startswith: 'memfd:'", "attack.t1620"),
                        ("bad", "exe|startswith: 'memfd:'", "attack.defense-evasion")])
        issues = self.se.lint(r)
        self.assertTrue(any(i.startswith("bad:") and "ATTACK" in i for i in issues), issues)
        self.assertFalse(any(i.startswith("ok:") for i in issues), issues)

    def test_score_and_gate_fail_on_broken_rule(self):
        dev = {"w_pos1": {"y": "1"}, "w_pos2": {"y": "1"}, "w_neg": {"y": "0"}}
        fam = {"w_pos1": "memfd", "w_pos2": "download-pipe"}
        s = self.se.score(dev, fam, {"w_pos1", "w_neg"})
        self.assertEqual((s["recall_k"], s["fp_k"]), (1, 1))
        self.assertEqual(s["recall_by_family"], {"download-pipe": "0/1", "memfd": "1/1"})
        floors = os.path.join(self.d, "floors.json")
        with open(floors, "w") as fh:
            json.dump({"min_recall": {"memfd": 0.5}}, fh)
        ok = {"lint_issues": [], "rules": {"memfd": {"recall": 0.5}}}
        broken = {"lint_issues": [], "rules": {"memfd": {"recall": 0.0}}}   # e.g. field renamed -> no match
        self.assertEqual(self.se.gate(ok, floors), [])
        self.assertTrue(self.se.gate(broken, floors))
        self.assertTrue(self.se.gate({"lint_issues": [], "rules": {}}, floors))   # rule deleted
        self.assertTrue(self.se.gate({"lint_issues": ["x: bad tag"], "rules": {"memfd": {"recall": 1}}}, floors))


class TestRequireSummary(unittest.TestCase):
    """N0: sigma-ci must stop, write nothing, when analysis/summary.json is missing."""

    def test_missing_summary_stops_before_writing(self):
        from sentinelai import sigma_eval
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "sigma")
            rc = sigma_eval.main(["--rules", os.path.join(d, "no_rules"), "--out-root", d, "--out", out,
                                  "--require-summary"])
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
