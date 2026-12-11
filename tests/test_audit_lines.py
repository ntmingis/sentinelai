"""D-106 (Part 11 gaps): rule lines (file:line) through L0 -> L1/L2 -> --explain, per-rule table, ATT&CK coverage,
output names report.{md,json}."""
import contextlib
import io
import json
import os
import stat
import unittest

from sentinelai import audit_rules as AR
from sentinelai import explain as EX
from sentinelai import falco_lint as FL
from sentinelai import rule_input as RI
from tests.test_audit_l3 import FIX, SIGMA
from tests.test_audit_rules import Base

RULES = """# file header
- list: ok_bins
  items: [runc]

# the macro below is the suppression
- macro: allowed
  condition: proc.name in (ok_bins)
- rule: Shell in container
  desc: d
  condition: evt.type = execve and proc.name = bash and not allowed
  output: "shell %proc.name"
  priority: WARNING
  tags: [T1059.004, container]
- rule: Broken priority
  desc: deliberately wrong
  condition: evt.type = execve and proc.name = zsh
  output: o
  priority: SEVERE
- rule: Shell in container
  append: true
  condition: and container.id != host
"""


class TestLoaderLines(unittest.TestCase):
    def test_spans_trim_trailing_comments_and_blanks(self):
        docs, sp = RI.load_yaml_with_lines(RULES.encode())
        self.assertEqual(sp, [(2, 3), (6, 7), (8, 13), (14, 18), (19, 21)])
        self.assertEqual(docs, RI.load_yaml(RULES.encode()))
        self.assertEqual(RI.load_yaml_with_lines(b"a: 1\n"), ({"a": 1}, None))         # not a list -> no spans

    def test_new_loader_keeps_l0_rejections(self):
        for bad in (b'- a: &x [1]\n- b: *x\n', b"- " + b"[" * 40 + b"]" * 40 + b"\n"):
            with self.assertRaises(RI.YamlRejected):
                RI.load_yaml_with_lines(bad)


class TestLintLines(unittest.TestCase):
    def test_inline_and_cross_file_findings_get_lines(self):
        docs, sp = RI.load_yaml_with_lines(RULES.encode())
        fs = FL.lint([("r.yaml", docs)], spans={"r.yaml": sp})
        pri = next(f for f in fs if f["code"] == "E_PRIORITY")
        self.assertEqual((pri["item"], pri["line"]), ("Broken priority", "r.yaml:14-18"))   # deliberately broken
        self.assertTrue(all("line" in f for f in fs))
        self.assertNotIn("line", FL.lint([("r.yaml", docs)])[0])                          # unchanged without spans


class TestAuditOutputs(Base):
    def run_audit(self, *extra):
        self.put("01_rules.yaml", RULES)
        self.put("10_memfd.yml", SIGMA)
        self.put("fixtures/10_memfd.json", json.dumps(FIX))
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            from sentinelai.__main__ import main as cli
            rc = cli(["audit-rules", "--input", self.inp, "--out", self.out, *extra])
        return rc, out.getvalue()

    def test_report_names_modes_and_no_rule_text_on_stdout(self):
        rc, out = self.run_audit("--explain")
        self.assertEqual(rc, 1)                                               # E_PRIORITY is an ERROR
        for f in ("report.md", "report.json", "explain.md", "explain.json"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.out, f)).st_mode), 0o600, f)
        self.assertFalse(os.path.exists(os.path.join(self.out, "audit_rules.json")))
        self.assertNotIn("proc.name", out)

    def test_l2_lines_definitions_and_quote(self):
        self.run_audit("--explain")
        res = json.load(open(os.path.join(self.out, "report.json")))
        b = next(b for b in res["layer2"]["branches"] if b["suppression"] == "allowed")
        self.assertEqual((b["line"], b["suppression_line"]), ("01_rules.yaml:8-13", "01_rules.yaml:6-7"))  # not the append
        exps = json.load(open(os.path.join(self.out, "explain.json")))
        self.assertEqual(EX.validate(res, exps), [])
        e = next(x for x in exps if x["ref"].startswith("L2:"))
        self.assertTrue(e["quote"].startswith("- rule: Shell in container"))
        self.assertIn("- macro: allowed", e["suppression_quote"])
        self.assertIn("Suppression macro at `01_rules.yaml:6-7`", open(os.path.join(self.out, "explain.md")).read())

    def test_rules_table_and_coverage(self):
        self.run_audit()
        res = json.load(open(os.path.join(self.out, "report.json")))
        rows = {r["rule"]: r for r in res["rules_table"]}
        self.assertEqual(len(rows), 3)                                        # 2 Falco rules + 1 Sigma
        self.assertEqual(rows["Broken priority"]["l1"]["ERROR"], 1)
        self.assertEqual(rows["Shell in container"]["techniques"], ["T1059.004"])
        self.assertNotIn("score", rows["Shell in container"])                # no composite score
        cov = {c["technique"]: c for c in res["attack_coverage"]}
        self.assertEqual(set(cov), {"T1059.004", "T1620"})
        self.assertIsNone(cov["T1620"]["name"])                               # no --attack bundle given
        md = open(os.path.join(self.out, "report.md")).read()
        self.assertIn("claim of intent, NOT measured detection", md)
        self.assertIn("`01_rules.yaml:14-18`", md)


    def test_multi_file_definition_in_force_is_the_later_one(self):
        self.put("01_rules.yaml", RULES)
        self.put("02_override.yaml", "- macro: allowed\n  condition: proc.name in (ok_bins, crun)\n")
        res = AR.run(self.inp, self.out)
        b = next(b for b in res["layer2"]["branches"] if b["suppression"] == "allowed")
        self.assertEqual(b["suppression_line"], "02_override.yaml:1-2")
        self.assertEqual(b["line"], "01_rules.yaml:8-13")


class TestQuote(unittest.TestCase):
    def test_cap_and_fence(self):
        text = "\n".join(f"line {i} ```" for i in range(1, 31))
        q = EX.quote("f.yaml:1-30", {"f.yaml": text})
        self.assertEqual(len(q.splitlines()), EX.MAX_QUOTE_LINES + 1)
        self.assertIn("(15 more lines)", q)
        fenced = EX._fenced(q)
        self.assertTrue(fenced[0].strip().startswith("````"))                 # fence longer than any ``` in the rule
        self.assertIsNone(EX.quote("f.yaml:x-y", {"f.yaml": text}))
        self.assertIsNone(EX.quote(None, {"f.yaml": text}))

    def test_explain_quotes_scale_linearly(self):
        import time
        n = 6000
        text = "".join(f"- rule: r{i}\n  desc: d\n" for i in range(n))
        res = {"layer1": {"findings": [{"level": "INFO", "code": "I_NO_TECHNIQUE", "source": "f.yaml", "item": f"r{i}",
                                         "detail": "", "line": f"f.yaml:{2 * i + 1}-{2 * i + 2}"} for i in range(n)]},
               "layer2": {"branches": []}}
        t = time.perf_counter()
        exps = EX.explain(res, {"f.yaml": text})
        self.assertLess(time.perf_counter() - t, 3.0)                       # was O(findings x file size)
        self.assertEqual(exps[-1]["quote"], f"- rule: r{n - 1}\n  desc: d")


if __name__ == "__main__":
    unittest.main()
