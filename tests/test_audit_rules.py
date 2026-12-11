"""D-073 security + correctness tests for `python -m sentinelai audit-rules` (untrusted Falco rule directories)."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from sentinelai import audit_rules as AR
from sentinelai import exception_audit as XA
from sentinelai import falco_lint as FL
from sentinelai import rule_input as RI
from sentinelai.__main__ import main as cli
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOOD = """- macro: spawned_process
  condition: evt.type in (execve, execveat)
- list: ok_bins
  items: [runc, "secret-allow-value"]
- rule: Shell in container
  desc: d
  condition: spawned_process and proc.name = bash and not proc.name in (ok_bins)
  output: "shell %proc.name"
  priority: WARNING
  tags: [T1059]
"""


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name
        self.inp = os.path.join(t.name, "in")
        self.out = os.path.join(t.name, "out")
        os.makedirs(self.inp)

    def put(self, rel, text, mode="w"):
        p = os.path.join(self.inp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, mode) as fh:
            fh.write(text)
        return p

    def cli(self, *extra):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            rc = cli(["audit-rules", "--input", self.inp, "--out", self.out, *extra])
        return rc, out.getvalue(), err.getvalue()


class TestInputSafety(Base):
    def test_good_input_runs_and_stdout_has_no_rule_text(self):
        self.put("01.yaml", GOOD)
        rc, out, _ = self.cli()
        self.assertEqual(rc, 0)
        self.assertIn("input unchanged", out)
        for leak in ("secret-allow-value", "evt.type", "proc.name", "bash"):
            self.assertNotIn(leak, out)
        self.assertEqual(oct(os.stat(os.path.join(self.out, "report.json")).st_mode & 0o777), "0o600")

    def test_missing_field_docs_are_reported_not_silent(self):
        from unittest import mock
        self.put("01.yaml", GOOD)
        with mock.patch.object(XA, "load_field_docs", lambda *a: {}):
            res = AR.run(self.inp, self.out)
        self.assertEqual(res["field_docs"]["available"], False)
        self.assertIn("NOT AVAILABLE", open(os.path.join(self.out, "report.md")).read())

    def test_alias_bomb_rejected(self):
        bomb = 'a: &a ["x","x","x","x","x","x","x","x","x"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: [*b,*b,*b,*b,*b,*b,*b,*b,*b]\n'
        self.put("01.yaml", bomb)
        rc, out, _ = self.cli()
        self.assertEqual(rc, 1)
        with open(os.path.join(self.out, "report.json")) as fh:
            self.assertIn("anchors", json.load(fh)["rejected_files"][0]["error"])

    def test_alias_and_depth_rejected_by_loader(self):
        with self.assertRaises(RI.YamlRejected):
            RI.load_yaml(b"- &x a\n- *x\n")
        with self.assertRaises(RI.YamlRejected):
            RI.load_yaml(("[" * 40 + "]" * 40).encode())
        self.assertEqual(RI.load_yaml(b"- comps: [=, in]\n"), [{"comps": ["=", "in"]}])   # Falco bare `=`

    def test_python_object_tags_never_constructed(self):
        with self.assertRaises(RI.YamlRejected):
            RI.load_yaml(b"- !!python/object/apply:os.system ['true']\n")

    def test_size_and_count_limits(self):
        self.put("big.yaml", "x" * 300)
        with self.assertRaises(RI.InputError):
            RI.discover(self.inp, RI.Limits(max_file_bytes=100))
        self.put("b.yaml", "- list: a\n  items: []\n")
        with self.assertRaises(RI.InputError):
            RI.discover(self.inp, RI.Limits(max_files=1))
        with self.assertRaises(RI.InputError):
            RI.discover(self.inp, RI.Limits(max_total_bytes=200))

    def test_symlinks_refused(self):
        outside = os.path.join(self.tmp, "outside.yaml")
        with open(outside, "w") as fh:
            fh.write(GOOD)
        os.symlink(outside, os.path.join(self.inp, "link.yaml"))
        rc, _, err = self.cli()
        self.assertEqual(rc, 2)
        self.assertIn("symlink", err)

    def test_symlinked_dir_and_root_refused(self):
        os.makedirs(os.path.join(self.tmp, "d"))
        os.symlink(os.path.join(self.tmp, "d"), os.path.join(self.inp, "sub"))
        with self.assertRaises(RI.InputError):
            RI.discover(self.inp)
        os.symlink(self.inp, os.path.join(self.tmp, "rootlink"))
        with self.assertRaises(RI.InputError):
            RI.discover(os.path.join(self.tmp, "rootlink"))

    def test_fifo_refused(self):
        os.mkfifo(os.path.join(self.inp, "pipe.yaml"))
        with self.assertRaises(RI.InputError):
            RI.discover(self.inp)

    def test_out_inside_input_refused(self):
        self.put("01.yaml", GOOD)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli(["audit-rules", "--input", self.inp, "--out", os.path.join(self.inp, "rep")])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(os.path.join(self.inp, "rep")))

    def test_input_never_modified_and_change_detected(self):
        self.put("01.yaml", GOOD)
        self.put("notes.txt", "ignored")
        files, ignored = RI.discover(self.inp)
        self.assertEqual((files, ignored), (["01.yaml"], ["notes.txt"]))
        before = RI.snapshot(self.inp, files + ignored)
        AR.run(self.inp, self.out)
        self.assertEqual(before, RI.snapshot(self.inp, files + ignored))
        self.put("01.yaml", GOOD + "\n")
        with self.assertRaises(RI.InputError):
            RI.check_unchanged(before, RI.snapshot(self.inp, files + ignored))

    def test_non_utf8_and_syntax_error_reported_per_file(self):
        self.put("01.yaml", GOOD)
        self.put("02.yaml", "\xff\xfe".encode("latin-1").decode("latin-1"), "w")
        with open(os.path.join(self.inp, "03.yaml"), "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        self.put("04.yaml", "- rule: [unclosed\n")
        res = AR.run(self.inp, self.out)
        self.assertEqual({r["source"] for r in res["rejected_files"]}, {"03.yaml", "04.yaml"})


class TestParserLimits(Base):
    def test_deep_parentheses_and_long_conditions_do_not_crash(self):
        with self.assertRaises(XA.ParseError):
            XA.parse_condition("(" * 5000 + "a" + ")" * 5000)
        with self.assertRaises(XA.ParseError):
            XA.parse_condition("not " * 200 + "a")
        with self.assertRaises(XA.ParseError):
            XA.parse_condition("a and " * 4000 + "b")
        with self.assertRaises(XA.ParseError):
            XA.parse_condition(["not", "a", "string"])

    def test_deep_macro_chain_is_a_parse_error_not_a_crash(self):
        chain = "".join(f"- macro: m{i}\n  condition: m{i + 1}\n" for i in range(60)) + "- macro: m60\n  condition: x = 1\n"
        rule = "- rule: r\n  desc: d\n  condition: a = 1 and not m0\n  output: o\n  priority: INFO\n"
        self.put("01.yaml", chain + rule)
        res = AR.run(self.inp, self.out)
        self.assertEqual(len(res["layer2"]["parse_errors"]), 1)
        self.assertNotIn("m0", res["layer2"]["parse_errors"][0]["error"])

    def test_malformed_items_do_not_crash(self):
        self.put("01.yaml", "- rule: [1, 2]\n- macro: m\n  rule: r\n- rule: r2\n  condition: a = 1\n  exceptions: 5\n"
                            "  tags: x\n- list: l\n  items: notalist\n- 42\n- required_engine_version: 0.31.0\n")
        res = AR.run(self.inp, self.out)
        self.assertEqual(len(res["load_errors"]), 2)
        codes = {f["code"] for f in res["layer1"]["findings"]}
        self.assertIn("E_ITEM", codes)
        self.assertNotIn("W_UNKNOWN_ITEM", codes)


class TestLint(unittest.TestCase):
    def lint(self, *texts, attack=None):
        return FL.lint([(f"{i:02d}.yaml", RI.load_yaml(t.encode())) for i, t in enumerate(texts)], attack)

    def codes(self, f):
        return sorted({x["code"] for x in f})

    def test_clean_file_has_no_errors(self):
        f = self.lint(GOOD, attack={"T1059": "x"})
        self.assertEqual([x for x in f if x["level"] != "INFO"], [])

    def test_required_keys_priority_and_alias(self):
        f = self.lint("- rule: a\n  condition: x = 1\n  priority: urgent\n"
                      "- rule: b\n  condition: x = 2\n  desc: d\n  output: o\n  priority: info\n")
        got = {(x["item"], x["code"]) for x in f}
        self.assertIn(("a", "E_MISSING_KEY"), got)
        self.assertIn(("a", "E_PRIORITY"), got)
        self.assertIn(("b", "I_PRIORITY_ALIAS"), got)

    def test_duplicates_redefinition_append(self):
        r = "- rule: a\n  condition: x = 1\n  desc: d\n  output: o\n  priority: NOTICE\n"
        f = self.lint(r + r, r, "- rule: z\n  append: true\n  condition: and y = 2\n")
        got = {x["code"] for x in f}
        self.assertTrue({"W_DUPLICATE", "I_REDEFINED", "E_APPEND_UNDEFINED"} <= got)

    def test_undefined_ref_parse_error_and_duplicate_condition(self):
        f = self.lint("- rule: a\n  condition: spawned_process and x = 1\n  desc: d\n  output: o\n  priority: ERROR\n"
                      "- rule: b\n  condition: spawned_process   and x = 1\n  desc: d\n  output: o\n  priority: ERROR\n"
                      "- rule: c\n  condition: (x = 1\n  desc: d\n  output: o\n  priority: ERROR\n")
        got = {(x["item"], x["code"]) for x in f}
        self.assertIn(("a", "W_UNDEFINED_REF"), got)
        self.assertIn(("a", "W_DUPLICATE_CONDITION"), got)
        self.assertIn(("c", "E_PARSE"), got)
        self.assertTrue(all("x = 1" not in x["detail"] for x in f))

    def test_attack_tags(self):
        f = self.lint("- rule: a\n  condition: x = 1\n  desc: d\n  output: o\n  priority: ERROR\n  tags: [T9999, mitre_x]\n",
                      attack={"T1059": "x"})
        self.assertIn("W_UNKNOWN_TECHNIQUE", self.codes(f))


class TestSubsumption(unittest.TestCase):
    """D-073 L1 overlap: rule A implies rule B (syntactic DNF inclusion after macro expansion)."""

    def lint(self, *rules, pre=""):
        r = lambda n, c: f"- rule: {n}\n  condition: {c}\n  desc: d\n  output: o\n  priority: ERROR\n"
        text = pre + "".join(r(n, c) for n, c in rules)
        return [(x["item"], x["detail"]) for x in FL.lint([("01.yaml", RI.load_yaml(text.encode()))])
                if x["code"] in ("W_SUBSUMED", "I_SUBSUMPTION_SKIPPED")]

    def test_macro_expanded_inclusion(self):
        got = self.lint(("narrow", "evt.type = execve and proc.name = bash and container"),
                        ("broad", "evt.type = execve and proc.name = bash"),
                        pre="- macro: container\n  condition: container.id != host\n")
        self.assertEqual(got, [("narrow", "every match also matches: broad")])

    def test_or_direction(self):
        got = self.lint(("either", "proc.name = a or proc.name = b"), ("only_a", "proc.name = a"))
        self.assertEqual(got, [("only_a", "every match also matches: either")])

    def test_identical_conditions_are_not_reported_as_subsumed(self):
        self.assertEqual(self.lint(("x", "proc.name = a"), ("y", "proc.name  =  a")), [])

    def test_disjoint_and_negation(self):
        self.assertEqual(self.lint(("a", "proc.name = a and not proc.pname = b"), ("b", "proc.name = a and proc.pname = b")), [])

    def test_too_large_is_skipped_not_wrong(self):
        big = " and ".join(f"(f{i} = 1 or f{i} = 2)" for i in range(8))          # 256 branches > cap
        got = self.lint(("big", big), ("small", "f0 = 1"))
        self.assertIn((None, "1 rule(s) too large or unparsable for subsumption"), got)
        self.assertFalse(any(i == "big" for i, _ in got if i))


@unittest.skipUnless(os.path.exists(os.path.join(ROOT, "rag", "raw", "rules_falco_rules")), "pinned rules not fetched")
class TestPinnedRegression(Base):
    @requires("lab_rc4_evidence")
    def test_memfd_branches_match_exception_audit(self):
        import shutil
        shutil.copy(os.path.join(ROOT, "rag", "raw", "rules_falco_rules"), os.path.join(self.inp, "01_falco_rules.yaml"))
        shutil.copy(os.path.join(ROOT, "rag", "raw", "lab_custom_rules_v1"), os.path.join(self.inp, "02_lab_v1.yaml"))
        res = AR.run(self.inp, self.out, evidence=XA.EVIDENCE)
        st = {r["branch"]: r["status"] for r in res["layer2"]["branches"]
              if r["suppression"] == "known_memfd_execution_processes"}
        self.assertEqual(st, {1: "VERIFIED_NON_MATCH", 2: "INCONCLUSIVE", 3: "VERIFIED_BYPASS", 4: "VERIFIED_BYPASS"})
        ref = XA.audit(XA.load_rules([os.path.join(ROOT, "rag", "raw", n) for n in ("rules_falco_rules", "lab_custom_rules_v1")]),
                       XA.load_field_docs(), XA.load_evidence())
        self.assertEqual((res["layer2"]["n_branches"], res["layer2"]["n_potential_bypass_inferred"]),
                         (ref["n_branches"], ref["n_potential_bypass_inferred"]))
        self.assertEqual(res["layer1"]["summary"]["by_level"]["ERROR"], 0)


if __name__ == "__main__":
    unittest.main()
