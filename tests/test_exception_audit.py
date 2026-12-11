"""N2 / AUTOPLAN P4: static exception audit. Parser, macro/list expansion, field control, and the status rule:
static analysis never yields VERIFIED; only the evidence registry does, and only for a matching branch."""
import csv
import os
import tempfile
import unittest

from sentinelai import exception_audit as X
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy

MEMFD = """
- list: known_memfd_execution_binaries
  items: [runc]
- macro: spawned_process
  condition: (evt.type in (execve, execveat) and evt.dir=<)
- macro: known_memfd_execution_processes
  condition: >
    (proc.name in (known_memfd_execution_binaries))
    or (proc.pname in (known_memfd_execution_binaries))
    or (proc.exepath = "memfd:runc_cloned:/proc/self/exe")
    or (proc.exe = "memfd:runc_cloned:/proc/self/exe")
- rule: Fileless execution via memfd_create
  desc: x
  condition: spawned_process and proc.is_exe_from_memfd=true and not known_memfd_execution_processes
  output: x
  priority: CRITICAL
"""
EXTRA = """
- list: known_memfd_execution_binaries
  items: [my_tool]
  override:
    items: append
- macro: guard
  condition: container.id = host
- rule: Other
  desc: x
  condition: evt.type = open and not guard and not (proc.name = a and not proc.exe = b)
  output: x
  priority: INFO
  exceptions:
    - name: trusted
      fields: [proc.name, fd.directory]
      comps: [=, startswith]
      values:
        - [backup, /var/backups]
"""
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PINNED = os.path.join(HERE, "rag", "raw", "rules_falco_rules")


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name

    def write(self, name, text):
        p = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def evidence(self, rows, files=("ev/proof.txt",)):
        for f in files:
            self.write(f, "x")
        p = os.path.join(self.tmp, "evidence.csv")
        with open(p, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["macro", "branch", "field", "status", "evidence_ref", "note"])
            w.writerows(rows)
        return X.load_evidence(p, lab_root=self.tmp)

    def rs(self, *texts):
        return X.load_rules([self.write(f"r{i}.yaml", t) for i, t in enumerate(texts)])


class TestParser(Base):
    def test_precedence_and_not(self):
        self.assertEqual(X.parse_condition("a and b or not c"),
                         ("or", [("and", [("ref", "a"), ("ref", "b")]), ("not", ("ref", "c"))]))

    def test_comparison_forms(self):
        ast = X.parse_condition('proc.name in (a, "b c") and fd.name startswith /tmp and x.y exists '
                                'and proc.name=bash and proc.pname = val(proc.name)')
        cmps = ast[1]
        self.assertEqual(cmps[0], ("cmp", "proc.name", "in", ["a", ("lit", "b c")]))
        self.assertEqual(cmps[1], ("cmp", "fd.name", "startswith", ["/tmp"]))
        self.assertEqual(cmps[2], ("cmp", "x.y", "exists", []))
        self.assertEqual(cmps[3], ("cmp", "proc.name", "=", ["bash"]))
        self.assertEqual(cmps[4][3], ["val(proc.name)"])

    def test_parse_errors(self):
        for bad in ("a and", "(a or b", "proc.name in (a,", "proc.name = )", "a b"):
            with self.assertRaises(X.ParseError, msg=bad):
                X.parse_condition(bad)


class TestRules(Base):
    def test_load_append_override_and_lists(self):
        rs = self.rs(MEMFD, EXTRA)
        self.assertEqual(rs["lists"]["known_memfd_execution_binaries"]["items"], ["runc", "my_tool"])
        self.assertEqual(X.resolve_values(["known_memfd_execution_binaries", ("lit", "z")], rs["lists"]),
                         ["runc", "my_tool", "z"])
        self.assertEqual(X.resolve_values(["l1"], {"l1": {"items": ["l2"]}, "l2": {"items": ["l1", "v"]}}), ["l1", "v"])

    def test_memfd_macro_branches(self):
        rs = self.rs(MEMFD)
        sup = X.suppressions(rs["rules"]["Fileless execution via memfd_create"], rs)
        self.assertEqual([s["name"] for s in sup], ["known_memfd_execution_processes"])
        br = sup[0]["branches"]
        self.assertEqual([b[0][1] for b in br], ["proc.name", "proc.pname", "proc.exepath", "proc.exe"])
        a = [X.assess_branch(b, rs, {}) for b in br]
        self.assertTrue(all(x["static"] == "POTENTIAL_BYPASS (INFERRED)" for x in a))
        self.assertEqual(a[0]["comparisons"][0]["values"], ["runc"])

    def test_not_settable_unknown_and_nested_not(self):
        rs = self.rs(MEMFD, EXTRA)
        sup = {s["name"]: s for s in X.suppressions(rs["rules"]["Other"], rs)}
        self.assertEqual(X.assess_branch(sup["guard"]["branches"][0], rs, {})["static"], "NO_SETTABLE_PATH (INFERRED)")
        inline = X.assess_branch(sup["(inline expression)"]["branches"][0], rs, {})
        self.assertEqual(inline["static"], "NO_SETTABLE_PATH (INFERRED)")      # contains a nested `not`
        self.assertEqual(X.field_control("weird.field")[0], "UNKNOWN")
        self.assertEqual(X.field_control("proc.aname[2]")[0], X.SETTABLE)

    def test_structured_exceptions(self):
        rs = self.rs(MEMFD, EXTRA)
        sup = [s for s in X.suppressions(rs["rules"]["Other"], rs) if s["kind"] == "structured_exception"][0]
        self.assertEqual(sup["branches"], [[("cmp", "proc.name", "=", ["backup"]),
                                            ("cmp", "fd.directory", "startswith", ["/var/backups"])]])
        self.assertEqual(X.assess_branch(sup["branches"][0], rs, {})["static"], "POTENTIAL_BYPASS (INFERRED)")

    def test_macro_cycle_is_an_error(self):
        rs = self.rs("- macro: a\n  condition: b\n- macro: b\n  condition: a\n"
                     "- rule: R\n  desc: x\n  condition: evt.type = open and not a\n  output: x\n  priority: INFO\n")
        res = X.audit(rs, {}, [])
        self.assertEqual(len(res["parse_errors"]), 1)
        self.assertIn("cycle", res["parse_errors"][0]["error"])


class TestStatusDiscipline(Base):
    def test_static_alone_never_verified(self):
        res = X.audit(self.rs(MEMFD, EXTRA), {}, [])
        self.assertEqual(res["n_verified"], 0)
        self.assertTrue(all(r["status"] == "NOT_TESTED" for r in res["branches"]))
        self.assertFalse(any("VERIFIED" in r["static"] for r in res["branches"]))

    def test_evidence_sets_rc4_statuses(self):
        ev = self.evidence([
            ["known_memfd_execution_processes", 1, "proc.name", "VERIFIED_NON_MATCH", "ev/proof.txt:1", ""],
            ["known_memfd_execution_processes", 2, "proc.pname", "INCONCLUSIVE", "ev/proof.txt:2", ""],
            ["known_memfd_execution_processes", 3, "proc.exepath", "VERIFIED_BYPASS", "ev/proof.txt:3", ""],
            ["known_memfd_execution_processes", 4, "proc.exe", "VERIFIED_BYPASS", "ev/proof.txt:4", ""]])
        res = X.audit(self.rs(MEMFD), {}, ev)
        st = {r["branch"]: r["status"] for r in res["branches"] if r["suppression"] == "known_memfd_execution_processes"}
        self.assertEqual(st, {1: "VERIFIED_NON_MATCH", 2: "INCONCLUSIVE", 3: "VERIFIED_BYPASS", 4: "VERIFIED_BYPASS"})
        self.assertEqual(res["n_verified"], 3)
        md = X.render(res, "known_memfd_execution_processes")
        self.assertIn("| B4 | `proc.exe` |", md)
        self.assertIn("Static verdicts are INFERRED", md)

    def test_evidence_validation_fails_closed(self):
        ok = ["known_memfd_execution_processes", 1, "proc.name", "VERIFIED_NON_MATCH", "ev/proof.txt", ""]
        for bad in ([*ok[:3], "VERIFIED", *ok[4:]], [*ok[:4], "", ""], [*ok[:4], "ev/missing.txt", ""]):
            with self.assertRaises(ValueError, msg=bad):
                self.evidence([bad])
        with self.assertRaises(ValueError):          # evidence names a field the parsed branch does not have
            X.audit(self.rs(MEMFD), {}, self.evidence([[*ok[:2], "proc.exe", *ok[3:]]]))
        with self.assertRaises(ValueError):          # evidence for a branch that does not exist
            X.audit(self.rs(MEMFD), {}, self.evidence([[ok[0], 9, *ok[2:]]]))

    def test_field_docs_loader(self):
        p = self.write("fields.md", "| Name | Type | Description |\n`proc.exe` | CHARBUF | argv[0] text\n"
                                     "`proc.exe` | CHARBUF | duplicate ignored\n")
        self.assertEqual(X.load_field_docs(p), {"proc.exe": "argv[0] text"})
        self.assertEqual(X.load_field_docs(os.path.join(self.tmp, "nope")), {})

    @unittest.skipUnless(os.path.exists(PINNED), "pinned Falco rules not fetched (rag_fetch)")
    @requires("lab_rc4_evidence")
    def test_pinned_rules_reproduce_rc4_status(self):
        res = X.audit(X.load_rules([PINNED]), X.load_field_docs(), X.load_evidence())
        st = {r["branch"]: r["status"] for r in res["branches"] if r["suppression"] == "known_memfd_execution_processes"}
        self.assertEqual(st, {1: "VERIFIED_NON_MATCH", 2: "INCONCLUSIVE", 3: "VERIFIED_BYPASS", 4: "VERIFIED_BYPASS"})
        self.assertEqual(res["parse_errors"], [])


if __name__ == "__main__":
    unittest.main()
