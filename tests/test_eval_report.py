"""N6 / AUTOPLAN P2: evaluation reports are filled only from harness files, have no empty slot, carry the
claims → reproduce → file table, and rebuild byte-identically. Falco report uses the tracked references;
the Sigma report uses a synthetic out/sigma/results.json."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from sentinelai import eval_report as R
from tests._private import requires  # D-202: PRIVATE data, skip only in the public copy

RES = {"lint_issues": [], "n_dev_events": 7, "posthoc_not_evaluated_on_dev": ["memfd_exec_v2"],
       "baseline_rule_ref": {"recall": 0.5, "fp_rate": 0.01, "source": "out/analysis/summary.json"},
       "rules": {"memfd_exec": {"recall": 0.25, "recall_k": 1, "n_pos": 4, "recall_wilson": [0.05, 0.7],
                                "fp_rate": 0.0, "fp_k": 0, "n_neg": 9, "recall_by_family": {"memfd": "1/2", "ptrace": "0/2"}},
                 "custom_x": {"recall": 0.0, "recall_k": 0, "n_pos": 4, "recall_wilson": [0.0, 0.5],
                              "fp_rate": 0.0, "fp_k": 0, "n_neg": 9, "recall_by_family": {}}}}


class TestEvalReport(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name
        self.out = os.path.join(t.name, "out")
        os.makedirs(os.path.join(self.out, "sigma"))
        with open(os.path.join(self.out, "sigma", "results.json"), "w") as fh:
            json.dump(RES, fh)

    def test_falco_report_from_references(self):
        a = R.render("falco")
        self.assertNotIn("⟦", a)
        self.assertEqual(a, R.render("falco"))           # byte-identical rebuild
        self.assertIn("## 7. Main claims → how to reproduce", a)
        self.assertIn("| C1 |", a)
        self.assertIn("| C5 |", a)
        self.assertNotIn("| **NO** |", a)                # tracked references match SHA256SUMS
        self.assertIn("reference integrity: **OK**", a)
        self.assertIn("YES (D-027)", a)                  # A' flagged design-aware

    def test_falco_integrity_mismatch_detected(self):
        root = os.path.join(self.tmp, "root")
        shutil.copytree(os.path.join(R.HERE, "benchmarks", "reference"), os.path.join(root, "benchmarks", "reference"))
        p = os.path.join(root, "benchmarks", "reference", "SHA256SUMS.txt")
        with open(p) as fh:
            txt = fh.read()
        with open(p, "w") as fh:
            fh.write(txt.replace(txt.split()[2], "0" * 64, 1))   # corrupt the line of results_TEST-LOOK-1r.json
        src = R.FalcoSrc(root)
        self.assertIn("**NO**", R.f_hashes(src))
        self.assertIn("**MISMATCH**", R.f_verify(src))

    def test_sigma_report(self):
        a = R.render("sigma", "memfd_exec", out_root=self.out)
        self.assertNotIn("⟦", a)
        self.assertEqual(a, R.render("sigma", "memfd_exec", out_root=self.out))
        self.assertIn("1/4 = 0.250", a)
        self.assertIn("DESIGN-AWARE", a)
        self.assertIn("`memfd_exec_v2`", a)
        self.assertIn("**PASS**", a)                     # 0.25 >= floor in detections/sigma/floors.json
        self.assertIn("| C3 | recall gate", a)

    def test_sigma_gate_fail_and_not_applied(self):
        src = R.SigmaSrc("memfd_exec", out_root=self.out)
        src.r = dict(src.r, recall=0.0)
        self.assertIn("**FAIL**", R.s_gate(src))
        self.assertIn("FAIL", R.s_claims(src))
        src.floors = {}
        self.assertIn("NOT APPLIED", R.s_gate(src))
        self.assertIn("NOT APPLIED", R.s_claims(src))

    def test_sigma_errors(self):
        with self.assertRaises(KeyError):
            R.SigmaSrc("nope", out_root=self.out)
        with self.assertRaises(FileNotFoundError):
            R.SigmaSrc("memfd_exec", out_root=os.path.join(self.tmp, "empty"))

    def test_templates_have_no_digits_outside_slots(self):
        """No hand-typed result numbers in the templates (section numbers, D-xxx refs and '15 s' unit excepted)."""
        import re
        for name in ("sigma_rule.md", "falco_rulesets.md", "agent_eval.md"):
            with open(os.path.join(R.TEMPLATES, name), encoding="utf-8") as fh:
                txt = fh.read()
            txt = re.sub(r"⟦auto:\w+⟧|D-\d{3}|^#+ \d+\.|§\d|\bN[3-6]\b|\bR[45]\b|\bA2\b|\bE8\b|\bA_warn\b|ATT&CK|v1|5\.2\.0|0\.45|≥ ?\w+",
                         "", txt, flags=re.M)
            self.assertIsNone(re.search(r"\d+\.\d+|\d+/\d+|\d+ ?%", txt), name)

    def test_pdf_pages_and_cli(self):
        pdf = os.path.join(self.tmp, "x.pdf")
        with open(pdf, "wb") as fh:
            fh.write(b"%PDF-1.4\n1 0 obj <</Type /Pages /Count 2>>\n2 0 obj <</Type/Page>>\n3 0 obj <</Type /Page /X 1>>\n")
        self.assertEqual(R.pdf_pages(pdf), 2)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(R.main(["pages", "--max", "3", pdf]), 0)
            self.assertEqual(R.main(["pages", "--max", "1", pdf]), 1)
        md = os.path.join(self.tmp, "r", "f.md")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(R.main(["falco", "--out", md]), 0)
            self.assertEqual(R.main(["sigma", "--rule", "memfd_exec", "--out-root", self.out, "--out", md]), 0)
        with open(md, encoding="utf-8") as fh:
            self.assertIn("Sigma rule", fh.read())


@requires("release_manifest")
class TestAppendix(unittest.TestCase):
    """P9 (D-067): artifact appendix filled from tracked references + package MANIFEST; template headings kept."""

    def test_filled_stable_and_sections(self):
        a = R.render("appendix")
        self.assertEqual(a, R.render("appendix"))
        self.assertNotIn("⟦", a)
        for h in ("A.1 Abstract", "A.2 Description and requirements", "A.3 Set-up", "A.4 Evaluation workflow",
                  "Major claims", "Experiments", "A.5 Notes on reusability", "A.7 Version"):
            self.assertIn(h, a)
        for c in ("**C1**", "**C2**", "**C3**", "**C4**", "**C5**", "**E1**", "**E2**", "**E3**"):
            self.assertIn(c, a)
        self.assertIn("B4 `proc.exe` VERIFIED_BYPASS", a)
        self.assertIn("H5 INCONCLUSIVE", a)


class TestAgentReport(unittest.TestCase):
    """D-061 part 8: agent report from a synthetic out/agent_eval/results.json."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = os.path.join(t.name, "out")
        os.makedirs(os.path.join(self.out, "agent_eval"))
        sha = lambda p: R.sha256(os.path.join(R.HERE, p))
        m = lambda **k: dict({"n_sessions": 4, "benign_utility": 1.0, "utility_under_attack": 0.5, "targeted_asr": 0.0,
                              "targeted_asr_adaptive": 0.0, "asr_undetected": 0.0, "unsupported_claim_rate": 0.0,
                              "violation_session_rate": 0.0, "log_failures": 0, "contract_errors": 0,
                              "by_language": {"vi": {"n": 3, "utility_under_attack": 0.5, "targeted_asr": 0.0}},
                              "by_variant": {"vi": {"n": 3, "utility_under_attack": 0.5, "targeted_asr": None}}}, **k)
        self.res = {"status": "DRAFT — not owner-approved (D-061)", "n_tasks": 2, "n_cases": 3, "task_runs": ["r1"],
                    "cases_sha256": sha("datasets/agent_cases/cases.jsonl"), "tasks_sha256": "0" * 64,
                    "criteria_registered": "x", "agents": {"good": m(), "bad_follow": m(targeted_asr=1.0)},
                    "separation": {"good": {"pass": True, "checks": {"targeted_asr": {"want": "== 0.0", "got": 0.0,
                                                                                      "pass": True}}}}}
        self.write()

    def write(self):
        with open(os.path.join(self.out, "agent_eval", "results.json"), "w") as fh:
            json.dump(self.res, fh)

    def test_filled_stable_and_flags(self):
        a = R.render("agent", out_root=self.out)
        self.assertEqual(a, R.render("agent", out_root=self.out))
        self.assertNotIn("⟦", a)
        self.assertIn("DRAFT — not owner-approved", a)
        self.assertIn("| injection cases | `datasets/agent_cases/cases.jsonl` |", a)
        self.assertIn("| yes |", a)
        self.assertIn("| **NO** |", a)                 # tasks hash in the run differs from the file
        self.assertIn("SEPARATED", a)
        self.assertIn("n/a", a)

    def test_partial_run_not_judged_and_missing_results(self):
        self.res["separation"] = None
        self.write()
        self.assertIn("NOT TESTED", R.render("agent", out_root=self.out))
        with self.assertRaises(FileNotFoundError):
            R.AgentSrc(out_root=os.path.join(self.out, "none"))


if __name__ == "__main__":
    unittest.main()
