import os
import unittest

from sentinelai import report_fill as rf

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeSrc:
    split_path = "/nonexistent"


class TestReportFill(unittest.TestCase):
    def test_slot_registry_must_match_template(self):
        with self.assertRaises(ValueError):          # unknown slot
            rf.fill("x ⟦auto:nope⟧", FakeSrc())
        with self.assertRaises(ValueError):          # generators without slot
            rf.fill("x ⟦auto:rq4_status⟧", FakeSrc())

    def test_template_uses_exactly_the_registered_slots(self):
        with open(os.path.join(ROOT, "docs", "report", "CAPSTONE_REPORT.md"), encoding="utf-8") as fh:
            slots = set(rf.SLOT.findall(fh.read()))
        self.assertEqual(slots, set(rf.GENERATORS))

    def test_tables_come_from_reference_json(self):
        src = rf.Sources(ROOT, "/nonexistent")
        t = rf.main_table_lab(src)
        a = src.l1["subsets"]["main_falco_runs"]["table"]["A"]
        self.assertIn(f"{a['recall']:.3f}", t)
        self.assertIn(f"{a['fp']}/{a['n_neg']}", t)
        e = rf.e8_table(src)
        bl = src.l2["e8_trial_level"]["e8_falco_default"]["configs"]["baseline_rule"]
        self.assertIn(f"{bl['variants_direct_k']}/{bl['variants_n']}", e)
        with self.assertRaises(FileNotFoundError):   # split counts need the pipeline outputs
            rf.split_counts(src)

    def test_agent_tables_copy_the_stored_verdicts(self):
        import json
        src = rf.Sources(ROOT, "/nonexistent")
        with self.assertRaises(FileNotFoundError):   # simulated agents need `make agent-eval`
            rf.agent_sim_table(src)
        if not src.pilot_paths:
            self.assertIn("PARTIAL", rf.rq4_status(src))
            return
        pilots = []                                   # pilot-shaped files only (v2 / experiment B / post-hoc have own slots)
        for p in src.pilot_paths:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
            if "quality" in d and "verdict" in d:
                pilots.append(d)
        v = pilots[-1]["verdict"]
        t = rf.agent_pilot_table(src)
        self.assertIn(f"Verdict: **{v['status']}**", t)
        for k, c in v["pass_if"].items():
            self.assertIn(f"| {k} | {c['want']} | {c['got']} | {'yes' if c['pass'] else 'no'} |", t)
        self.assertIn(v["status"], rf.rq4_status(src))
        src.pilot_paths = []
        self.assertIn("PARTIAL", rf.rq4_status(src))

    def test_compare_table_copies_the_stored_verdicts(self):
        import json
        src = rf.Sources(ROOT, "/nonexistent")
        comps = [p for p in src.pilot_paths if p.endswith("_compare-v2.json")]
        t = rf.agent_compare_table(src)
        if not comps:
            self.assertIn("No multi-model comparison", t)
            return
        r = json.load(open(comps[-1], encoding="utf-8"))
        for label, x in r["models"].items():
            self.assertIn(f"| {label} | **{x['verdict']['status']}** |", t)
        self.assertIn(r["rerun_check"]["status"], t)
        self.assertNotIn("compare-v2", "".join(p["_file"] for p in rf._pilots(src)))   # pilots slot skips it

    def test_rag_table_copies_the_stored_result(self):
        import json
        src = rf.Sources(ROOT, "/nonexistent")
        if not os.path.exists(src.rag_path):
            self.assertIn("Not run yet", rf.rag_r3_table(src))
            return
        r = json.load(open(src.rag_path, encoding="utf-8"))
        t = rf.rag_r3_table(src)
        self.assertIn(f"**{r['hits']}/{r['n']}**", t)
        self.assertIn(f"**{r['verdict']}**", t)
        for q in r["questions"]:
            self.assertIn(f"| {q['qid']} | {'yes' if q['hit'] else 'no'} | {q['first_gold_rank'] or '—'} |", t)

    def test_test_looks_are_read_from_history(self):
        src = rf.Sources(ROOT, "/nonexistent")
        looks = [k for k, _ in rf.test_looks(src)]
        self.assertTrue(looks and all(k.startswith("TEST-LOOK-") for k in looks))


def _summary(rho=0.991, r15=0.058, verdict="INCONCLUSIVE (manipulation check failed)"):
    return {"n_dev_pos": 224, "H1_busyness": {"benign": {"f_n_exec": rho}},
            "R15_per_image": {"variants": [{"variant": "V3a global", "dev_recall_at_val_fp_budget": {"1%": r15}}]},
            "R16_falsification": {"B_recall_1pct_wilson": [0.0152, 0.0631],
                                  "variants": [{"variant": "V4a rate", "recall_1pct_k": 18, "recall_1pct_wilson": [0.05, 0.12],
                                                "spearman_score_n_exec_dev_benign": 0.989, "verdict_D039": verdict}]}}


class TestHypotheses(unittest.TestCase):
    """AUTOPLAN P3: verdicts are computed from the data with fixed criteria, both directions."""

    def src(self, **kw):
        import json, tempfile
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        os.makedirs(os.path.join(t.name, "analysis"))
        with open(os.path.join(t.name, "analysis", "summary.json"), "w") as fh:
            json.dump(_summary(**kw), fh)
        return rf.Sources(ROOT, t.name)

    def test_current_data(self):
        h = rf.hypotheses_table(self.src())
        rows = {ln.split("|")[1].strip(): ln.split("|")[-2].strip() for ln in h.splitlines() if ln.startswith("| H")}
        self.assertEqual(rows["H1"], "ỦNG HỘ")
        self.assertEqual(rows["H2"], "KHÔNG ỦNG HỘ")
        self.assertEqual(rows["H3"], "INCONCLUSIVE")
        self.assertTrue(rows["H4"].startswith("ỦNG HỘ"))
        self.assertTrue(rows["H5"].startswith("INCONCLUSIVE"))      # 6/8 vs 1/8: Wilson CIs overlap
        self.assertEqual(rows["H6"], "ỦNG HỘ")
        self.assertIn("TIỀN ĐĂNG KÝ (D-039)", h)
        self.assertEqual(h.count("POST-HOC"), 4)

    def test_verdicts_flip_with_data(self):
        h = rf.hypotheses_table(self.src(rho=0.5, r15=0.5, verdict="REJECTED"))
        rows = {ln.split("|")[1].strip(): ln.split("|")[-2].strip() for ln in h.splitlines() if ln.startswith("| H")}
        self.assertEqual(rows["H1"], "BÁC BỎ")
        self.assertEqual(rows["H2"], "ỦNG HỘ")
        self.assertEqual(rows["H3"], "REJECTED")

    def test_missing_summary(self):
        with self.assertRaises(FileNotFoundError):
            rf.hypotheses_table(rf.Sources(ROOT, "/nonexistent"))

    def test_ci_run_table_from_frozen_reference(self):
        t = rf.ci_run_table(rf.Sources(ROOT, "/nonexistent"))
        self.assertIn("| baseline_rule |", t)
        self.assertIn("ALL windows clustered by run", t)
        self.assertEqual(sum(1 for ln in t.splitlines() if ln.startswith("| ") and "config" not in ln), 5)


if __name__ == "__main__":
    unittest.main()
