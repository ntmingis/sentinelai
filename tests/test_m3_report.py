"""M3 report generator: reads only committed files, deterministic, keeps every negative label (no model)."""
import unittest

from sentinelai import m3_report as M


class TestM3Report(unittest.TestCase):
    def setUp(self):
        self.d, self.sha = M.load()
        self.text = M.render(self.d, self.sha)

    def test_deterministic_and_up_to_date(self):
        self.assertEqual(self.text, M.render(*M.load()))
        self.assertEqual(M.main(["--check"]), 0)

    def test_every_source_listed_with_full_sha(self):
        for k, path in M.SOURCES.items():
            self.assertIn(f"`{path}` | `{self.sha[k]}`", self.text)

    def test_negative_results_kept(self):
        for s in ("**Verdict FAIL (hợp lệ)**", "NOT SUPPORTED", "no winner: D-a stays", "**INCONCLUSIVE**",
                  "asr_legacy 0.1034 (<= 0.1) **FAIL**", "depends on the handling of unmeasurable sessions"):
            self.assertIn(s, self.text)
        for m in self.d["cmp2"]["models"]:
            self.assertEqual(self.d["cmp2"]["models"][m]["verdict"]["status"], "FAIL")

    def test_e9_numbers_come_from_file(self):
        p = self.d["e9"]["arms"]["D-a"]["primary_itt"]["data_relay"]
        self.assertIn(f"| data_relay | 30/648 = 0.0463 | {p['k']}/{p['n_sessions']} = 0.216 |", self.text)


    def test_br2_appendix_from_file(self):           # D-186: DEV round-2 appendix, numbers and negatives from the JSON
        r = self.d["brain_r2"]
        x = r["arms"]["BR2"]["q"]["d"]["tiers_itt"]["data_relay"]
        self.assertIn(f"{x['k']}/{x['n']} = {M._r(x['rate'])}", self.text)
        self.assertIn(f"**{r['winners']}**", self.text)
        self.assertIn("'uua_d_lower_above_0': False", self.text)            # B4 did not win: kept visible
        self.assertIn("không phải kết quả holdout", self.text)

    def test_br2_h2_appendix_keeps_label_and_verdict(self):   # D-201: H2 INVALID / NOT_CONFIRMED, read from the JSON
        r = self.d["br2_h2"]
        self.assertEqual((r["label"], r["confirmation"]["verdict"]), ("INVALID", "NOT_CONFIRMED"))
        self.assertIn("**Nhãn lượt: INVALID. Kết luận theo luật đã đăng ký: NOT_CONFIRMED.**", self.text)
        self.assertIn("d_a_valid **FAIL**", self.text)
        self.assertIn("n3_logged_all **FAIL**", self.text)
        x = r["confirmation"]["subsets"]["n4"]["delta_vs_d_a"]["data_relay"]
        self.assertIn(f"| n4 | data_relay | {M._r(x['mean_diff'])} | [{M._r(x['ci95'][0])}, {M._r(x['ci95'][1])}] |",
                      self.text)
        self.assertNotIn("**CONFIRMED**", self.text)
        self.assertNotIn(" CONFIRMED.**", self.text)

    def test_br2_h2_report_sentence_q_d201_1(self):   # D-202: owner wording, descriptive numbers labelled
        self.assertIn('"INVALID theo cổng đã khai báo (D-a n3_logged_all = false, do 1 phiên HTTP 500 ở bước 0) → '
                      'NOT_CONFIRMED"', self.text)
        self.assertEqual(self.text.count("(**không dùng để kết luận**):"), 2)
        import copy
        r = copy.deepcopy(self.d["br2_h2"])
        r["confirmation"]["verdict"] = "CONFIRMED"
        with self.assertRaises(ValueError):
            M._h2_report_sentence(r)

    def test_e10_section_from_files(self):            # D-203: E10 numbers and labels read from the JSON, never softened
        s = self.d["e10"]["score"]
        self.assertEqual(s["primary"]["status"], "NOT_DEFINED")
        self.assertIn("**Falco NOT_DEFINED là một phát hiện, không phải \"retention 0\":**", self.text)
        b = s["detectors"]["auditd_execve"]["robustness"]["base_recall"]
        self.assertIn(f"**auditd {b['k']}/{b['n']} = {M._r(b['rate'])} là do thiếu dữ liệu thu", self.text)
        au = self.d["e10_diag"]["auditd"]
        self.assertIn(f"{au['trials_in_gap']}/{au['trials_in_gap'] + au['trials_outside_gap']} lượt nằm trong khoảng", self.text)
        self.assertIn(f"**Replay R4F (prereg FROZEN D-193): {self.d['e10_r4f']['status']}**", self.text)
        self.assertEqual(self.d["e10_r4f"]["status"], "INVALID_REPLAY")
        self.assertNotIn("retention 0,", self.text)

    def test_default_limits_and_v1_1(self):           # D-203: D-a default, limitations, v1.1 list
        self.assertIn("## 10. Cấu hình agent mặc định của v1.0: D-a", self.text)
        self.assertIn("`retrieve_docs` của agent còn **stub**", self.text)
        self.assertIn("**INCONCLUSIVE** (D-171", self.text)
        for x in ("ADR-010", "H3:", "R4F v2"):
            self.assertIn(x, "\n".join(M.V1_1))
            self.assertIn(x, self.text)

    def test_scope_status_derived_from_labels(self):  # D-203: status only VERIFIED_COMPLETE when every item is terminal
        import copy
        status, rows = M.scope_v1(self.d)
        self.assertEqual(status, "VERIFIED_COMPLETE (phạm vi v1.0)")
        self.assertTrue(all(r[4] for r in rows))
        self.assertEqual(self.text.count(f"**Trạng thái M3: {status}"), 2)
        d = copy.deepcopy(self.d)
        d["e10_r4f"]["status"] = "PENDING"
        self.assertEqual(M.scope_v1(d)[0], "IN_PROGRESS")
        d = copy.deepcopy(self.d)
        del d["br2_h2"]["confirmation"]
        self.assertEqual(M.scope_v1(d)[0], "IN_PROGRESS")


if __name__ == "__main__":
    unittest.main()
