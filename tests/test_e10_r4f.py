"""D-199: e10_r4f validity application (fake alerts only, no Falco)."""
import unittest

from sentinelai import e10_r4f

TOK = "e10_ab16_base_r1_1795754427"


def alert(rule, t_ns, cmd="x", cname="falco-lab-target", cid="abc"):
    return {"rule": rule, "time": f"T{t_ns}", "output": f"out {cmd}",
            "output_fields": {"evt.time": t_ns, "proc.cmdline": cmd, "container.id": cid, "container.name": cname,
                              "container.image.repository": "falco-lab-target", "container.image.tag": "latest"}}


TRIAL = {"variant": "e10_ab16_base", "rep": 1, "start_ms": 1000, "end_ms": 2000, "token": TOK,
         "capture_token": "e10cap_e10_ab16_base_r1_1"}
FILES = [{"name": "f1", "start_ns": -10**18}]  # starts before every window


class Judge(unittest.TestCase):
    def test_no_attributed_live_alert_is_invalid(self):
        # NOT_TESTED is not PASS (prereg: "only if C1a, C1b, C2 and C4 pass")
        res = e10_r4f.evaluate([TRIAL], [alert("R", 1_500_000_000)], {"f1": [alert("R", 1_500_000_000)]},
                               {"f1": "PASS"}, FILES)
        row = res["trials"][0]
        self.assertFalse(row["prereg"]["valid"])
        self.assertIn("C1a NOT_TESTED", row["prereg"]["reasons"])
        self.assertEqual(res["status"], "INVALID_REPLAY")
        self.assertTrue(res["R4F"].startswith("NOT_REPORTED"))
        # exploratory parity on all in-window alerts passes, but never changes the status
        self.assertEqual(row["parity_all_in_window"]["criteria"]["C1a"], "PASS")

    def test_attributed_pair_valid(self):
        a = alert("R", 1_500_000_000, cmd="tool " + TOK)
        res = e10_r4f.evaluate([TRIAL], [a], {"f1": [dict(a)]}, {"f1": "PASS"}, FILES)
        self.assertTrue(res["trials"][0]["prereg"]["valid"])
        self.assertEqual(res["status"], "VALID")

    def test_extra_attributed_replay_alert_fails_c1a(self):
        a = alert("R", 1_500_000_000, cmd="tool " + TOK)
        b = alert("R2", 1_600_000_000, cmd="tool " + TOK)
        res = e10_r4f.evaluate([TRIAL], [a], {"f1": [a, b]}, {"f1": "PASS"}, FILES)
        self.assertIn("C1a FAIL", res["trials"][0]["prereg"]["reasons"])

    def test_c4_fail_and_capture_trigger_excluded(self):
        a = alert("R", 1_500_000_000, cmd="tool " + TOK)
        trig = alert("M", 1_200_000_000, cmd="3 e10cap_e10_ab16_base_r1_1")
        res = e10_r4f.evaluate([TRIAL], [a, trig], {"f1": [a]}, {"f1": "FAIL"}, FILES)
        row = res["trials"][0]
        self.assertEqual(row["prereg"]["reasons"], ["C4 FAIL"])
        self.assertEqual(row["parity_all_in_window"]["n_live"], 1)

    def test_c2_container_name_differs(self):
        a = alert("R", 1_500_000_000, cmd="tool " + TOK)
        b = alert("R", 1_500_000_000, cmd="tool " + TOK, cname="")
        res = e10_r4f.evaluate([TRIAL], [a], {"f1": [b]}, {"f1": "PASS"}, FILES)
        self.assertIn("C2 FAIL", res["trials"][0]["prereg"]["reasons"])

    def test_trial_before_any_file(self):
        res = e10_r4f.evaluate([TRIAL], [], {}, {}, [{"name": "f9", "start_ns": 10**18}])
        self.assertIsNone(res["trials"][0]["capture_file"])
        self.assertIn("C4 NOT_TESTED", res["trials"][0]["prereg"]["reasons"])

    def test_twenty_percent_boundary(self):
        a = alert("R", 1_500_000_000, cmd="tool " + TOK)
        trials, live = [], []
        for i in range(5):
            t = dict(TRIAL, rep=i + 1, start_ms=1000 + 10_000 * i, end_ms=2000 + 10_000 * i,
                     token=f"e10_ab16_base_r{i + 1}_1")
            trials.append(t)
            if i:  # trial 1 has no attributed alert -> invalid; 1/5 = 20 % is not > 20 %
                live.append(alert("R", (1500 + 10_000 * i) * 1_000_000, cmd="tool " + t["token"]))
        res = e10_r4f.evaluate(trials, live, {"f1": [dict(x) for x in live]}, {"f1": "PASS"}, FILES)
        self.assertEqual(res["n_invalid"], 1)
        self.assertEqual(res["status"], "VALID")


if __name__ == "__main__":
    unittest.main()
