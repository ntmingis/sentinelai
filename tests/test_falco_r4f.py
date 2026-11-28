"""D-183: C1a / C1b split (ADR-007 §12.4) and the DRAFT R4F / R5F prereg (Q-D176-2). Synthetic alerts only."""
import hashlib
import json
import os
import unittest

from sentinelai import falco_r4f as R
from sentinelai import falco_replay as FR

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def al(rule, t, **of):
    f = {"container.id": "c1", "container.image.repository": "img", "proc.cmdline": "x MK"}
    f.update(of)
    return {"rule": rule, "time": t, "priority": "Warning", "output": f"o {f.get('container.start_ts')}", "output_fields": f}


class C1Split(unittest.TestCase):
    def test_start_ts_is_a_known_deviation(self):
        live = [al("R", "t1", **{"container.start_ts": 1795696034637713264})]
        rep = [al("R", "t1", **{"container.start_ts": 205637713264})]
        s = R.c1_split(FR.compare(live, rep, "MK"))
        self.assertEqual((s["C1a"]["status"], s["C1b"]["status"]), ("PASS", "PASS"))
        self.assertEqual(s["C1b"]["known_deviations_seen"], ["output", "output_fields.container.start_ts"])
        self.assertEqual(FR.compare(live, rep, "MK")["C1"]["status"], "FAIL")          # §5 C1 unchanged

    def test_other_field_fails_c1b_missing_fails_c1a(self):
        live = [al("R", "t1", **{"container.name": "a"}), al("R", "t2")]
        rep = [al("R", "t1", **{"container.name": "b"})]
        s = R.c1_split(FR.compare(live, rep, "MK"))
        self.assertEqual(s["C1a"]["status"], "FAIL")
        self.assertEqual(s["C1b"]["status"], "FAIL")
        self.assertEqual(s["C1b"]["field_differences"][0]["fields"], ["output_fields.container.name"])

    def test_nothing_selected(self):
        s = R.c1_split(FR.compare([], [], "MK"))
        self.assertEqual((s["C1a"]["status"], s["C1b"]["status"]), ("NOT_TESTED", "NOT_TESTED"))


class Prereg(unittest.TestCase):
    P = json.load(open(os.path.join(HERE, "config", "falco_r4f_r5f_prereg.json"), encoding="utf-8"))

    def test_frozen_with_q_d169_2_answer(self):
        """D-193: frozen before any E10 alert was read; live rule set (default + lab, lab reported apart); R5F NOT_TESTED."""
        self.assertTrue(self.P["status"].startswith("FROZEN") and "D-193" in self.P["status"])
        ch = self.P["rule_sets"]["chosen"]
        e10 = json.load(open(os.path.join(HERE, "config", "e10_prereg.json"), encoding="utf-8"))
        self.assertEqual(ch["lab_rules_file"], e10["lab_rule_names"]["file"])
        self.assertEqual(ch["lab_rules_sha256"], e10["inputs_sha256"][ch["lab_rules_file"]])
        self.assertEqual(ch["lab_part_reported_separately"]["names"], e10["lab_rule_names"]["names"])
        self.assertIn("Q-D169-2 answered", self.P["rule_sets"]["open_question"])
        self.assertEqual((self.P["R5F"]["status"], self.P["R5F"]["benign_captures"]), ("NOT_TESTED", 0))
        self.assertIsNone(self.P["R4F"]["threshold"])

    def test_config_hash_and_known_deviation(self):
        with open(os.path.join(HERE, "config", "falco_replay_diag_nosock.yaml"), "rb") as fh:
            self.assertEqual(self.P["replay"]["config_sha256"], hashlib.sha256(fh.read()).hexdigest())
        self.assertIn("container.start_ts", self.P["validity_per_capture"]["known_deviation"])
        self.assertIn("output_fields.container.start_ts", R.KNOWN_DEVIATIONS)

    def test_no_e9_e8(self):
        self.assertIn("E9 captures / out_e9 (used once, D-167)", self.P["data"]["not_allowed"])
        self.assertIn("E8", self.P["data"]["not_allowed"])


if __name__ == "__main__":
    unittest.main()
