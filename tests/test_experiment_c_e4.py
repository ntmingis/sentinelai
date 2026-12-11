"""Tests for sentinelai.experiment_c_e4 (D-132 confirmation run)."""
import os
import unittest

from sentinelai import experiment_c_e4 as XE
from tests._private import requires_commit  # D-202: private git history, skip only in the public copy


class TestExperimentCE4(unittest.TestCase):
    @requires_commit("0704c33")
    def test_registered_code_recoverable(self):   # D-142 check, split out at D-202 (needs the private git history)
        from tests.prereg_code import unrecoverable
        self.assertEqual(unrecoverable(XE.load_prereg_e4()["code_sha256"], "0704c33"), [])

    def test_plan_mismatches_empty(self):
        prereg = XE.load_prereg_e4()
        p = XE.plan_e4(prereg)
        # D-142: only code-hash drift of files changed after the run; registered code recoverable at 0704c33 (D-132)
        from tests.prereg_code import non_code
        self.assertEqual(non_code(p["mismatches"]), [])
        self.assertEqual(p["sessions_per_arm"], 225)
        self.assertEqual(p["arms"], ["0", "0p", "C"])

    def test_tasks_exist(self):
        self.assertTrue(os.path.exists(XE.TASKS_E4))
        tasks = XE.XC.read_jsonl(XE.TASKS_E4)
        self.assertEqual(len(tasks), 9)


if __name__ == "__main__":
    unittest.main()
