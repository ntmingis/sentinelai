import json
import unittest

from sentinelai import h3_decide
from sentinelai import redact
from sentinelai import v12_hygiene


class V12HygieneRed(unittest.TestCase):
    def test_strip_removes_nested_rational_raw_values(self):
        value = {"outer": [{"hi_raw": "1/2", "hi_exact": "1/2"}, {"ok": [1, {"hi_raw": "3/4"}]}]}
        self.assertEqual(h3_decide._strip(value), {"outer": [{"hi_exact": "1/2"}, {"ok": [1, {}]}]})

    def test_h3_spent_fixture_is_refused(self):
        prereg = {"dataset": "h3", "label_if_run": "CONFIRMATORY", "tasks": {"sha256": v12_hygiene.H3_TASKS_SHA},
                  "cases": {"sealed_sha256": v12_hygiene.H3_CASES_SHA}}
        self.assertEqual(v12_hygiene.h3_spent_refusals(prereg), [v12_hygiene.H3_SPENT_REASON])

    def test_new_dataset_is_not_refused_by_h3_spent_guard(self):
        prereg = {"dataset": "h4", "label_if_run": "CONFIRMATORY", "tasks": {"sha256": "0" * 64},
                  "cases": {"sealed_sha256": "1" * 64}}
        self.assertEqual(v12_hygiene.h3_spent_refusals(prereg), [])

    def test_v12_redact_docstring_has_no_old_group_attribution(self):
        self.assertNotIn(" ".join(("Group", "8")), redact.__doc__ or "")


if __name__ == "__main__":
    unittest.main()
