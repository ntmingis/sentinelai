"""D-049: pre-campaign root budget (campaigns/root_budget.sh) — no root needed."""
import os
import subprocess
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "campaigns", "root_budget.sh")


def run(avail_mb, dur, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MIN_ROOT_GB", "ROOT_RATE_MB_H", "MIN_ROOT_HOURS", "MAX_DURATION_S")}
    e.update({k: str(v) for k, v in env.items()})
    return subprocess.run(["bash", SCRIPT, str(avail_mb), str(dur)], capture_output=True, text=True, env=e)


class TestRootBudget(unittest.TestCase):
    def test_today_13gb_one_hour_allowed_and_prints_hours(self):
        r = run(13 * 1024, 3600)  # (13312-5120)/530 = 15.5 h
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("con 15.5 gio", r.stdout)

    def test_under_three_hours_stops(self):
        r = run(5 * 1024 + 2 * 530, 3600)  # exactly 2.0 h left
        self.assertEqual(r.returncode, 1)
        self.assertIn("DUNG", r.stdout)

    def test_exactly_three_hours_allowed(self):
        self.assertEqual(run(5 * 1024 + 3 * 530, 3600).returncode, 0)

    def test_below_min_root_gives_negative_hours_and_stops(self):
        r = run(4000, 600)
        self.assertEqual(r.returncode, 1)
        self.assertIn("-", r.stdout.split("con ")[2])

    def test_duration_over_two_hours_refused(self):
        r = run(50000, 7201)
        self.assertEqual(r.returncode, 1)
        self.assertIn("toi da 7200", r.stdout)
        self.assertEqual(run(50000, 7200).returncode, 0)

    def test_bad_arguments(self):
        self.assertEqual(run("x", 3600).returncode, 2)
        self.assertEqual(run(13000, 3600, ROOT_RATE_MB_H=0).returncode, 2)

    def test_comma_locale_does_not_break_float(self):
        self.assertEqual(run(13 * 1024, 3600, LC_NUMERIC="vi_VN.UTF-8").returncode, 0)


if __name__ == "__main__":
    unittest.main()
