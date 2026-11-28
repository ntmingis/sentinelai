"""D-205: `make check-env` (sentinelai/check_env.py) reports the Python version, pins and term list; rc != 0 when wrong."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from sentinelai import check_env as C
from sentinelai import redact as R


class TestCheckEnv(unittest.TestCase):
    def test_python_versions(self):
        self.assertTrue(C.check_python((3, 10, 12))[0])
        self.assertTrue(C.check_python((3, 11, 18))[0])
        ok, msg = C.check_python((3, 12, 1))
        self.assertFalse(ok)
        self.assertIn("Docker", msg)
        self.assertFalse(C.check_python((3, 9, 18))[0])

    def test_pins(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "req.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("# comment\nnumpy==1.24.4\npySigma==1.5.1  # note\nloose>=1\n")
            pins = C.read_pins(p)
        self.assertEqual(pins, [("numpy", "1.24.4"), ("pySigma", "1.5.1")])
        have = {"numpy": "1.24.4", "pySigma": "1.5.1"}
        self.assertEqual(C.check_pins(pins, have.get), (True, []))
        ok, bad = C.check_pins(pins, {"numpy": "1.26.4"}.get)
        self.assertFalse(ok)
        self.assertEqual(bad, ["numpy==1.24.4: installed 1.26.4", "pySigma==1.5.1: not installed"])

    def test_repo_requirements_parse(self):
        pins = dict(C.read_pins(os.path.join(C.ROOT, "requirements.txt")))
        self.assertEqual(pins.get("numpy"), "1.24.4")
        self.assertEqual(pins.get("scipy"), "1.10.1")

    def test_terms_missing_fails_and_never_prints_the_path(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "secretdir", R.TERMS_NAME)
            with mock.patch.object(R, "canonical_terms_file", return_value=missing):
                ok, msg = C.check_terms({})
                self.assertFalse(ok)
                self.assertNotIn("secretdir", msg)
                p = os.path.join(d, R.TERMS_NAME)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("org\texamplecorp\n")
                ok, msg = C.check_terms({R.TERMS_ENV: p})
                self.assertTrue(ok)
                self.assertNotIn(d, msg)
                self.assertNotIn("examplecorp", msg)

    def test_main_rc(self):
        with mock.patch.object(C, "check_python", return_value=(True, "py")), \
             mock.patch.object(C, "check_pins", return_value=(True, [])), \
             mock.patch.object(C, "check_terms", return_value=(True, "t")), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(C.main([]), 0)
        self.assertIn("CHECK-ENV: OK", out.getvalue())
        with mock.patch.object(C, "check_python", return_value=(False, "py")), \
             mock.patch.object(C, "check_pins", return_value=(True, [])), \
             mock.patch.object(C, "check_terms", return_value=(True, "t")), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(C.main([]), 1)
        self.assertIn("CHECK-ENV: FAIL", out.getvalue())


if __name__ == "__main__":
    unittest.main()
