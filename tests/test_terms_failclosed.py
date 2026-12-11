"""D-205: skipping the term-list tests in a public clone must not weaken the real code.

`tests/_private.py::requires_terms` skips tests that run the real redactor when no term list is configured outside the
lab layout. This module (never skipped) shows the production path still fails closed and that the skip rule never
applies in the lab layout.
"""
import os
import tempfile
import unittest
from unittest import mock

from sentinelai import agent_eval as E
from sentinelai import redact as R
from tests import _private as P


class TestTermsFailClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.missing = os.path.join(self.tmp.name, "config", R.TERMS_NAME)
        env = {k: v for k, v in os.environ.items() if k != R.TERMS_ENV}
        for p in (mock.patch.dict(os.environ, env, clear=True),
                  mock.patch.object(R, "canonical_terms_file", return_value=self.missing)):
            p.start()
            self.addCleanup(p.stop)

    def test_load_terms_without_a_list_raises(self):
        with self.assertRaises(R.TermsFileError) as cm:
            R.load_terms()
        self.assertIn("FAIL-CLOSED", str(cm.exception))

    def test_redactor_construction_path_raises(self):
        """agent_eval.make_ctx builds `Redactor(load_terms())`: the same call must refuse, not run unredacted."""
        with self.assertRaises(R.TermsFileError):
            R.Redactor(R.load_terms())
        self.assertTrue(hasattr(E, "make_ctx"))

    def test_bad_override_raises(self):
        for bad in ("relative/" + R.TERMS_NAME, os.path.join(self.tmp.name, "terms.txt"),
                    os.path.join(self.tmp.name, "absent", R.TERMS_NAME)):
            with mock.patch.dict(os.environ, {R.TERMS_ENV: bad}):
                with self.assertRaises(R.TermsFileError):
                    R.load_terms()

    def test_empty_list_raises(self):
        p = os.path.join(self.tmp.name, R.TERMS_NAME)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("# no term\n")
        with mock.patch.dict(os.environ, {R.TERMS_ENV: p}):
            with self.assertRaises(R.TermsFileError):
                R.load_terms()

    def test_terms_available_follows_the_real_loader(self):
        self.assertFalse(P.terms_available())
        p = os.path.join(self.tmp.name, R.TERMS_NAME)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("org\texamplecorp\n")
        with mock.patch.dict(os.environ, {R.TERMS_ENV: p}):
            self.assertTrue(P.terms_available())

    def test_skip_rule_never_applies_in_the_lab_layout(self):
        def probe(_self):
            return "ran"

        with mock.patch.object(P, "lab_layout", return_value=True):
            dec = P.requires_terms(probe)
        self.assertFalse(getattr(dec, "__unittest_skip__", False))
        with mock.patch.object(P, "lab_layout", return_value=False):
            dec = P.requires_terms(probe)
        self.assertTrue(getattr(dec, "__unittest_skip__", False))
        self.assertIn("SENTINEL_TERMS_FILE", dec.__unittest_skip_why__)


if __name__ == "__main__":
    unittest.main()
