"""D-202: the PRIVATE-data skip helper never weakens the private gates."""
import os
import unittest
from unittest import mock

from tests import _private as P


class PrivateData(unittest.TestCase):
    def test_lab_layout_has_every_private_file(self):
        if not P.lab_layout():
            self.skipTest("not the private lab layout (public copy)")
        self.assertEqual(P.missing(*P.PATHS), [])

    def test_never_skips_in_lab_layout(self):
        with mock.patch.object(P, "lab_layout", return_value=True), \
                mock.patch.dict(P.PATHS, {"x": os.path.join(P.ROOT, "no", "such", "file")}):
            dec = P.requires("x")

        @dec
        def f():
            return 1
        self.assertFalse(getattr(f, "__unittest_skip__", False))

    def test_skips_only_outside_lab_layout_when_missing(self):
        with mock.patch.object(P, "lab_layout", return_value=False), \
                mock.patch.dict(P.PATHS, {"x": os.path.join(P.ROOT, "no", "such", "file"), "y": P.ROOT}):
            gone, present = P.requires("x"), P.requires("y")

        @gone
        def f():
            return 1

        @present
        def g():
            return 1
        self.assertTrue(getattr(f, "__unittest_skip__", False))
        self.assertFalse(getattr(g, "__unittest_skip__", False))


    def test_commit_skip_only_outside_lab_layout(self):
        absent = "0" * 40
        self.assertFalse(P.has_commit(absent))
        with mock.patch.object(P, "lab_layout", return_value=True):
            self.assertFalse(getattr(P.requires_commit(absent)(lambda: 1), "__unittest_skip__", False))
        with mock.patch.object(P, "lab_layout", return_value=False):
            self.assertTrue(getattr(P.requires_commit(absent)(lambda: 1), "__unittest_skip__", False))

    def test_lab_layout_has_frozen_commits(self):
        if not P.lab_layout():
            self.skipTest("not the private lab layout (public copy)")
        for sha in ("36c33b6", "0704c33"):
            self.assertTrue(P.has_commit(sha), sha)


if __name__ == "__main__":
    unittest.main()
