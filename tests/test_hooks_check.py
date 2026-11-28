"""D-181: hooks_check reports an inactive / weakened pre-commit hook (independent of this clone's git config)."""
import os
import shutil
import tempfile
import unittest

from sentinelai import hooks_check as H

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class HooksCheck(unittest.TestCase):
    def test_tracked_hook_passes_when_enabled(self):
        self.assertEqual(H.problems("tools/git-hooks\n", ROOT), [])

    def test_empty_hooks_path_fails(self):
        errs = H.problems("", ROOT)
        self.assertEqual(len(errs), 1)
        self.assertIn("core.hooksPath", errs[0])

    def _fake(self, body, mode=0o755):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, "tools", "git-hooks"))
        p = os.path.join(d, "tools", "git-hooks", "pre-commit")
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, mode)
        return d

    def test_weakened_hooks_fail(self):
        good = "#!/bin/sh\nset -e\n$PY -m sentinelai.precommit\nunset $(git rev-parse --local-env-vars)\n$PY -m unittest discover\n"
        self.assertEqual(H.problems("tools/git-hooks", self._fake(good)), [])
        self.assertTrue(any("set -e" in e for e in H.problems("tools/git-hooks", self._fake(good.replace("set -e\n", "")))))
        self.assertTrue(any("pipe" in e for e in H.problems("tools/git-hooks", self._fake(good.replace("precommit", "precommit | tail -1")))))
        self.assertTrue(any("env vars" in e for e in H.problems("tools/git-hooks", self._fake(good.replace("unset $(git rev-parse --local-env-vars)\n", "")))))
        self.assertTrue(any("not executable" in e for e in H.problems("tools/git-hooks", self._fake(good, 0o644))))
        self.assertTrue(any("missing" in e for e in H.problems("tools/git-hooks", tempfile.gettempdir() + "/nonexistent_d181")))

    def test_hook_does_not_bypass(self):
        with open(os.path.join(ROOT, "tools", "git-hooks", "pre-commit")) as f:
            text = f.read()
        self.assertNotIn("--no-verify", text)


if __name__ == "__main__":
    unittest.main()
