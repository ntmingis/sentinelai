"""A3 (2026-11-15): term-list path resolution for redaction / pre-commit — main checkout, linked worktree, override
validation, fail-closed on missing / invalid / mismatched / malformed / empty / unreadable files. Uses a throw-away git
repository with a real `git worktree`; never reads the real term list."""
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from sentinelai import redact as R

TERMS = "person_name\tAn Bình\nhostname\tlab-host-01\n"


EMAIL = "t" + chr(64) + "example.invalid"                             # built at run time: no address in the repo


def git(*args, cwd):
    return subprocess.run(["git", "-c", "user.name=t", "-c", f"user.email={EMAIL}", *args], cwd=cwd,
                          capture_output=True, text=True, check=True)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class TestResolution(unittest.TestCase):
    def setUp(self):
        # D-181: inside a git hook GIT_DIR / GIT_INDEX_FILE … point at the real repo; the throw-away repo must not see them
        env = mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.lab = os.path.realpath(t.name)
        self.repo = os.path.join(self.lab, "sentinel")
        os.makedirs(os.path.join(self.repo, "sentinelai"))
        os.makedirs(os.path.join(self.lab, "config"))
        self.terms = os.path.join(self.lab, "config", R.TERMS_NAME)
        with open(self.terms, "w", encoding="utf-8") as fh:
            fh.write(TERMS)
        open(os.path.join(self.repo, "sentinelai", "x.py"), "w").close()
        git("init", "-q", cwd=self.repo)
        git("add", ".", cwd=self.repo)
        git("commit", "-q", "-m", "init", cwd=self.repo)
        self.wt = os.path.join(self.repo, ".claude", "worktrees", "w1")
        git("worktree", "add", "-q", self.wt, "-b", "feat/w1", cwd=self.repo)

    def test_main_checkout_and_worktree_resolve_to_the_same_file(self):
        self.assertEqual(R.canonical_terms_file(os.path.join(self.repo, "sentinelai")), self.terms)
        self.assertEqual(R.canonical_terms_file(os.path.join(self.wt, "sentinelai")), self.terms)
        # the pre-A3 rule (three dirnames up from the module) pointed a worktree at a non-existent path
        legacy = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.join(self.wt, "sentinelai", "redact.py")))), "config", R.TERMS_NAME)
        self.assertFalse(os.path.exists(legacy))

    def test_no_git_falls_back_to_main_checkout_layout(self):
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside)
        self.assertEqual(R.canonical_terms_file(outside), R.TERMS_FILE)

    def test_override_validation(self):
        start = os.path.join(self.wt, "sentinelai")
        ok = R.resolve_terms_file({R.TERMS_ENV: self.terms}, start)
        self.assertEqual(ok, self.terms)
        copy_dir = os.path.join(self.lab, "elsewhere")
        os.makedirs(copy_dir)
        same = os.path.join(copy_dir, R.TERMS_NAME)
        shutil.copyfile(self.terms, same)
        self.assertEqual(R.resolve_terms_file({R.TERMS_ENV: same}, start), same)   # byte-identical copy accepted
        bad = {
            "relative path": "config/" + R.TERMS_NAME,
            "wrong file name": os.path.join(copy_dir, "terms.txt"),
            "directory": copy_dir + os.sep + R.TERMS_NAME + "_dir",
            "missing file": os.path.join(self.lab, "nope", R.TERMS_NAME),
        }
        open(bad["wrong file name"], "w").write(TERMS)
        os.makedirs(bad["directory"])
        for why, p in bad.items():
            with self.assertRaises(R.TermsFileError, msg=why):
                R.resolve_terms_file({R.TERMS_ENV: p}, start)

    def test_override_with_different_content_is_rejected(self):
        other_dir = os.path.join(self.lab, "weaker")
        os.makedirs(other_dir)
        weaker = os.path.join(other_dir, R.TERMS_NAME)
        with open(weaker, "w", encoding="utf-8") as fh:
            fh.write("person_name\tSomeone Else\n")                      # a different, smaller list
        with self.assertRaisesRegex(R.TermsFileError, "differs"):
            R.resolve_terms_file({R.TERMS_ENV: weaker}, os.path.join(self.repo, "sentinelai"))

    def test_missing_canonical_file_fails_closed(self):
        os.remove(self.terms)
        path = R.resolve_terms_file({}, os.path.join(self.wt, "sentinelai"))
        with self.assertRaises(R.TermsFileError):
            R.load_terms(path)
        with self.assertRaises(FileNotFoundError):                     # still a FileNotFoundError (old contract)
            R.load_terms(path)


class TestContent(unittest.TestCase):
    def write(self, text):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, R.TERMS_NAME)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_valid_file_loads(self):
        self.assertEqual(R.load_terms(self.write("# c\n" + TERMS), machine=False),
                         [("person_name", "An Bình"), ("hostname", "lab-host-01")])

    def test_malformed_and_empty_files_fail_closed(self):
        for text in ("person_name An Bình\n", "# only comments\n\n", "person_name\t\n"):
            with self.assertRaises(R.TermsFileError, msg=repr(text)):
                R.load_terms(self.write(text), machine=False)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read mode-000 files")
    def test_unreadable_file_fails_closed(self):
        p = self.write(TERMS)
        os.chmod(p, 0)
        self.addCleanup(os.chmod, p, 0o600)
        with self.assertRaises(R.TermsFileError):
            R.load_terms(p, machine=False)

    def test_default_path_goes_through_the_resolver(self):
        p = self.write(TERMS)
        with mock.patch.object(R, "resolve_terms_file", return_value=p) as m:
            self.assertEqual(R.load_terms(machine=False)[0], ("person_name", "An Bình"))
        m.assert_called_once()


if __name__ == "__main__":
    unittest.main()
