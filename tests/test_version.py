"""N0: one version string — pyproject.toml, sentinelai.__version__ and the top CHANGELOG entry must agree."""
import os
import re
import unittest

import sentinelai

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestVersion(unittest.TestCase):
    def test_pyproject_init_changelog_agree(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            py = re.search(r'^version\s*=\s*"([^"]+)"', fh.read(), re.M).group(1)
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            top = re.search(r"^## (\S+)", fh.read(), re.M).group(1)
        self.assertEqual(py, sentinelai.__version__)
        self.assertEqual(top, sentinelai.__version__)


if __name__ == "__main__":
    unittest.main()
