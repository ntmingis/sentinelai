"""Light task (local model draft 55bea9a, rewritten in review D-233: its regex matched nothing, so the test was vacuous).
Every relative markdown link target in README.md must exist on disk (resolved relative to README.md; URL schemes
and #anchors ignored)."""
import os
import re
import unittest

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def relative_targets(text: str) -> list[str]:
    out = []
    for target in LINK.findall(text):
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        out.append(target.split("#", 1)[0])
    return [t for t in out if t]


def missing_targets(readme: str) -> list[str]:
    base = os.path.dirname(os.path.abspath(readme))
    with open(readme, encoding="utf-8") as fh:
        targets = relative_targets(fh.read())
    return [t for t in targets if not os.path.exists(os.path.join(base, t))]


class TestReadmeLinks(unittest.TestCase):
    def test_parser_on_synthetic_text(self):
        text = ("[a](docs/STATE.md) [b](https://example.org/x) [c](#top) [d](docs/X.md#sec) "
                "[e](ftp://example.org/f)[f](LICENSE \"title\")")
        self.assertEqual(relative_targets(text), ["docs/STATE.md", "docs/X.md", "LICENSE"])

    def test_all_relative_links_exist(self):
        self.assertEqual(missing_targets("README.md"), [])


if __name__ == "__main__":
    unittest.main()
