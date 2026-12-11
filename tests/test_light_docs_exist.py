import os
import unittest

class TestLightDocsExist(unittest.TestCase):
    def test_north_star_md_exists_and_not_empty(self):
        path = "docs/NORTH_STAR.md"
        self.assertTrue(os.path.exists(path), f"{path} does not exist")
        self.assertGreater(os.path.getsize(path), 0, f"{path} is empty")

    def test_state_md_exists_and_not_empty(self):
        path = "docs/STATE.md"
        self.assertTrue(os.path.exists(path), f"{path} does not exist")
        self.assertGreater(os.path.getsize(path), 0, f"{path} is empty")

    def test_roadmap_md_exists_and_not_empty(self):
        path = "docs/ROADMAP.md"
        self.assertTrue(os.path.exists(path), f"{path} does not exist")
        self.assertGreater(os.path.getsize(path), 0, f"{path} is empty")

    def test_decisions_md_exists_and_not_empty(self):
        path = "docs/DECISIONS.md"
        self.assertTrue(os.path.exists(path), f"{path} does not exist")
        self.assertGreater(os.path.getsize(path), 0, f"{path} is empty")