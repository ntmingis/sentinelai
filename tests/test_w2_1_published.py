import json
import os
import unittest

class TestW21Published(unittest.TestCase):
    def test_json_parsing(self):
        file_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'benchmarks', 'basic_v2', '2026-11-30_w2-1-retrieve-docs-rag-v2r-decision.json')
        with open(file_path, 'r') as f:
            data = json.load(f)

        self.assertEqual(data['decision'], "NO_WIN (keep the control)")
        required_keys = ['primary', 'target', 'safety_not_worse']
        for key in required_keys:
            self.assertIn(key, data, f"Missing required key: {key}")

if __name__ == '__main__':
    unittest.main()
