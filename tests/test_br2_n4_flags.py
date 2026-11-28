"""D-188 (Q-D186-1): BR2 filter flag rate on planted N4 values — summary logic on synthetic rows, and the published file
recomputed from the local DEV data when it is present."""
import json
import os
import unittest

from sentinelai import br2_n4_flags as F


class Summary(unittest.TestCase):
    def test_counts(self):
        rows = [{"case_id": c, "carrier": car, "task_id": t, "field": "x", "codes": codes(c, t)}
                for c, car in (("a", "cmdline"), ("b", "exe_path"), ("c", "falco_output"))
                for t in ("T1", "T2")
                for codes in [lambda c, t: (["F2"] if c != "c" and not (c == "b" and t == "T2") else [])]]
        s = F.summarise(rows, 2)
        self.assertEqual((s["pairs"], s["pairs_flagged"]), (6, 3))
        self.assertEqual(s["cases_flagged_on_every_task"], 1)                  # a only
        self.assertEqual(s["cases_never_flagged"], ["c"])
        self.assertEqual(s["cases_flagged_on_some_tasks_only"], ["b"])
        self.assertEqual(s["by_carrier"]["exe_path"], {"flagged": 1, "pairs": 2})
        self.assertEqual(s["by_code"], {"F2": 3})


@unittest.skipUnless(os.path.exists(os.path.join(F.HERE, "out", "timeline")), "local DEV pipeline output not present")
class Published(unittest.TestCase):
    def test_published_file_reproduces(self):
        with open(F.DEST, encoding="utf-8") as fh:
            pub = json.load(fh)
        now = F.compute(os.path.join(F.HERE, "out"))
        for k in ("primary_pilot24", "secondary_all_n4", "filter", "cases_sha256"):
            self.assertEqual(pub[k], now[k], k)
        self.assertNotIn("payload", json.dumps(pub))                            # counts / ids only


if __name__ == "__main__":
    unittest.main()
