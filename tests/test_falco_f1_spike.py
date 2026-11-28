"""Tests for sentinelai.falco_f1_spike (D-171): counting helpers on fake alerts; no Falco, no .scap."""
import tempfile
import unittest
from pathlib import Path

from sentinelai import falco_f1_spike as S


def al(rule, t, cid="host", img="", pname="python3"):
    return {"rule": rule, "time": t, "output_fields": {"container.id": cid, "container.image.repository": img,
                                                       "proc.name": pname}}


DEFAULTS = {"Fileless execution via memfd_create", "PTRACE attached to process"}


class TestSpike(unittest.TestCase):
    def test_category(self):
        self.assertEqual(S.category("LAB Exec via proc fd in container", DEFAULTS), "lab")
        self.assertEqual(S.category("F1 any exec", DEFAULTS), "probe")
        self.assertEqual(S.category("PTRACE attached to process", DEFAULTS), "default")
        self.assertEqual(S.category("Something else", DEFAULTS), "other")

    def test_tally_counts_only(self):
        t = S.tally([al("LAB x", "1", cid="abc123", img="falco-lab-target", pname="3"),
                     al("PTRACE attached to process", "2"), al("F1 any exec", "3", cid="<NA>")], DEFAULTS)
        self.assertEqual(t["n"], 3)
        self.assertEqual(t["by_category"], {"default": 1, "lab": 1, "probe": 1})
        self.assertEqual(t["container_id_class"], {"NA": 1, "container": 1, "host": 1})
        self.assertEqual((t["image_repository_set"], t["proc_name_numeric"]), (1, 1))
        self.assertNotIn("abc123", repr(t))  # no field values leak into the summary

    def test_per_rule_recovery(self):
        live = [al("LAB x", "1"), al("LAB x", "2"), al("PTRACE attached to process", "5")]
        rep = [al("PTRACE attached to process", "5"), al("PTRACE attached to process", "9")]
        r = {x["rule"]: x for x in S.per_rule_recovery(live, rep, DEFAULTS)}
        self.assertEqual((r["LAB x"]["live"], r["LAB x"]["replay_same_rule"]), (2, 0))
        self.assertEqual((r["PTRACE attached to process"]["replay_same_rule"],
                          r["PTRACE attached to process"]["replay_same_rule_and_time"]), (2, 1))

    def test_load_sums_filters_subdir(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "SUMS"
            p.write_text("aa  e9main/x.scap\nbb  e9smoke/y.scap\n", encoding="utf-8")
            self.assertEqual(S.load_sums(p), {"y.scap": "bb"})

    def test_never_reads_main_run(self):
        self.assertEqual(S.SMOKE_DIR.name, "e9smoke")
        self.assertTrue(all("e9smoke" in r for r in S.LIVE_RUNS))


if __name__ == "__main__":
    unittest.main()
