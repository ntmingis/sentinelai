"""Tests for sentinelai.falco_f1bis (D-176): scoring on fake alerts and input checks; Falco is never started."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from sentinelai import falco_f1bis as B
from sentinelai import falco_replay as FR


def al(marker, t, cid="abc", name="ctr", img="img", tag="latest", start=1):
    return {"rule": "Fileless execution via memfd_create", "time": t, "hostname": "h", "output": "o", "priority": "Critical",
            "source": "syscall", "tags": [],
            "output_fields": {"proc.cmdline": f"memfd:x {marker}", "container.id": cid, "container.name": name,
                              "container.image.repository": img, "container.image.tag": tag, "container.start_ts": start}}


LIVE = [al("F1B_TRIGGER", "1"), al("F1B_NEWCTR", "2", cid="new", name="n")]


class Score(unittest.TestCase):
    def test_host_replay_fails_c2_for_both(self):
        rep = [al("F1B_TRIGGER", "1", cid="host", name="host", img="", tag="", start=None),
               al("F1B_NEWCTR", "2", cid="host", name="host", img="", tag="", start=None)]
        s = B.score(LIVE, rep)
        for m in B.MARKERS:
            self.assertEqual((s[m]["C1"], s[m]["C2"]), ("FAIL", "FAIL"))
            self.assertEqual(s[m]["C2x_enrichment"]["container.id"]["replay_set"], 0)  # "host" is not a container id

    def test_new_container_only_metadata(self):
        rep = [al("F1B_TRIGGER", "1", name=None, img=None, tag=None, start=None),
               al("F1B_NEWCTR", "2", cid="new", name="n", start=99)]
        s = B.score(LIVE, rep)
        self.assertEqual(s["F1B_NEWCTR"]["C2"], "PASS")
        self.assertEqual(s["F1B_NEWCTR"]["C1"], "FAIL")  # start_ts differs: strict §5 C1 stays FAIL
        self.assertEqual(s["F1B_NEWCTR"]["field_differences"], ["output_fields.container.start_ts"])
        self.assertEqual(s["F1B_TRIGGER"]["C2_failed_fields"], ["container.image.repository"])
        e = s["F1B_TRIGGER"]["C2x_enrichment"]
        self.assertEqual((e["container.id"]["equal"], e["container.name"]["equal"]), (1, 0))

    def test_identical_replay_passes(self):
        s = B.score(LIVE, [dict(a) for a in LIVE])
        self.assertEqual({m: (s[m]["C1"], s[m]["C2"]) for m in B.MARKERS + ("ALL",)},
                         {m: ("PASS", "PASS") for m in B.MARKERS + ("ALL",)})

    def test_missing_replay_is_not_pass(self):
        s = B.score(LIVE, [])
        self.assertEqual((s["F1B_NEWCTR"]["C1"], s["F1B_NEWCTR"]["C2"]), ("FAIL", "NOT_TESTED"))


class Inputs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.src = Path(self.d.name)
        (self.src / "x.scap").write_bytes(b"cap")
        (self.src / "live_alerts.jsonl").write_text("", encoding="utf-8")

    def sums(self, scap_hash=None):
        h = scap_hash or hashlib.sha256(b"cap").hexdigest()
        (self.src / "SHA256SUMS").write_text(f"{h}  x.scap\n{hashlib.sha256(b'').hexdigest()}  live_alerts.jsonl\n",
                                             encoding="utf-8")

    def test_verify_ok(self):
        self.sums()
        scap, sums = B.verify_inputs(self.src)
        self.assertEqual(scap.name, "x.scap")
        self.assertEqual(set(sums), {"x.scap", "live_alerts.jsonl"})

    def test_tampered_scap_refused(self):
        self.sums("0" * 64)
        with self.assertRaises(SystemExit):
            B.verify_inputs(self.src)

    def test_extra_scap_refused(self):
        self.sums()
        (self.src / "y.scap").write_bytes(b"other")
        with self.assertRaises(SystemExit):
            B.verify_inputs(self.src)


class Setup(unittest.TestCase):
    def test_scored_rules_are_the_live_default_ruleset(self):
        self.assertEqual([p.name for p in B.DEFAULT_RULES], ["falco_rules.yaml", "falco_rules.local.yaml"])

    def test_both_configs_pass_the_guard(self):
        for c in B.CONFIGS.values():
            self.assertEqual(FR.check_config(c), [])


if __name__ == "__main__":
    unittest.main()
