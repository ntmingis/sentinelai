"""ADR-007 skeleton: fake alerts only; Falco is never started (the command is checked as a string / argv)."""
import copy
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from sentinelai import falco_replay as fr

FX = json.loads((Path(__file__).parent / "fixtures" / "falco_replay_fake_alerts.json").read_text(encoding="utf-8"))
CFG = "/repo/config/falco_replay.yaml"
RCFG = str(fr.DEFAULT_CONFIG)  # replay() reads the config (D-176 guard), so it must exist


class BuildCommand(unittest.TestCase):
    def test_exact_argv_and_rule_order(self):
        cmd = fr.build_command(["/r/falco_rules.yaml", "/r/lab_custom_rules.yaml"], "/o/f1_1.scap", config=CFG)
        self.assertEqual(cmd, ["falco", "-c", CFG, "-o", "engine.kind=replay",
                               "-o", "engine.replay.capture_file=/o/f1_1.scap", "-U",
                               "-r", "/r/falco_rules.yaml", "-r", "/r/lab_custom_rules.yaml"])

    def test_key_is_engine_replay_not_the_commented_replay_key(self):
        s = " ".join(fr.build_command("/r/a.yaml", "/o/x.scap", config=CFG))
        self.assertIn(" engine.replay.capture_file=", s)
        self.assertNotIn(" replay.capture_file=", s)

    def test_default_is_diag_nosock(self):
        # D-182 (Q-D176-1)
        self.assertEqual(fr.DEFAULT_CONFIG, fr.DIAG_CONFIG)
        self.assertEqual(fr.DIAG_CONFIG.name, "falco_replay_diag_nosock.yaml")
        self.assertEqual(fr.check_config(fr.DEFAULT_CONFIG), [])

    def test_v7_config_disables_every_container_engine(self):
        txt = fr.V7_CONFIG.read_text(encoding="utf-8")
        self.assertIn("config_files: []", txt)
        for eng in ("docker", "podman", "containerd", "cri", "lxc", "libvirt_lxc", "bpm"):
            self.assertIn(f"{eng}: {{enabled: false}}", txt)
        self.assertNotIn("enabled: true}", txt)

    def test_rejects_unsafe_paths(self):
        bad = ["relative.scap", "/o/-o.scap", "/o/a b.scap", "/o/../x.scap", "/o/x.scap\n", "/o/x:y.scap",
               "/o/x.pcap", "/o/{x}.scap"]
        for b in bad:
            with self.subTest(b=b), self.assertRaises(fr.FalcoReplayError):
                fr.build_command(["/r/a.yaml"], b, config=CFG)
        for r in (["/r/-x.yaml"], ["/r/a.txt"], [], ["r/a.yaml"]):
            with self.subTest(r=r), self.assertRaises(fr.FalcoReplayError):
                fr.build_command(r, "/o/x.scap", config=CFG)


class Replay(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.scap = Path(self.d.name) / "f1.scap"
        self.scap.write_bytes(b"fake")
        self.rules = Path(self.d.name) / "r.yaml"
        self.rules.write_text("[]\n")

    def tearDown(self):
        self.d.cleanup()

    def _run(self, rc=0, out=""):
        seen = {}

        def run(cmd, **kw):
            seen["cmd"], seen["kw"] = cmd, kw
            return subprocess.CompletedProcess(cmd, rc, out, "boom")
        return run, seen

    def test_no_shell_lc_all_c_and_parsed_alerts(self):
        out = "Events detected: 1\n" + json.dumps(FX["replay_same"][0]) + "\n"
        run, seen = self._run(out=out)
        alerts = fr.replay([self.rules], self.scap, config=RCFG, run=run)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(seen["cmd"][0], "falco")
        self.assertNotIn("shell", seen["kw"])
        self.assertEqual(seen["kw"]["env"]["LC_ALL"], "C")
        self.assertNotIn("DOCKER_HOST", seen["kw"]["env"])

    def test_nonzero_exit_is_an_error(self):
        run, _ = self._run(rc=1)
        with self.assertRaises(fr.FalcoReplayError):
            fr.replay([self.rules], self.scap, config=RCFG, run=run)

    def test_sha_mismatch_and_symlink_refused(self):
        run, seen = self._run()
        with self.assertRaises(fr.FalcoReplayError):
            fr.replay([self.rules], self.scap, config=RCFG, expected_sha256="0" * 64, run=run)
        link = Path(self.d.name) / "l.scap"
        os.symlink(self.scap, link)
        with self.assertRaises(fr.FalcoReplayError):
            fr.replay([self.rules], link, config=RCFG, run=run)
        self.assertNotIn("cmd", seen)
        fr.replay([self.rules], self.scap, config=RCFG, expected_sha256=fr.sha256_file(self.scap), run=run)
        self.assertIn("cmd", seen)


class ParseAndCompare(unittest.TestCase):
    def test_malformed_alert_line_is_an_error(self):
        for bad in ("{not json", '{"rule": "x"}'):
            with self.subTest(bad=bad), self.assertRaises(fr.FalcoReplayError):
                fr.parse_alerts(bad + "\n")

    def test_parity_pass_ignores_hostname_only(self):
        r = fr.compare(FX["live"], FX["replay_same"], marker="F1_IN_WINDOW")
        self.assertEqual((r["C1"]["status"], r["C2"]["status"]), ("PASS", "PASS"))

    def test_missing_container_metadata_fails_c2(self):
        r = fr.compare(FX["live"], FX["replay_no_container"], marker="F1_IN_WINDOW")
        self.assertEqual(r["C2"]["status"], "FAIL")
        self.assertEqual({f["field"] for f in r["C2"]["failures"]}, set(fr.CONTAINER_FIELDS))
        self.assertEqual(r["C1"]["status"], "FAIL")  # the field differences are also parity deviations

    def test_deviations_are_listed(self):
        r = fr.compare(FX["live"], FX["replay_field_diff"], marker="F1_IN_WINDOW")
        self.assertEqual(r["C1"]["field_differences"][0]["fields"], ["output_fields.proc.name"])
        r = fr.compare(FX["live"], [], marker="F1_IN_WINDOW")
        self.assertEqual((r["C1"]["status"], len(r["C1"]["missing_in_replay"])), ("FAIL", 1))
        r = fr.compare(FX["live"], FX["replay_same"] * 2, marker="F1_IN_WINDOW")
        self.assertEqual((r["C1"]["status"], r["C1"]["extra_in_replay"][0][1]), ("FAIL", 1))

    def test_nothing_selected_is_not_tested_not_pass(self):
        r = fr.compare(FX["live"], FX["replay_same"], marker="NO_SUCH_MARKER")
        self.assertEqual((r["C1"]["status"], r["C2"]["status"]), ("NOT_TESTED", "NOT_TESTED"))

    def test_canonical_is_order_independent(self):
        a = FX["by_capture"]["ben2"]
        self.assertEqual(fr.canonical(a), fr.canonical(list(reversed(a))))


class Score(unittest.TestCase):
    def test_r4f_r5f_on_fake_alerts(self):
        s = fr.score(FX["by_capture"], FX["manifest"])
        self.assertEqual(s["R4F"]["status"], "REPORT")
        self.assertEqual((s["R4F"]["overall"]["k"], s["R4F"]["overall"]["n"]), (1, 2))  # pos2: trigger only
        self.assertEqual(s["R4F"]["by_family"]["memfd"]["k"], 1)
        self.assertEqual(s["R4F"]["by_family"]["procfd"]["k"], 0)
        row = {r["id"]: r for r in s["R4F"]["captures"]}
        self.assertEqual((row["pos1"]["n_attributed"], row["pos1"]["n_unattributed"]), (1, 1))
        self.assertEqual(s["R5F"]["fp_alerts_total"], 2)  # ben1 trigger excluded; ben2 two noisy alerts
        self.assertEqual((s["R5F"]["captures_with_fp"]["k"], s["R5F"]["captures_with_fp"]["n"]), (1, 2))
        self.assertEqual(s["R5F"]["fp_captures_by_rule"], {"Fake noisy rule": 1})
        self.assertEqual({s["R4F"]["status"], s["R5F"]["status"]}, {"REPORT"})  # no PASS/FAIL without a prereg

    def test_missing_or_unknown_capture_is_an_error(self):
        a = dict(FX["by_capture"])
        a.pop("pos2")
        with self.assertRaises(fr.FalcoReplayError):
            fr.score(a, FX["manifest"])
        a = dict(FX["by_capture"], extra=[])
        with self.assertRaises(fr.FalcoReplayError):
            fr.score(a, FX["manifest"])

    def test_manifest_validation(self):
        def broken(f):
            m = copy.deepcopy(FX["manifest"])
            f(m)
            return m
        cases = [lambda m: m.update(schema="v0"),
                 lambda m: m["captures"][0].pop("attribution"),
                 lambda m: m["captures"][0].update(label="maybe"),
                 lambda m: m["captures"][1].update(id="pos1"),
                 lambda m: m["captures"][2].update(sha256="abc"),
                 lambda m: m["captures"][2].update(exclude=[{"field": "proc.cmdline", "contains": ""}]),
                 lambda m: m.update(captures=[])]
        for i, f in enumerate(cases):
            with self.subTest(i=i), self.assertRaises(fr.FalcoReplayError):
                fr.score(FX["by_capture"], broken(f))

    def test_only_benign_gives_r4f_not_tested(self):
        m = copy.deepcopy(FX["manifest"])
        m["captures"] = [c for c in m["captures"] if c["label"] == "benign"]
        a = {k: v for k, v in FX["by_capture"].items() if k.startswith("ben")}
        self.assertEqual(fr.score(a, m)["R4F"]["status"], "NOT_TESTED")


class Cli(unittest.TestCase):
    def test_replay_refuses_dest_outside_out(self):
        with tempfile.TemporaryDirectory() as d:
            rc = fr.main(["replay", "--rules", "/r/a.yaml", "--scap", "/o/x.scap", "--dest", d + "/x.jsonl",
                          "--out", d + "/out"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
