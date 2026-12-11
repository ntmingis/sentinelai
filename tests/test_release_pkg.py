"""M4-a: release package — container relabelling, column minimisation, scan, manifest (synthetic out-root)."""
import csv
import json
import os
import tempfile
import unittest

from sentinelai import release_pkg as rp

A, B, Z = "aaaaaaaaaaaa", "bbbbbbbbbbbb", "ffffffffffff"
E1, E2, E3 = "1" * 40, "2" * 40, "3" * 40


def _w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def make_out_root(d):
    _w(f"{d}/features/windows.csv",
       "window_id,run_id,scope,t_start_ns,label,y,f_n_exec\n"
       f"r1/container:{B}/1,r1,container:{B},15000000000,attack,1,3\n"
       f"r1/container:{A}/1,r1,container:{A},15000000000,benign,0,1\n")
    _w(f"{d}/split/split.csv", f"window_id,run_id,role,dev\nr1/container:{B}/1,r1,test,0\nr1/container:{A}/1,r1,test,0\n")
    _w(f"{d}/split/split_manifest.json", '{"rules": {}}')
    _w(f"{d}/ground_truth/event_labels.tsv",
       f"event_id\trun_id\tlabel\ttrial_id\tnegative_source\n{E1}\tr1\tattack\tt1\t\n{E2}\tr1\tbenign\t\te2\n")
    _w(f"{d}/features/window_events.tsv", f"window_id\tevent_id\nr1/container:{B}/1\t{E1}\nr1/container:{A}/1\t{E2}\n")
    _w(f"{d}/events_auditd.jsonl",
       json.dumps({"event_id": E1, "ts_ns": 7, "cmdline": "secret stuff", "user": "alice"}) + "\n"
       + json.dumps({"event_id": E2, "ts_ns": 8, "cmdline": "benign"}) + "\n")
    anchors = [{"run_id": "r1", "ts_ns": 7, "priority": "Critical", "scope": f"container:{B}", "incident_id": "i1",
                "rule": "x", "output": f"user=alice container_id={B}"},
               {"run_id": "r1", "ts_ns": 9, "priority": "Notice", "scope": f"container:{Z}", "incident_id": "",
                "rule": "y"},
               {"run_id": "r1", "ts_ns": 9, "priority": "Notice", "scope": "host", "incident_id": "", "rule": "z"}]
    _w(f"{d}/timeline/falco_anchors.jsonl", "".join(json.dumps(a) + "\n" for a in anchors))
    _w(f"{d}/ground_truth/incident_labels.csv", f"incident_id,run_id,scope,label\ni1,r1,container:{B},attack\n")
    cols = rp.TRIAL_KEEP + ["token", "container_name", "expected_scope"]
    row = {k: "" for k in cols}
    row.update(trial_id="t1", run_id="r1", label="attack", token="tok_secret", container_name="lab-target")
    with open(f"{d}/ground_truth/trials.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerow(row)


class TestReleasePkg(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.out, self.dest = f"{self.t.name}/out", f"{self.t.name}/pkg"
        make_out_root(self.out)
        self.m = rp.build(self.out, self.dest, f"{self.out}/release")

    def tearDown(self):
        self.t.cleanup()

    def read(self, rel):
        with open(f"{self.dest}/{rel}", encoding="utf-8") as fh:
            return fh.read()

    def test_labels_follow_sorted_original_ids(self):
        w = self.read("features/windows.csv")
        self.assertIn("r1/container:C0001/1", w)  # aaaa… < bbbb…
        self.assertIn("container:C0002", w)
        self.assertNotIn(A, w)
        self.assertNotIn(B, w)

    def test_no_original_ids_anywhere_and_mapping_private(self):
        for rel in rp.package_files(self.dest):
            body = self.read(rel)
            for c in (A, B, Z):
                self.assertNotIn(c, body, rel)
        mp = f"{self.out}/release/cid_mapping.PRIVATE.json"
        self.assertEqual(os.stat(mp).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.abspath(mp).startswith(os.path.abspath(self.dest) + os.sep))

    def test_columns_minimised(self):
        self.assertNotIn("tok_secret", self.read("ground_truth/trials.csv"))
        self.assertNotIn("lab-target", self.read("ground_truth/trials.csv"))
        self.assertNotIn("scope", self.read("ground_truth/incident_labels.csv").splitlines()[0])
        anchors = [json.loads(x) for x in self.read("timeline/falco_anchors.jsonl").splitlines()]
        self.assertEqual(set(anchors[0]), set(rp.ANCHOR_KEEP))
        self.assertEqual(anchors[1]["scope"], "container:outside-windows")
        self.assertEqual(anchors[2]["scope"], "host")

    def test_only_attack_events_reduced(self):
        ev = [json.loads(x) for x in self.read("events_auditd.jsonl").splitlines()]
        self.assertEqual(ev, [{"event_id": E1, "ts_ns": 7}])
        self.assertNotIn(E2, self.read("features/window_events.tsv"))
        self.assertNotIn(E2, self.read("ground_truth/event_labels.tsv"))

    def test_scan_clean_then_catches_planted_leaks(self):
        terms = f"{self.t.name}/terms.txt"
        _w(terms, "username\talice\n")
        mp = f"{self.out}/release/cid_mapping.PRIVATE.json"
        self.assertTrue(rp.scan(self.dest, terms, mp)["clean"])
        with open(f"{self.dest}/ground_truth/trials.csv", "a") as fh:
            fh.write(f"leak,container:{A},alice{chr(64)}example.org\n")   # D-202: built at run time
        r = rp.scan(self.dest, terms, mp)
        self.assertFalse(r["clean"])
        self.assertGreaterEqual(r["raw_container_id_patterns"], 1)
        self.assertGreaterEqual(r["original_container_id_hits"], 1)
        self.assertIn("email", r["residual"])

    def test_scan_only_exempts_exact_public_author_attribution(self):
        terms = f"{self.t.name}/terms.txt"
        _w(terms, "username" + chr(9) + "alice" + chr(10))
        mp = f"{self.out}/release/cid_mapping.PRIVATE.json"
        self.assertTrue(rp.scan(self.dest, terms, mp)["clean"])
        with open(f"{self.dest}/NOTICE-DATA.md", "a", encoding="utf-8") as fh:
            fh.write("Unrelated note: " + "".join(map(chr, (77, 105, 110, 104))) + chr(10))
        result = rp.scan(self.dest, terms, mp)
        self.assertFalse(result["clean"])
        self.assertGreaterEqual(result["residual"].get("term:username", 0), 1)

    def test_scan_without_mapping_is_never_clean(self):
        terms = f"{self.t.name}/terms.txt"
        _w(terms, "username\talice\n")
        self.assertFalse(rp.scan(self.dest, terms, None)["clean"])

    def test_manifest_detects_tamper_and_extra_files(self):
        self.assertEqual(rp.verify_manifest(self.dest), [])
        with open(f"{self.dest}/split/split.csv", "a") as fh:
            fh.write("x\n")
        _w(f"{self.dest}/extra.txt", "x")
        bad = rp.verify_manifest(self.dest)
        self.assertTrue(any("split/split.csv: sha256 differs" in b for b in bad))
        self.assertTrue(any("extra.txt: not in MANIFEST" in b for b in bad))

    def test_unknown_container_in_windows_side_fails(self):
        with self.assertRaises(ValueError):
            rp.relabel(f"r/container:{Z}/1", {A: "C0001"})

    def test_build_is_deterministic(self):
        again = rp.build(self.out, f"{self.t.name}/pkg2", f"{self.out}/release")
        self.assertEqual({k: v["sha256"] for k, v in again["files"].items()},
                         {k: v["sha256"] for k, v in self.m["files"].items()})


if __name__ == "__main__":
    unittest.main()
