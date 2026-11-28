import gzip
import json
import os
import tempfile
import unittest

from sentinelai.parse_auditd import main as parse_main
from sentinelai.recover_audit import journal_to_line, load_auditlog, main, merge
from sentinelai.schema import read_jsonl


def sc(sec, serial, pid=10, extra=""):
    return (f'type=SYSCALL msg=audit({sec}.000:{serial}): arch=c000003e syscall=59 success=yes exit=0 '
            f'items=0 ppid=1 pid={pid} auid=4294967295 uid=0 comm="x" exe="/bin/x" subj=unconfined '
            f'key="fileless_exec"{extra}')


def ex(sec, serial):
    return f'type=EXECVE msg=audit({sec}.000:{serial}): argc=1 a0="x"'


def jrec(sec, serial, line):
    """journald JSON as journalctl -o json writes it (no ENRICHED part)."""
    typ, body = line.split(" msg=")[0][5:], line.split("): ", 1)[1].split("\x1d")[0]
    return json.dumps({"MESSAGE": f"{typ} {body}", "_AUDIT_ID": str(serial),
                       "_AUDIT_TYPE_NAME": typ, "_SOURCE_REALTIME_TIMESTAMP": str(sec * 1_000_000)})


class TestMergeLogic(unittest.TestCase):
    def test_journal_to_line_roundtrip(self):
        serial, ts, line = journal_to_line(json.loads(jrec(100, 7, sc(100, 7))))
        self.assertEqual((serial, ts), (7, 100_000))
        self.assertTrue(line.startswith("type=SYSCALL msg=audit(100.000:7): arch="))
        self.assertIsNone(journal_to_line({"MESSAGE": None, "_AUDIT_ID": "1"}))

    def test_fill_gap_prefer_snapshot_replace_incomplete(self):
        snap = load_auditlog([sc(100, 1, extra="\x1dSYSCALL=execve"), ex(100, 1),
                              sc(101, 2)])                       # serial 2 cut (EXECVE missing)
        jour = load_auditlog([sc(100, 1), ex(100, 1), sc(101, 2), ex(101, 2),
                              sc(102, 3), ex(102, 3)])           # 3 = gap
        merged, origin, st = merge([("snapshot", "S", snap), ("journal", "J", jour)])
        self.assertEqual(sorted(merged), [1, 2, 3])
        self.assertEqual(origin[1][0], "snapshot")              # tie -> priority (keeps ENRICHED)
        self.assertIn("SYSCALL=execve", merged[1][1][0])
        self.assertEqual(origin[2][0], "journal")               # incomplete -> replaced
        self.assertEqual(st["replaced_incomplete"], [2])
        self.assertEqual(origin[3][0], "journal")
        self.assertEqual(st["overlap_identical"], 1)            # serial 1 identical after norm
        self.assertEqual(st["serials_missing_everywhere"], 0)

    def test_ts_conflict_keeps_priority(self):
        snap = load_auditlog([sc(100, 5)])
        other = load_auditlog([sc(900, 5), ex(900, 5)])         # same serial, other time = reuse
        merged, origin, st = merge([("snapshot", "S", snap), ("rotated", "R", other)])
        self.assertEqual(origin[5][0], "snapshot")
        self.assertEqual(st["ts_conflicts"], [5])

    def test_missing_serials_counted_and_window_filter(self):
        rec = load_auditlog([sc(100, 1), sc(500, 2), sc(101, 4)], window=(90, 200))
        self.assertEqual(sorted(rec), [1, 4])
        _, _, st = merge([("snapshot", "S", rec)])
        self.assertEqual(st["serials_missing_everywhere"], 2)


class TestEndToEnd(unittest.TestCase):
    def test_cli_recover_then_parse(self):
        with tempfile.TemporaryDirectory() as d:
            res, rec = os.path.join(d, "results"), os.path.join(d, "rec")
            run = "e1_x"
            os.makedirs(os.path.join(res, run))
            os.makedirs(os.path.join(rec, "journal"))
            os.makedirs(os.path.join(rec, "rotated"))
            with open(os.path.join(res, run, "audit.log"), "w") as fh:
                fh.write("\n".join([sc(100, 1), ex(100, 1), sc(300, 9)]) + "\n")
            with open(os.path.join(res, run, "runs.csv"), "w") as fh:
                fh.write("technique,rep,start_ms,end_ms,exit_code,token\n"
                         "a,1,99000,101000,0,t1\nb,1,199000,201000,0,t2\nc,1,299000,301000,0,t3\n")
            with gzip.open(os.path.join(rec, "journal", f"{run}.audit_journal.json.gz"), "wt") as fh:
                fh.write(jrec(200, 5, sc(200, 5)) + "\n" + jrec(200, 5, ex(200, 5)) + "\n{bad\n")
            with open(os.path.join(rec, "rotated", "audit.log.2"), "w") as fh:
                fh.write(sc(250, 7) + "\n" + sc(9999, 8) + "\n")   # 8 outside window
            with open(os.path.join(rec, "windows.tsv"), "w") as fh:
                fh.write(f"{run}\t50\t400\n")
            out = os.path.join(d, "merged")

            self.assertEqual(main(["--results", res, "--recovery", rec, "--out", out]), 0)
            with open(os.path.join(out, run, "recovery_report.json")) as fh:
                r = json.load(fh)
            self.assertEqual(r["trial_coverage_before"], [2, 3])
            self.assertEqual(r["trial_coverage_after"], [3, 3])
            self.assertEqual(r["chosen_from"], {"snapshot": 2, "journal": 1, "rotated": 1})
            self.assertEqual(r["journal_unparsed"], 1)

            pout = os.path.join(d, "pout")
            self.assertEqual(parse_main(["--results", res, "--out", pout, "--merged", out]), 0)
            evs = read_jsonl(os.path.join(pout, "events_auditd.jsonl"))
            self.assertEqual([(e.ts_ns // 10**9, e.extra["origin"]) for e in evs],
                             [(100, "snapshot"), (200, "journal"), (250, "rotated"), (300, "snapshot")])
            self.assertEqual(evs[1].raw_ref, f"{run}/audit.log:audit(200.000:5)")
            self.assertEqual(evs[1].syscall, "execve")             # no ENRICHED -> nr fallback
            self.assertEqual(evs[1].cmdline, "x")

            with self.assertRaises(SystemExit):
                main(["--results", res, "--recovery", rec, "--out", os.path.join(rec, "o")])


if __name__ == "__main__":
    unittest.main()


class TestJournalOnlyRun(unittest.TestCase):
    def test_run_without_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            res, rec = os.path.join(d, "runs_out"), os.path.join(d, "rec")
            run = "e8_default_20261104T135752Z"
            os.makedirs(os.path.join(res, run))
            os.makedirs(os.path.join(rec, "journal"))
            with open(os.path.join(res, run, "runs.csv"), "w") as fh:
                fh.write("test_id,rep,container,start_ms,end_ms,exit_code\nT1,1,c,199000,201000,0\n")
            with gzip.open(os.path.join(rec, "journal", f"{run}.audit_journal.json.gz"), "wt") as fh:
                fh.write(jrec(200, 5, sc(200, 5)) + "\n")
            with open(os.path.join(rec, "windows.tsv"), "w") as fh:
                fh.write(f"{run}\t100\t300\n")
            out = os.path.join(d, "m")
            self.assertEqual(main(["--results", res, "--recovery", rec, "--out", out]), 0)
            with open(os.path.join(out, run, "recovery_report.json")) as fh:
                r = json.load(fh)
            self.assertEqual((r["trial_coverage_before"], r["trial_coverage_after"]), ([0, 1], [1, 1]))
            self.assertEqual(r["chosen_from"], {"journal": 1})
