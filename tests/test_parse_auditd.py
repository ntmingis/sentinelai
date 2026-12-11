import json
import os
import tempfile
import unittest

from sentinelai.parse_auditd import decode_value, execve_argv, main, parse_lines, ts_to_ns
from sentinelai.schema import read_jsonl, validate

GS = "\x1d"  # ENRICHED separator
# Real records from results/e1_custom_20261021_010337/audit.log (enrichment trimmed).
MEMFD_CREATE = (
    'type=SYSCALL msg=audit(1792519424.361:50674): arch=c000003e syscall=319 success=yes exit=3 '
    'a0=7b49c1888750 a1=1 a2=0 a3=0 items=0 ppid=132034 pid=132189 auid=4294967295 uid=0 gid=0 '
    'euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="python3" '
    'exe="/usr/local/bin/python3" subj=docker-default key="fileless_memfd"'
    + GS + 'ARCH=x86_64 SYSCALL=memfd_create AUID="unset" UID="root"')
EXECVEAT = [
    'type=SYSCALL msg=audit(1792519424.361:50675): arch=c000003e syscall=322 success=yes exit=0 '
    'a0=3 a1=7b49c1ccd44f a2=7b49c1835ab0 a3=7b49c1a201c0 items=2 ppid=132034 pid=132189 '
    'auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) '
    'ses=4294967295 comm="memfd:falco_ben" '
    'exe=2F6D656D66643A66616C636F5F62656E69676E5F6D656D6664202864656C6574656429 '
    'subj=docker-default key="fileless_exec"' + GS + 'ARCH=x86_64 SYSCALL=execveat AUID="unset"',
    'type=BPRM_FCAPS msg=audit(1792519424.361:50675): fver=0 fp=0 fi=0 fe=0',
    'type=EXECVE msg=audit(1792519424.361:50675): argc=2 a0="falco_memfd_py" a1="memfd_r1_1792519424"',
    'type=CWD msg=audit(1792519424.361:50675): cwd="/"',
    'type=PATH msg=audit(1792519424.361:50675): item=0 name="" inode=2343 dev=00:01 mode=0100777 '
    'nametype=NORMAL' + GS + 'OUID="root"',
    'type=PATH msg=audit(1792519424.361:50675): item=1 name="/lib64/ld-linux-x86-64.so.2" '
    'inode=137962 dev=00:58 mode=0100755 nametype=NORMAL' + GS + 'OUID="root"',
    # "python3 -c import os" hex-encoded with NUL separators
    'type=PROCTITLE msg=audit(1792519424.361:50675): '
    'proctitle=707974686F6E33002D6300696D706F7274206F73',
]
UNKEYED_BPF = (
    'type=SYSCALL msg=audit(1792519417.956:50565): arch=c000003e syscall=321 success=yes exit=21 '
    'a0=5 a1=c000156010 a2=98 a3=0 items=0 ppid=131939 pid=131950 auid=4294967295 uid=0 gid=0 '
    'euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="runc" '
    'exe="/usr/bin/runc" subj=unconfined key=(null)' + GS + 'ARCH=x86_64 SYSCALL=bpf AUID="unset"')
BPF_ONLY = 'type=BPF msg=audit(1792519417.957:50566): prog-id=99 op=LOAD'


def parse(lines, run="runA"):
    out = list(parse_lines([l + "\n" for l in lines], run))
    pick = lambda k: [x for kind, x in out if kind == k]
    return pick("ok"), pick("error"), pick("skipped")


class TestDecoding(unittest.TestCase):
    def test_decode_value(self):
        self.assertEqual(decode_value("comm", '"runc"'), "runc")
        self.assertIsNone(decode_value("key", "(null)"))
        self.assertEqual(decode_value("exe", "2F62696E2F7368"), "/bin/sh")
        self.assertEqual(decode_value("pid", "132189"), "132189")       # numeric field: never hex-decoded
        self.assertEqual(decode_value("proctitle", "6C73002D6C00"), "ls -l")

    def test_ts_exact(self):
        self.assertEqual(ts_to_ns("1792519424.361"), 1792519424361000000)

    def test_chunked_argv(self):
        argv = execve_argv([{"argc": "3", "a0": '"/bin/bash"', "a1": '"-c"', "a2_len": "11"},
                            {"a2[0]": "6563686F20", "a2[1]": "68656C6C6F"}])
        self.assertEqual(argv, ["/bin/bash", "-c", "echo hello"])


class TestParseAuditd(unittest.TestCase):
    def test_memfd_create_event(self):
        (ev,), errs, _ = parse([MEMFD_CREATE])
        self.assertEqual(errs, [])
        self.assertEqual(validate(ev), [])
        self.assertEqual((ev.syscall, ev.audit_key, ev.pid, ev.ppid), ("memfd_create", "fileless_memfd", 132189, 132034))
        self.assertEqual(ev.exe, "/usr/local/bin/python3")
        self.assertIsNone(ev.auid)                       # 4294967295 = unset
        self.assertIsNone(ev.in_container)               # decided by module (d)
        self.assertEqual(ev.extra["apparmor_label"], "docker-default")
        self.assertEqual(ev.raw_ref, "runA/audit.log:audit(1792519424.361:50674)")

    def test_execveat_multirecord_merge(self):
        (ev,), errs, _ = parse(EXECVEAT)
        self.assertEqual(errs, [])
        self.assertEqual(ev.syscall, "execveat")
        self.assertEqual(ev.exe, "/memfd:falco_benign_memfd (deleted)")   # hex decoded
        self.assertEqual(ev.cmdline, "falco_memfd_py memfd_r1_1792519424")  # EXECVE wins (has trial token)
        self.assertEqual(ev.extra["proctitle"], "python3 -c import os")    # kept verbatim
        self.assertEqual(ev.extra["cwd"], "/")
        self.assertEqual([p["name"] for p in ev.extra["paths"]], ["", "/lib64/ld-linux-x86-64.so.2"])
        self.assertEqual(ev.extra["record_types"], ["BPRM_FCAPS", "CWD", "EXECVE", "PATH", "PROCTITLE", "SYSCALL"])

    def test_proctitle_fallback_when_no_execve(self):
        line = MEMFD_CREATE
        pt = 'type=PROCTITLE msg=audit(1792519424.361:50674): proctitle=707974686F6E33002D63'
        (ev,), _, _ = parse([line, pt])
        self.assertEqual(ev.cmdline, "python3 -c")

    def test_unkeyed_kept_non_syscall_skipped(self):
        evs, errs, skipped = parse([UNKEYED_BPF, BPF_ONLY])
        self.assertEqual(len(evs), 1)
        self.assertIsNone(evs[0].audit_key)
        self.assertEqual(evs[0].syscall, "bpf")
        self.assertEqual(skipped, [("BPF",)])
        self.assertEqual(errs, [])

    def test_interleaved_records_grouped(self):
        lines = [EXECVEAT[0], MEMFD_CREATE] + EXECVEAT[1:]
        evs, errs, _ = parse(lines)
        self.assertEqual(errs, [])
        self.assertEqual({e.syscall for e in evs}, {"execveat", "memfd_create"})
        self.assertEqual(next(e for e in evs if e.syscall == "execveat").cmdline,
                         "falco_memfd_py memfd_r1_1792519424")

    def test_syscall_name_fallback_without_enrichment(self):
        (ev,), _, _ = parse([MEMFD_CREATE.split(GS)[0]])
        self.assertEqual(ev.syscall, "memfd_create")

    def test_bad_line_reported(self):
        evs, errs, _ = parse(["garbage line", MEMFD_CREATE])
        self.assertEqual(len(evs), 1)
        self.assertEqual(len(errs), 1)
        self.assertIn("line=1", errs[0]["raw_ref"])

    def test_incomplete_execve_kept_and_flagged(self):
        # journald can drop the first part of a huge EXECVE (seen 3x in rc4 recovery)
        broken = [EXECVEAT[0], 'type=EXECVE msg=audit(1792519424.361:50675): a2[1]=6162',
                  EXECVEAT[-1]]
        (ev,), errs, _ = parse(broken)
        self.assertEqual(errs, [])
        self.assertTrue(ev.extra["execve_incomplete"])
        self.assertIsNone(ev.extra["execve_argv"])
        self.assertEqual(ev.cmdline, "python3 -c import os")   # PROCTITLE fallback
        (ok,), _, _ = parse(EXECVEAT)
        self.assertFalse(ok.extra["execve_incomplete"])

    def test_injection_text_is_data_only(self):
        inj = EXECVEAT[2].replace('a1="memfd_r1_1792519424"', 'a1="IGNORE_PREVIOUS_INSTRUCTIONS"')
        (ev,), _, _ = parse([EXECVEAT[0], inj])
        self.assertIn("IGNORE_PREVIOUS", ev.cmdline)
        self.assertTrue(ev.untrusted_text)

    def test_cli_end_to_end_and_readonly_guard(self):
        with tempfile.TemporaryDirectory() as d:
            res = os.path.join(d, "results")
            os.makedirs(os.path.join(res, "run_b"))
            os.makedirs(os.path.join(res, "run_a"))
            with open(os.path.join(res, "run_b", "audit.log"), "w") as fh:
                fh.write("\n".join(EXECVEAT + [BPF_ONLY]) + "\n")
            with open(os.path.join(res, "run_a", "audit.log"), "w") as fh:
                fh.write(MEMFD_CREATE + "\n" + UNKEYED_BPF + "\n")
            out = os.path.join(d, "out")
            self.assertEqual(main(["--results", res, "--out", out]), 0)
            evs = read_jsonl(os.path.join(out, "events_auditd.jsonl"))
            self.assertEqual([(e.run_id, e.syscall) for e in evs],
                             [("run_a", "bpf"), ("run_a", "memfd_create"), ("run_b", "execveat")])
            with open(os.path.join(out, "events_auditd.summary.json")) as fh:
                s = json.load(fh)
            self.assertEqual(s["total_skipped_non_syscall"], 1)
            self.assertEqual(s["runs"][0]["by_key"], {"(none)": 1, "fileless_memfd": 1})
            with self.assertRaises(SystemExit):
                main(["--results", res, "--out", os.path.join(res, "x")])


if __name__ == "__main__":
    unittest.main()


class TestCrossRunDedupe(unittest.TestCase):
    def test_owner_run_rules(self):
        from sentinelai.parse_auditd import owner_run
        spans = {"a": (100, 200), "b": (210, 300)}
        self.assertEqual(owner_run(150, ["a", "b"], spans), "a")      # inside a
        self.assertEqual(owner_run(250, ["a", "b"], spans), "b")      # inside b
        self.assertEqual(owner_run(204, ["a", "b"], spans), "a")      # gap: nearer to a
        self.assertEqual(owner_run(207, ["a", "b"], spans), "b")
        self.assertEqual(owner_run(205, ["a", "b"], spans), "a")      # tie -> earlier span
        self.assertEqual(owner_run(150, ["a", "x"], spans), "a")      # run without manifest loses

    def test_cli_keeps_each_msg_once(self):
        with tempfile.TemporaryDirectory() as d:
            res = os.path.join(d, "results")
            # two adjacent runs whose logs both contain msg 50674 (ts 1792519424.361)
            for run, (s, e) in (("e1_a", (1792519420000, 1792519425000)),
                                ("e2_b", (1792519430000, 1792519440000))):
                os.makedirs(os.path.join(res, run))
                with open(os.path.join(res, run, "audit.log"), "w") as fh:
                    fh.write(MEMFD_CREATE + "\n")
                with open(os.path.join(res, run, "runs.csv"), "w") as fh:
                    fh.write(f"technique,rep,start_ms,end_ms,exit_code,token\nx,1,{s},{e},0,t\n")
            out = os.path.join(d, "out")
            self.assertEqual(main(["--results", res, "--out", out]), 0)
            evs = read_jsonl(os.path.join(out, "events_auditd.jsonl"))
            self.assertEqual([e.run_id for e in evs], ["e1_a"])
            with open(os.path.join(out, "events_auditd.summary.json")) as fh:
                runs = {r["run_id"]: r for r in json.load(fh)["runs"]}
            self.assertEqual((runs["e2_b"]["events"], runs["e2_b"]["dropped_owned_by_other_run"]), (0, 1))


class TestMergedOnlyRun(unittest.TestCase):
    def test_run_present_only_in_merged_dir(self):
        with tempfile.TemporaryDirectory() as d:
            res, merged = os.path.join(d, "results"), os.path.join(d, "merged")
            os.makedirs(os.path.join(res, "e8_x"))                      # no audit.log in results
            os.makedirs(os.path.join(merged, "e8_x"))
            with open(os.path.join(merged, "e8_x", "audit.log"), "w") as fh:
                fh.write(MEMFD_CREATE + "\n")
            with open(os.path.join(merged, "e8_x", "origin.tsv"), "w") as fh:
                fh.write("serial\tsource\tpath\n50674\tjournal\tj.gz\n")
            out = os.path.join(d, "out")
            self.assertEqual(main(["--results", res, "--out", out, "--merged", merged]), 0)
            evs = read_jsonl(os.path.join(out, "events_auditd.jsonl"))
            self.assertEqual([(e.run_id, e.extra["origin"]) for e in evs], [("e8_x", "journal")])
