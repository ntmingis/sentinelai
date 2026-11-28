import csv
import json
import os
import tempfile
import unittest

from sentinelai import ground_truth as gt
from sentinelai import timeline
from sentinelai.schema import Event, make_event_id, write_jsonl

S = 1_000_000_000
T0 = 1792519424            # epoch seconds of t=0
CID = "e02e257c27d0" + "b" * 52
SHIM = "/usr/bin/containerd-shim-runc-v2"
E1 = "e1_custom_20261021_000000_t"
E2 = "e2_default_20261021_000100"


class Mk:
    def __init__(self):
        self.serial = 5000

    def ev(self, run, t, pid, ppid, exe, cmdline, label="unconfined", syscall="execve"):
        self.serial += 1
        sec, ms = divmod(int((T0 + t) * 1000), 1000)
        raw = f"{run}/audit.log:audit({sec}.{ms:03d}:{self.serial})"
        return Event(event_id=make_event_id("auditd", run, raw), run_id=run, source="auditd",
                     ts_ns=(sec * 1000 + ms) * 1_000_000, raw_ref=raw, pid=pid, ppid=ppid, exe=exe,
                     cmdline=cmdline, syscall=syscall, extra={"apparmor_label": label})


def tok(tech, t):
    return f"{tech}_r1_{T0 + t}"


def build_fixture(d):
    m = Mk()
    res = os.path.join(d, "results")
    for r in (E1, E2):
        os.makedirs(os.path.join(res, r))
    with open(os.path.join(res, E1, "runs.csv"), "w") as fh:
        fh.write("technique,rep,start_ms,end_ms,exit_code,token,audit_lost_delta\n")
        for tech, t0, code in (("memfd", 0, 0), ("shm_host", 10, 0), ("shm_ctr", 20, 126),
                               ("e4_python_stdin", 30, 0)):
            fh.write(f"{tech},1,{(T0 + t0) * 1000},{(T0 + t0 + 5) * 1000},{code},{tok(tech, t0)},0\n")
    with open(os.path.join(res, E2, "e2_runs.csv"), "w") as fh:
        fh.write("workload,round,start_ms,end_ms,exit_code,units\n")
        fh.write(f"python,1,{T0 * 1000},{(T0 + 5) * 1000},0,1\n")   # same NAME as an E1 technique
    dl = "docker-default"
    e1 = [
        m.ev(E1, -30, 200, 1056, SHIM, f"{SHIM} -namespace moby -id {CID} -address x"),
        m.ev(E1, -1, 100, 99, "/usr/bin/bash", "bash run_e1.sh"),
        # memfd: host launcher + container process, both carry the token
        m.ev(E1, 0.1, 101, 100, "/usr/bin/docker", f"docker exec t python3 -c ... {tok('memfd', 0)}"),
        m.ev(E1, 0.3, 301, 200, "/usr/local/bin/python3", f"python3 -c ... ['x','{tok('memfd', 0)}']", dl),
        m.ev(E1, 2.0, 310, 200, "/usr/bin/true", "true", dl),              # in window, unlinked
        # shm_host on the HOST: cp (no token) / exec (token) / child / rm
        m.ev(E1, 10.1, 120, 100, "/usr/bin/cp", "cp /bin/echo /dev/shm/x"),
        m.ev(E1, 10.2, 121, 100, "/dev/shm/x", f"/dev/shm/x {tok('shm_host', 10)}"),
        m.ev(E1, 10.3, 122, 121, "/usr/bin/id", "id"),
        m.ev(E1, 10.4, 123, 100, "/usr/bin/rm", "rm -f /dev/shm/x"),
        # shm_ctr: blocked
        m.ev(E1, 20.3, 330, 200, "/usr/bin/bash", f"bash -c cp ... _ {tok('shm_ctr', 20)}", dl),
        # e4_python_stdin: no token anywhere -> time window
        m.ev(E1, 30.1, 140, 100, "/usr/bin/docker", "docker exec -i t python3 -"),
        m.ev(E1, 30.3, 340, 200, "/usr/local/bin/python3", "python3 -", dl),
        # background container activity far from every trial
        m.ev(E1, 100, 350, 200, "/usr/bin/sleep", "sleep infinity", dl),
    ]
    e2 = [
        m.ev(E2, -30, 500, 1056, SHIM, f"{SHIM} -namespace moby -id {CID} -address x"),
        m.ev(E2, 1.0, 501, 500, "/usr/local/bin/python3", "python3 app.py", dl),
        m.ev(E2, 50, 502, 500, "/usr/bin/true", "true", dl),
        m.ev(E2, 1.5, 600, 99, "/usr/bin/docker", "docker exec web python3 app.py"),
    ]
    audit = sorted(e1, key=lambda e: e.ts_ns) + sorted(e2, key=lambda e: e.ts_ns)
    out = os.path.join(d, "out")
    os.makedirs(out)
    ap, fp = os.path.join(out, "a.jsonl"), os.path.join(out, "f.jsonl")
    write_jsonl(ap, audit)
    write_jsonl(fp, [])
    timeline.build(ap, fp, os.path.join(out, "tl"), 5.0)

    cfg = os.path.join(d, "cfg")
    os.makedirs(cfg)
    with open(os.path.join(cfg, "catalog.csv"), "w") as fh:
        fh.write("technique,tech_id,expected_scope,executes,source\n"
                 "memfd,T1,container,yes,x\nshm_host,T2-host,host,yes,x\n"
                 "shm_ctr,T2-ctr,container,no,x\ne4_python_stdin,E4-T4b,container,yes,x\n")
    with open(os.path.join(cfg, "families.csv"), "w") as fh:
        fh.write("family,group,variant_ids\nmemfd,A,T1\n/dev/shm,A,T2-host T2-ctr\n"
                 "interpreter (argv/stdin),A,E4-T4b\n")
    with open(os.path.join(cfg, "novelty.csv"), "w") as fh:
        fh.write("variant,technique,class_p0\nE4-T4b,e4_python_stdin,strict_unseen\n")
    return res, cfg, out, {(e.run_id, e.cmdline): e.event_id for e in audit}


class TestHelpers(unittest.TestCase):
    def test_mask_tokens(self):
        self.assertEqual(gt.mask_tokens("x memfd_r1_1792519424 y e4_curl_sh_r5_1792520000"),
                         "x <TOKEN> y <TOKEN>")
        self.assertEqual(gt.mask_tokens("falco_shm_test_131690"), "falco_shm_test_131690")
        self.assertIsNone(gt.mask_tokens(None))

    def test_parse_run_id(self):
        self.assertEqual(gt.parse_run_id("e1_default_20261104_194512_rc4_e6comm"),
                         {"experiment": "e1", "ruleset": "default", "run_tag": "rc4_e6comm"})
        self.assertEqual(gt.parse_run_id("e2_custom_20261021_012710")["run_tag"], "main")


class TestGroundTruth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        res, cfg, out, cls.eid = build_fixture(d)
        cls.gtdir = os.path.join(out, "gt")
        cls.summary = gt.build(res, os.path.join(cfg, "catalog.csv"), os.path.join(cfg, "families.csv"),
                               os.path.join(cfg, "novelty.csv"), os.path.join(out, "a.jsonl"),
                               os.path.join(out, "tl"), cls.gtdir)
        with open(os.path.join(cls.gtdir, "trials.csv")) as fh:
            cls.trials = {r["trial_id"]: r for r in csv.DictReader(fh)}
        with open(os.path.join(cls.gtdir, "event_labels.tsv")) as fh:
            next(fh)
            cls.ev = {l.split("\t")[0]: l.rstrip("\n").split("\t")[2:] for l in fh}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lab(self, cmd_prefix, run=E1):
        eid = next(v for (r, k), v in self.eid.items() if r == run and k.startswith(cmd_prefix))
        return self.ev[eid][0]

    def test_trial_table(self):
        t = self.trials[f"{E1}:memfd:r1"]
        self.assertEqual((t["label"], t["tech_id"], t["family"], t["novelty"], t["link_method"]),
                         ("attack", "T1", "memfd", "known", "token"))
        self.assertEqual(self.trials[f"{E1}:e4_python_stdin:r1"]["novelty"], "strict_unseen")
        self.assertEqual(self.trials[f"{E1}:shm_ctr:r1"]["label"], "attempted_blocked")
        self.assertEqual(self.trials[f"{E1}:e4_python_stdin:r1"]["link_method"], "time_window")
        # E2 'python' workload must not collide with the E1 'python' technique
        self.assertEqual(self.trials[f"{E2}:python:r1"]["technique_key"], "e2:python")
        self.assertEqual(self.trials[f"{E2}:python:r1"]["label"], "benign")

    def test_container_labels(self):
        self.assertEqual(self.lab("python3 -c ..."), "attack")          # token-linked
        self.assertEqual(self.lab("docker exec t python3 -c"), "harness")  # host launcher with token
        self.assertEqual(self.lab("true"), "unlabeled")                 # in trial window, unlinked
        self.assertEqual(self.lab("bash -c cp"), "attempted_blocked")
        self.assertEqual(self.lab("python3 -"), "attack")               # time-window fallback
        self.assertEqual(self.lab("sleep infinity"), "benign")

    def test_host_technique_splits_harness(self):
        self.assertEqual(self.lab("/dev/shm/x"), "attack")
        self.assertEqual(self.lab("id"), "attack")                      # descendant of token proc
        self.assertEqual(self.lab("cp /bin/echo"), "harness")
        self.assertEqual(self.lab("rm -f"), "harness")

    def test_negative_sources(self):
        neg = self.summary["incident_negative_source"]
        self.assertEqual(neg, {"e1_background": 1, "e2_background": 1, "e2_workload": 1})
        eid = self.eid[(E2, "python3 app.py")]
        self.assertEqual(self.lab("true", E2), "benign")
        self.assertEqual(self.ev[eid], ["benign", f"{E2}:python:r1", "e2_workload"])

    def test_no_problems_and_full_coverage(self):
        self.assertEqual(self.summary["problems"], [])
        self.assertEqual(len(self.ev), len(self.eid))

    def test_catalog_guard(self):
        d = self.tmp.name
        bad = os.path.join(d, "bad.csv")
        with open(bad, "w") as fh:
            fh.write("technique,tech_id,expected_scope,executes,source\nmemfd,T9,container,yes,x\n")
        with self.assertRaises(ValueError):
            gt.load_catalog(bad, os.path.join(d, "cfg", "families.csv"), os.path.join(d, "cfg", "novelty.csv"))


if __name__ == "__main__":
    unittest.main()


class TestE8(unittest.TestCase):
    SEL = {"T1059.004#12": {"primary_fileless": "yes", "family": "pipe-to-shell"},
           "syscall.ExecutionFromDevShm": {"primary_fileless": "yes", "family": "devshm"},
           "T1059.006#4": {"primary_fileless": "yes", "family": "interpreter"},
           "T1059.004#13": {"primary_fileless": "no", "family": "discovery"}}

    def row(self, tid, code=0, cont="falco-lab-target"):
        return {"test_id": tid, "rep": "1", "container": cont, "start_ms": "1000", "end_ms": "2000",
                "exit_code": str(code)}

    def test_prereg_labels(self):
        m = gt.parse_run_id("e8_default_20261104T135752Z")
        lab = lambda tid, code=0, noexec=False: gt.e8_trial(self.row(tid, code), "e8_r", m, self.SEL, noexec)["label"]
        self.assertEqual(lab("T1059.004#12"), "attack")
        self.assertEqual(lab("T1059.004#12", 1), "attempted_failed")
        self.assertEqual(lab("T1059.006#4", 124), "attack")                 # pty timeout accepted
        self.assertEqual(lab("syscall.ExecutionFromDevShm", 0, True), "attempted_blocked")
        self.assertEqual(lab("syscall.ExecutionFromDevShm", 0, False), "attack")
        self.assertEqual(lab("T1059.004#13"), "out_of_family")
        t = gt.e8_trial(self.row("T1059.004#12"), "e8_r", m, self.SEL, False)
        self.assertEqual((t["tech_id"], t["novelty"], t["end_pad_ns"]), ("E8:T1059.004#12", "independent_external", 2 * 10**9))
        with self.assertRaises(ValueError):
            gt.e8_trial(self.row("T9999"), "e8_r", m, self.SEL, False)

    def test_docker_target(self):
        self.assertEqual(gt.docker_target("docker exec falco-lab-target sh -c id"), "falco-lab-target")
        self.assertEqual(gt.docker_target("docker exec -i -e LD_PRELOAD=/x.so falco-lab-client env"), "falco-lab-client")
        self.assertEqual(gt.docker_target("/usr/bin/docker run --rm --name falco-lab-e8-ldso img sh"), "falco-lab-e8-ldso")
        self.assertEqual(gt.docker_target("docker run --name=x img"), "x")
        self.assertIsNone(gt.docker_target("docker ps --no-trunc"))
        self.assertIsNone(gt.docker_target("bash run.sh"))

    def test_container_name_map_votes(self):
        m = Mk()
        a = [m.ev("r", 0.0, 10, 1, "/usr/bin/docker", "docker exec tgt id"),
             m.ev("r", 5.0, 11, 1, "/usr/bin/docker", "docker exec tgt id"),
             m.ev("r", 9.0, 12, 1, "/usr/bin/docker", "docker exec cli curl x")]
        inc = [{"t_start_ns": int((T0 + 0.3) * S), "scope": "container:aaa"},
               {"t_start_ns": int((T0 + 5.2) * S), "scope": "container:aaa"},
               {"t_start_ns": int((T0 + 9.1) * S), "scope": "container:bbb"},
               {"t_start_ns": int((T0 + 9.05) * S), "scope": "container:?"}]   # generic bucket never votes
        nm, votes = gt.container_name_map(a, inc)
        self.assertEqual(nm, {"tgt": "aaa", "cli": "bbb"})
        self.assertEqual(votes["tgt"], {"aaa": 2})
