import json
import os
import tempfile
import unittest

from sentinelai.schema import Event, make_event_id, write_jsonl
from sentinelai.timeline import build, build_run, cid_from_cmdline, is_runtime, norm_exe, show

RUN = "e1_test"
CID = "e02e257c27d0" + "a" * 52
S = 1_000_000_000          # 1 s in ns
T0 = 1792519424 * S
_serial = [1000]


def au(t, pid, ppid, exe, cmdline=None, syscall="execve", label="unconfined", key="fileless_exec"):
    _serial[0] += 1
    sec, ms = divmod(int(T0 + t * S) // 1_000_000, 1000)
    raw = f"{RUN}/audit.log:audit({sec}.{ms:03d}:{_serial[0]})"
    return Event(event_id=make_event_id("auditd", RUN, raw), run_id=RUN, source="auditd",
                 ts_ns=(sec * 1000 + ms) * 1_000_000, raw_ref=raw, pid=pid, ppid=ppid, exe=exe,
                 comm=(exe or "?").rsplit("/", 1)[-1][:15], cmdline=cmdline, syscall=syscall,
                 audit_key=key, extra={"apparmor_label": label})


def fa(t, rule, exe=None, cmdline=None, cid=CID[:12], line=[0]):
    line[0] += 1
    raw = f"{RUN}/falco_events.json:line={line[0]}"
    return Event(event_id=make_event_id("falco", RUN, raw), run_id=RUN, source="falco",
                 ts_ns=int(T0 + t * S), raw_ref=raw, exe=exe, cmdline=cmdline, falco_rule=rule,
                 falco_priority="Critical", container_id=cid, in_container=cid is not None)


def scenario():
    shim = "/usr/bin/containerd-shim-runc-v2"
    a = [
        au(-30, 200, 1056, shim, f"{shim} -namespace moby -id {CID} -address /run/containerd/containerd.sock"),
        au(0.00, 100, 99, "/usr/bin/bash", "bash run_e1.sh"),                  # harness (parent unknown)
        au(0.10, 101, 100, "/usr/bin/docker", "docker exec falco-lab-target python3 -c ..."),
        au(0.30, 301, 200, "/usr/local/bin/python3", "python3 -c import os ...", label="docker-default"),
        au(0.31, 301, 200, "/usr/local/bin/python3", "python3 -c import os ...", "memfd_create",
           "docker-default", "fileless_memfd"),
        au(0.32, 301, 200, "/memfd:x (deleted)", "falco_memfd_py memfd_r1_1", "execveat", "docker-default"),
        au(0.40, 302, 301, "/bin/sh", "sh -c id", label="docker-default"),
        au(20.0, 302, 100, "/usr/bin/stat", "stat audit.log"),                  # pid 302 reused on host
        au(21.0, 400, 200, "/usr/bin/runc", f"runc --root /var/run/docker/runtime-runc/moby "
                                            f"--log /run/containerd/io.containerd.runtime.v2.task/moby/{CID}/log.json exec"),
        au(21.1, 401, 400, "/runc", "runc init", label="docker-default"),
        au(21.2, 401, 200, "/usr/bin/curl", "curl -fsS http://x/", label="docker-default"),  # reparented to shim
        au(40.0, 900, 899, "/usr/bin/true", "true", label="docker-default"),   # no lineage
        au(50.0, 601, 555, "/usr/bin/date", "date"),                           # 555 never exec'd
        au(50.5, 602, 555, "/usr/bin/sleep", "sleep 1"),
        au(50.6, 603, 555, "/usr/bin/id", "id", label="docker-default"),       # sibling, other scope
        au(50.7, 555, 100, "/usr/bin/tail", "tail -n1 x"),                     # 555 shows up: adopt
    ]
    f = [
        fa(0.3205, "Fileless execution via memfd_create", exe="memfd:x", cmdline="memfd:x memfd_r1_1"),
        fa(0.35, "Container Run as Root User", exe="/nope", cmdline="nope"),
        fa(500, "Something on host", exe="/usr/bin/zzz", cmdline="zzz", cid=None),
    ]
    return a, f


class TestHelpers(unittest.TestCase):
    def test_helpers(self):
        self.assertEqual(norm_exe("/memfd:x (deleted)"), norm_exe("memfd:x"))
        self.assertTrue(is_runtime("/usr/bin/runc"))
        self.assertTrue(is_runtime("/runc"))
        self.assertTrue(is_runtime("/usr/bin/containerd-shim-runc-v2"))
        self.assertTrue(is_runtime("memfd:runc_cloned:/proc/self/exe"))
        self.assertFalse(is_runtime("/usr/bin/runcible"))
        self.assertEqual(cid_from_cmdline(f"x -id {CID} -address y"), CID)
        self.assertEqual(cid_from_cmdline(f"runc --log /run/x/moby/{CID}/log.json"), CID)
        self.assertIsNone(cid_from_cmdline("docker exec falco-lab-target sh"))


class TestBuildRun(unittest.TestCase):
    def setUp(self):
        a, f = scenario()
        self.procs, self.incs, self.rows, self.anchors, self.st = build_run(RUN, a, f, idle_s=5)
        self.by_pid = {}
        for p in self.procs:
            self.by_pid.setdefault(p.pid, []).append(p)
        self.scope_of = {r[0]: r[3] for r in self.rows}
        self.audit = a

    def test_container_attribution_by_lineage(self):
        p301 = self.by_pid[301][0]
        self.assertEqual(p301.scope, f"container:{CID[:12]}")
        self.assertEqual(p301.container_source, "lineage")
        self.assertIs(p301.root, p301)                         # crossing runtime -> own root
        self.assertEqual(self.by_pid[302][0].root, p301)       # child joins parent's root
        self.assertEqual(self.by_pid[200][0].scope, "host")    # shim = host infrastructure

    def test_runc_init_enters_container(self):
        self.assertEqual(len(self.by_pid[401]), 1)              # reparent runc -> shim: same process
        p401 = self.by_pid[401][0]
        self.assertEqual(p401.reparents[0]["from_ppid"], 400)
        self.assertEqual(self.st["reparented"], 1)
        self.assertEqual(p401.scopes_seen, ["host", f"container:{CID[:12]}"])
        evs = [e for e in self.audit if e.pid == 401]
        self.assertEqual([self.scope_of[e.event_id] for e in evs], ["host", f"container:{CID[:12]}"])

    def test_pid_reuse_time_aware(self):
        inst = self.by_pid[302]
        self.assertEqual(len(inst), 2)
        self.assertEqual(inst[1].scope, "host")
        self.assertEqual(inst[1].parent.pid, 100)
        self.assertEqual(self.st["ppid_change_new_instance"], 1)

    def test_apparmor_fallback(self):
        p900 = self.by_pid[900][0]
        self.assertEqual((p900.scope, p900.container_source), ("container:?", "apparmor_fallback"))

    def test_every_event_in_exactly_one_incident(self):
        ids = [eid for i in self.incs for eid in i["event_ids"]]
        self.assertEqual(sorted(ids), sorted(e.event_id for e in self.audit))
        self.assertEqual(len(ids), len(set(ids)))

    def test_ghost_parent_groups_siblings_and_is_adopted(self):
        ghost = self.by_pid[555]
        self.assertEqual(len(ghost), 1)                         # adopted, not a second instance
        g = ghost[0]
        self.assertFalse(g.ghost)
        self.assertEqual(g.parent.pid, 100)
        self.assertEqual(self.st["ghost_adopted"], 1)
        r601, r602 = self.by_pid[601][0].root, self.by_pid[602][0].root
        self.assertIs(r601, g)
        self.assertIs(r602, g)                                  # siblings share one root
        p603 = self.by_pid[603][0]
        self.assertEqual((p603.scope, p603.container_source), ("container:?", "apparmor_fallback"))
        self.assertIs(p603.root, p603)                          # ghost never lends its scope
        self.assertEqual(self.by_pid[601][0].container_source, "apparmor_fallback")

    def test_idle_split_on_host_root(self):
        harness = self.by_pid[100][0]
        self.assertTrue(harness.root.ghost)                     # harness parent 99 = ghost
        host = [i for i in self.incs if i["root_proc_id"] == harness.root.proc_id]
        self.assertEqual(len(host), 2)                          # t=0..0.1 and t=20 (gap 19.9 s > 5 s)

    def test_falco_anchor_states(self):
        st = {a["rule"]: a for a in self.anchors}
        m = st["Fileless execution via memfd_create"]
        self.assertEqual((m["status"], m["match_on"], m["scope_match"]), ("anchored", "exe", "exact"))
        self.assertEqual(m["proc_id"], self.by_pid[301][0].proc_id)
        self.assertAlmostEqual(m["dt_ms"], -0.5, places=3)
        self.assertEqual(st["Container Run as Root User"]["status"], "unanchored")
        self.assertEqual(st["Container Run as Root User"]["incident_id"], m["incident_id"])
        self.assertEqual(st["Something on host"]["status"], "orphan")
        inc = next(i for i in self.incs if i["incident_id"] == m["incident_id"])
        self.assertEqual(len(inc["falco_alert_ids"]), 2)

    def test_deterministic(self):
        _, f = scenario()
        _, incs2, rows2, _, _ = build_run(RUN, list(reversed(self.audit)), f, idle_s=5)
        self.assertEqual([i["incident_id"] for i in self.incs], [i["incident_id"] for i in incs2])
        self.assertEqual(sorted(self.rows), sorted(rows2))


class TestCli(unittest.TestCase):
    def test_build_and_show(self):
        a, f = scenario()
        with tempfile.TemporaryDirectory() as d:
            ap, fp, out = os.path.join(d, "a.jsonl"), os.path.join(d, "f.jsonl"), os.path.join(d, "tl")
            write_jsonl(ap, a)
            write_jsonl(fp, f)
            summ = build(ap, fp, out, 5.0)
            r = summ["runs"][0]
            self.assertEqual(r["audit_events"], len(a))
            self.assertEqual(r["falco"], {"anchored": 1, "orphan": 1, "unanchored": 1})
            with open(os.path.join(out, "falco_anchors.jsonl")) as fh:
                iid = next(json.loads(l)["incident_id"] for l in fh if '"anchored"' in l)
            txt = show(out, iid)
            self.assertIn("UNTRUSTED", txt)
            self.assertIn("!FALCO Fileless execution via memfd_create", txt)
            self.assertIn("!FALCO (unanchored) Container Run as Root User", txt)
            self.assertIn("pid 302", txt)

    def test_rejects_unsorted_input(self):
        a, _ = scenario()
        other = au(1, 5, 4, "/bin/x")
        other = Event.from_dict({**other.to_dict(), "run_id": "zzz",
                                 "event_id": make_event_id("auditd", "zzz", other.raw_ref)})
        with tempfile.TemporaryDirectory() as d:
            ap = os.path.join(d, "a.jsonl")
            write_jsonl(ap, [a[0], other, a[1]])
            with self.assertRaises(ValueError):
                build(ap, "", os.path.join(d, "o"), 5.0)


if __name__ == "__main__":
    unittest.main()


class TestGhostShim(unittest.TestCase):
    def test_ghost_spawning_runc_becomes_that_containers_shim(self):
        a = [au(0.0, 700, 650, "/usr/bin/runc", f"runc --root /var/run/docker/runtime-runc/moby "
                                                f"--log /run/containerd/io.containerd.runtime.v2.task/moby/{CID}/log.json exec"),
             au(0.2, 701, 650, "/usr/bin/python3", "python3 -c x", label="docker-default"),
             au(0.3, 702, 650, "/usr/bin/id", "id", label="unconfined")]
        procs, _, rows, _, st = build_run(RUN, a, [], idle_s=5)
        scope = {r[0]: r[3] for r in rows}
        self.assertEqual(st["ghost_inferred_runtime"], 1)
        self.assertEqual(scope[a[1].event_id], f"container:{CID[:12]}")     # lineage, not AppArmor
        self.assertEqual(scope[a[2].event_id], f"container:{CID[:12]}")     # even when unconfined
