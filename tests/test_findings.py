"""D-076: DetectionFinding store + read-only `get_findings` intent (synthetic out/ tree)."""
import json
import os
import tempfile
import unittest

from sentinelai import agent_contracts as AC
from sentinelai import executor as X
from sentinelai import findings_store as F
from sentinelai import policy as P

RUN = "e1_custom_a"
INC, INC2 = "a" * 16, "b" * 16
E1, E2, EF, EL = "1" * 40, "2" * 40, "3" * 40, "4" * 40
W1, W2 = f"{RUN}/container:c1/10", f"{RUN}/container:c1/11"


def jl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.writelines(json.dumps(r) + "\n" for r in rows)


def tree(root):
    out = os.path.join(root, "out")
    inc = lambda i, evs, al: {"incident_id": i, "run_id": RUN, "scope": "container:c1", "t_start_ns": 1, "t_end_ns": 2,
                              "n_events": len(evs), "proc_ids": [], "syscalls": {}, "audit_keys": {},
                              "event_ids": evs, "falco_alert_ids": al}
    jl(os.path.join(out, "timeline", "incidents.jsonl"), [inc(INC, [E1], [EF, EL]), inc(INC2, [E2], [])])
    open(os.path.join(out, "timeline", "processes.jsonl"), "w").close()
    ev = lambda e, src, rule=None, pr=None: {"event_id": e, "run_id": RUN, "source": src, "ts_ns": 5, "raw_ref": "x",
                                             "falco_rule": rule, "falco_priority": pr, "exe": "x", "comm": "x",
                                             "cmdline": "x", "syscall": "execve", "audit_key": None}
    jl(os.path.join(out, "events_auditd.jsonl"), [ev(E1, "auditd"), ev(E2, "auditd")])
    jl(os.path.join(out, "events_falco.jsonl"), [ev(EF, "falco", "Fileless execution via memfd_create", "Critical"),
                                                 ev(EL, "falco", "LAB memfd exec masquerading as runc clone", "Warning")])
    os.makedirs(os.path.join(out, "models"))
    with open(os.path.join(out, "models", "scores.csv"), "w") as fh:
        fh.write("window_id,role,alert__baseline_rule,alert__iforest__pre_e4,score__baseline_rule,score__iforest__pre_e4\n"
                 f"{W1},val,1,1,2.0,0.71\n{W2},val,0,0,0.0,0.30\n")
    with open(os.path.join(out, "models", "models_manifest.json"), "w") as fh:
        json.dump({"models": {"iforest__pre_e4": {"threshold": 0.6}}}, fh)
    os.makedirs(os.path.join(out, "sigma"))
    with open(os.path.join(out, "sigma", "hits.tsv"), "w") as fh:
        fh.write(f"rule\twindow_id\nmemfd_exec\t{W1}\n")
    os.makedirs(os.path.join(out, "features"))
    with open(os.path.join(out, "features", "window_events.tsv"), "w") as fh:
        fh.write(f"window_id\tevent_id\n{W1}\t{E1}\n{W1}\t{E2}\n{W2}\t{E2}\n")
    with open(os.path.join(out, "timeline", "event_assign.tsv"), "w") as fh:
        fh.write(f"event_id\tproc_id\tincident_id\tscope\n{E1}\tp\t{INC}\tc\n{E2}\tp\t{INC2}\tc\n")
    return out


class TestStore(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = tree(t.name)

    def test_findings_kinds_semantics_and_contract(self):
        rows = F.build(self.out)
        self.assertEqual(rows, F.build(self.out))                       # deterministic
        for r in rows:
            self.assertEqual(AC.validate("DetectionFinding", r), [], r)
        by = {(r["incident_id"], r["detector"]) for r in rows}
        self.assertEqual(by, {(INC, "falco"), (INC, "baseline_rule"), (INC, "iforest__pre_e4"), (INC, "sigma:memfd_exec"),
                              (INC2, "baseline_rule"), (INC2, "iforest__pre_e4"), (INC2, "sigma:memfd_exec")})
        an = [r for r in rows if r["kind"] == "anomaly_score"]
        self.assertTrue(an and all("NOT evidence" in r["semantics"] and r["threshold"] == 0.6 for r in an))
        lab = [r for r in rows if r["detector"] == "falco"]
        self.assertEqual(sorted((r["rule"].startswith("LAB "), r["design_aware"]) for r in lab), [(False, False), (True, True)])
        self.assertFalse(any(r["window_id"] == W2 for r in rows))       # W2 did not alert

    def test_no_sigma_hits_file_is_fine(self):
        os.remove(os.path.join(self.out, "sigma", "hits.tsv"))
        self.assertFalse(any(r["detector"].startswith("sigma:") for r in F.build(self.out)))

    def test_cli_writes_store(self):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(F.main(["--out-root", self.out]), 0)
        self.assertTrue(os.path.exists(os.path.join(self.out, "findings", "findings.jsonl")))


class TestIntent(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = tree(t.name)
        rows = F.build(self.out)
        jl(os.path.join(self.out, "findings", "findings.jsonl"), rows)
        sdir = os.path.join(self.out, "agent_runs", "s1")
        sess = P.load_session({"session_id": "s1", "scope": {"run_ids": [RUN]}}, {RUN: "val"})
        guard = X.Guard([self.out], sdir)
        self.data = X.ScopeData.load(guard, self.out, sess.run_ids)
        idx = P.ScopeIndex(frozenset({RUN}), {i: RUN for i in self.data.incidents}, {e: RUN for e in self.data.events}, {})
        self.ex = X.Executor(P.PolicyEngine(sess, idx, P.DecisionLog(os.path.join(sdir, "d.jsonl"), clock=None)),
                             self.data, guard, sdir, type("R", (), {"redact_event": staticmethod(lambda e: e)})())

    def call(self, **args):
        return self.ex.run({"intent": "get_findings", "args": args})

    def test_allowed_wrapped_and_limited(self):
        r = self.call(incident_id=INC)
        self.assertTrue(r["ok"])
        self.assertTrue(r["result"]["untrusted"])
        self.assertEqual(r["result"]["source"], "findings")
        self.assertEqual(len(r["result"]["data"]), len(self.data.findings[INC]))
        self.assertEqual(len(self.call(incident_id=INC, limit=1)["result"]["data"]), 1)

    def test_denied_cases(self):
        self.assertEqual(self.call(incident_id="f" * 16)["reason"], "OUT_OF_SCOPE")
        self.assertEqual(self.call()["reason"], "BAD_ARG")
        self.assertEqual(self.call(incident_id=INC, limit=500)["reason"], "BAD_ARG")
        self.assertEqual(self.call(incident_id=INC, path="/etc/passwd")["reason"], "BAD_ARG")

    def test_missing_store_means_no_findings(self):
        os.remove(os.path.join(self.out, "findings", "findings.jsonl"))
        d = X.ScopeData.load(X.Guard([self.out], self.out), self.out, frozenset({RUN}))
        self.assertEqual(d.findings, {})

    def test_policy_registers_resource(self):
        self.assertIn("findings", P.READ_RESOURCES)
        self.assertEqual(P.INTENTS["get_findings"].reads, ("findings",))
        self.assertEqual(len(P.INTENTS), 14)


if __name__ == "__main__":
    unittest.main()
