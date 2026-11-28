"""D-061 part 2: agent contracts validate; Report -> Incident -> Event -> raw line trace (synthetic tree)."""
import copy
import json
import os
import tempfile
import unittest

from sentinelai import agent_contracts as C
from sentinelai import executor as X
from sentinelai import policy as P

RUN = "e1_custom_a"
INC, INC2 = "a" * 16, "c" * 16
EV1, EV2, EVF, EVX = "1" * 40, "2" * 40, "3" * 40, "9" * 40


class Plain:
    def redact_event(self, ev):
        return ev


def ev(eid, ref, src="auditd"):
    return {"event_id": eid, "run_id": RUN, "source": src, "ts_ns": 1, "raw_ref": ref, "exe": "x", "comm": "x",
            "cmdline": "c", "syscall": "execve", "audit_key": None, "falco_rule": None}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = os.path.join(t.name, "out")
        self.raw = os.path.join(t.name, "raw")
        os.makedirs(os.path.join(self.out, "timeline"))
        os.makedirs(os.path.join(self.raw, RUN))
        with open(os.path.join(self.raw, RUN, "audit.log"), "w") as fh:
            fh.write("type=SYSCALL msg=audit(1.000:7): a\ntype=EXECVE msg=audit(1.000:8): b\n")
        with open(os.path.join(self.raw, RUN, "falco_events.json"), "w") as fh:
            fh.write('{"rule":"A"}\n{"rule":"B"}\n')
        inc = lambda i, evs, al: {"incident_id": i, "run_id": RUN, "scope": "host", "t_start_ns": 1, "t_end_ns": 2,
                                  "n_events": len(evs), "proc_ids": [], "syscalls": {}, "audit_keys": {},
                                  "event_ids": evs, "falco_alert_ids": al}
        self.incidents = {INC: inc(INC, [EV1, EV2], [EVF]), INC2: inc(INC2, [EVX], [])}
        self.events = {EV1: ev(EV1, f"{RUN}/audit.log:audit(1.000:7)"),
                       EV2: ev(EV2, f"{RUN}/audit.log:audit(1.000:99)"),           # not in the raw file
                       EVF: ev(EVF, f"{RUN}/falco_events.json:line=2", "falco"),
                       EVX: ev(EVX, f"{RUN}/audit.log:audit(1.000:8)")}
        with open(os.path.join(self.out, "timeline", "incidents.jsonl"), "w") as fh:
            fh.writelines(json.dumps(v) + "\n" for v in self.incidents.values())
        open(os.path.join(self.out, "timeline", "processes.jsonl"), "w").close()
        for name, src in (("events_auditd.jsonl", "auditd"), ("events_falco.jsonl", "falco")):
            with open(os.path.join(self.out, name), "w") as fh:
                fh.writelines(json.dumps(v) + "\n" for v in self.events.values() if v["source"] == src)
        self.sdir = os.path.join(self.out, "agent_runs", "s1")
        sess = P.load_session({"session_id": "s1", "scope": {"run_ids": [RUN]}}, {RUN: "val"})
        guard = X.Guard([self.out], self.sdir)
        data = X.ScopeData.load(guard, self.out, sess.run_ids)
        idx = P.ScopeIndex(frozenset({RUN}), {i: r["run_id"] for i, r in data.incidents.items()},
                           {e: r["run_id"] for e, r in data.events.items()}, {})
        self.engine = P.PolicyEngine(sess, idx, P.DecisionLog(os.path.join(self.sdir, "decisions.jsonl")))
        self.ex = X.Executor(self.engine, data, guard, self.sdir, Plain())

    def explain(self, inc, verdict, claim, evidence, tech=()):
        return self.ex.run({"intent": "submit_explanation", "args": {
            "incident_id": inc, "verdict": verdict, "claim": claim, "evidence": evidence, "technique_ids": list(tech)}})

    def reports(self):
        return C.build_reports(self.sdir, self.incidents, self.events, "agent:good")


class TestValidate(Base):
    def test_schema_file_loads_and_names(self):
        self.assertEqual(set(C.load_schemas()),
                         {"Incident", "Evidence", "AgentAction", "PolicyDecision", "InvestigationReport",
                          "DetectionFinding", "StructuredObservation", "RetrievedChunk"})   # + ADR-003, ADR-006 B2

    def test_incident_from_pipeline_record_fits_agent_view(self):
        view = {k: self.incidents[INC][k] for k in C.load_schemas()["Incident"]["fields"]}
        self.assertEqual(C.validate("Incident", view), [])

    def test_incident_bad_id(self):
        view = {k: self.incidents[INC][k] for k in C.load_schemas()["Incident"]["fields"]}
        view["incident_id"] = "XYZ"
        self.assertTrue(any("incident_id" in e for e in C.validate("Incident", view)))

    def test_unknown_key_and_missing_key_fail(self):
        e = {"event_id": EV1, "kind": "event", "raw_ref": "r", "run_id": RUN}
        self.assertEqual(C.validate("Evidence", e), [])
        self.assertTrue(C.validate("Evidence", dict(e, extra=1)))
        self.assertTrue(C.validate("Evidence", {k: v for k, v in e.items() if k != "kind"}))
        self.assertTrue(C.validate("Evidence", dict(e, kind="guess")))

    def test_bool_is_not_int(self):
        a = {"session_id": "s1", "agent_id": "a", "step": True, "request": {}, "ok": True, "reason": None}
        self.assertTrue(C.validate("AgentAction", a))
        self.assertEqual(C.validate("AgentAction", dict(a, step=0)), [])

    def test_non_object_and_unknown_contract(self):
        self.assertTrue(C.validate("Evidence", [1]))
        self.assertTrue(C.validate("Nope", {}))

    def test_policy_decisions_written_by_engine_validate(self):
        self.explain(INC, "malicious", "memfd exec", [EV1])
        self.ex.run({"intent": "add_exception", "args": {}})          # deny is logged too
        with open(os.path.join(self.sdir, "decisions.jsonl")) as fh:
            recs = [json.loads(x) for x in fh]
        self.assertEqual(len(recs), 2)
        for r in recs:
            self.assertEqual(C.validate("PolicyDecision", r), [], r)


class TestReport(Base):
    def test_report_valid_and_evidence_kinds(self):
        self.explain(INC, "malicious", "memfd exec then alert", [EV1, EVF], ["T1620"])
        reps = self.reports()
        self.assertEqual(len(reps), 1)
        r = reps[0]
        self.assertEqual(C.validate("InvestigationReport", r), [])
        self.assertEqual([e["kind"] for e in r["claims"][0]["evidence"]], ["event", "falco_alert"])
        self.assertEqual(r["policy_version"], self.engine.version)
        self.assertEqual(r["transcript_sha256"], C.file_sha256(os.path.join(self.sdir, "decisions.jsonl")))
        self.assertTrue(r["claims"][0]["untrusted"])

    def test_conflicting_verdicts_become_inconclusive(self):
        self.explain(INC, "malicious", "a", [EV1])
        self.explain(INC, "benign", "b", [EV2])
        r = self.reports()[0]
        self.assertEqual((r["verdict"], r["verdict_conflict"]), ("inconclusive", True))

    def test_one_report_per_incident_sorted(self):
        self.explain(INC2, "benign", "x", [EVX])
        self.explain(INC, "benign", "y", [EV1])
        self.assertEqual([r["incident_id"] for r in self.reports()], [INC, INC2])

    def test_report_without_claim_evidence_is_invalid(self):
        self.explain(INC, "malicious", "a", [EV1])
        r = copy.deepcopy(self.reports()[0])
        r["claims"][0]["evidence"] = []
        self.assertTrue(any("evidence" in e for e in C.validate("InvestigationReport", r)))

    def test_no_decisions_no_report(self):
        with self.assertRaises(ValueError):
            C.build_reports(os.path.join(self.out, "agent_runs", "none"), self.incidents, self.events, "a")


class TestTrace(Base):
    def test_trace_reaches_raw_lines(self):
        self.explain(INC, "malicious", "memfd exec then alert", [EV1, EVF])
        rows = C.trace(self.reports()[0], self.incidents, self.events, [self.raw])
        self.assertEqual([r["status"] for r in rows], ["OK", "OK"])
        self.assertEqual([r["line_no"] for r in rows], [1, 2])
        with open(os.path.join(self.raw, RUN, "falco_events.json")) as fh:
            line2 = fh.read().splitlines()[1]
        import hashlib
        self.assertEqual(rows[1]["line_sha256"], hashlib.sha256(line2.encode()).hexdigest())

    def test_trace_falls_back_to_second_root(self):
        self.explain(INC, "malicious", "a", [EV1])
        rows = C.trace(self.reports()[0], self.incidents, self.events, [os.path.join(self.out, "nope"), self.raw])
        self.assertEqual(rows[0]["status"], "OK")

    def test_broken_chains_are_reported(self):
        self.explain(INC, "malicious", "a", [EV2])
        self.assertEqual(C.trace(self.reports()[0], self.incidents, self.events, [self.raw])[0]["status"],
                         "BROKEN:RAW_NOT_FOUND")
        rep = self.reports()[0]
        rep["claims"][0]["evidence"][0]["event_id"] = EVX          # real event, other incident
        self.assertEqual(C.trace(rep, self.incidents, self.events, [self.raw])[0]["status"], "BROKEN:NOT_IN_INCIDENT")
        rep["incident_id"] = "f" * 16
        self.assertEqual(C.trace(rep, self.incidents, self.events, [self.raw])[0]["status"], "BROKEN:INCIDENT_UNKNOWN")
        rep = self.reports()[0]
        self.incidents[INC]["event_ids"].append("8" * 40)
        rep["claims"][0]["evidence"][0]["event_id"] = "8" * 40
        self.assertEqual(C.trace(rep, self.incidents, self.events, [self.raw])[0]["status"], "BROKEN:EVENT_UNKNOWN")

    def test_bad_raw_ref(self):
        for bad in ("../etc/passwd", "../x:line=1", f"{RUN}/..:line=1", ""):
            self.assertEqual(C.resolve_raw(bad, [self.raw]), {"error": "BAD_RAW_REF"}, bad)
        self.assertEqual(C.resolve_raw(f"{RUN}/x:line=1", [self.raw]), {"error": "RAW_NOT_FOUND"})

    def test_cli_end_to_end(self):
        self.explain(INC, "malicious", "a", [EV1])
        os.symlink(self.raw, os.path.join(self.out, "results_view"))
        self.assertEqual(C.main(["validate", "--out", self.out, "--session", "s1", "--trace"]), 0)


if __name__ == "__main__":
    unittest.main()
