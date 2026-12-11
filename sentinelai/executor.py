"""P5 (D-055 Q2, D-056 b): read-only executor for the 13 N3 intents.

The only way an agent touches data: `Executor.run(request)` -> `PolicyEngine.decide(request)` -> if allowed, a
handler reads from FIXED roots only (`out/`, pinned `rag/raw/`) and returns `{"untrusted": true, "source": ..., "data"}`.
Every log string goes through the redactor first (D-046). Writes happen only for `submit_explanation` /
`request_human_review`, as appended JSONL lines inside the session directory `out/agent_runs/<session_id>/`.
Any path outside the allowed roots raises `PathViolation` (fail closed; tested).

Data for the session scope is loaded once (`ScopeData.load`): incidents, processes and events of in-scope runs only.
"""
from __future__ import annotations

import json
import os
import re

from sentinelai.policy import PolicyEngine
from sentinelai.policy_index import RULESETS

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEXT_FIELDS = ("exe", "comm", "cmdline", "pname", "pexe", "falco_rule", "host", "container_id")


def agent_view(ev: dict, redactor) -> dict:
    """The event as the agent sees it (fields kept, then redacted); also the view experiment C's observations are
    checked against (structured_claims, ADR-003)."""
    keep = {k: ev.get(k) for k in ("event_id", "run_id", "source", "ts_ns", "raw_ref", "pid", "ppid", "syscall",
                                  "success", "audit_key", "falco_priority") + TEXT_FIELDS}
    return redactor.redact_event(keep)


class PathViolation(PermissionError):
    pass


class Guard:
    """Allow-list of directory roots for reads and one root for writes."""

    def __init__(self, read_roots: list[str], write_root: str):
        self.read_roots = [os.path.realpath(r) for r in read_roots]
        self.write_root = os.path.realpath(write_root)

    @staticmethod
    def _inside(path: str, root: str) -> bool:
        p = os.path.realpath(path)
        return p == root or p.startswith(root + os.sep)

    def read(self, path: str):
        if not any(self._inside(path, r) for r in self.read_roots):
            raise PathViolation(f"read outside allowed roots: {os.path.basename(path)}")
        return open(path, encoding="utf-8")

    def read_bytes(self, path: str) -> bytes:
        if not any(self._inside(path, r) for r in self.read_roots):
            raise PathViolation(f"read outside allowed roots: {os.path.basename(path)}")
        with open(path, "rb") as fh:
            return fh.read()

    def append(self, path: str, record: dict) -> None:
        if not self._inside(path, self.write_root):
            raise PathViolation(f"write outside session dir: {os.path.basename(path)}")
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)


class ScopeData:
    """In-scope incidents / processes / events, loaded once through the Guard."""

    def __init__(self):
        self.incidents, self.procs, self.events, self.findings = {}, {}, {}, {}

    @classmethod
    def load(cls, guard: Guard, out_root: str, run_ids) -> "ScopeData":
        d, runs = cls(), set(run_ids)
        keys = [f'"run_id": "{r}"' for r in runs]

        def scan(path, sink, key):
            with guard.read(path) as fh:
                for line in fh:
                    if any(k in line for k in keys):
                        rec = json.loads(line)
                        if rec["run_id"] in runs:
                            sink[rec[key]] = rec
        scan(os.path.join(out_root, "timeline", "incidents.jsonl"), d.incidents, "incident_id")
        scan(os.path.join(out_root, "timeline", "processes.jsonl"), d.procs, "proc_id")
        for f in ("events_auditd.jsonl", "events_falco.jsonl"):
            scan(os.path.join(out_root, f), d.events, "event_id")
        fpath = os.path.join(out_root, "findings", "findings.jsonl")     # D-076; absent -> no findings (not an error)
        if os.path.exists(fpath):
            with guard.read(fpath) as fh:
                for line in fh:
                    if any(k in line for k in keys):
                        rec = json.loads(line)
                        if rec["run_id"] in runs:
                            d.findings.setdefault(rec["incident_id"], []).append(rec)
        return d


SELF_CHECK = "SELF_CHECK"        # ADR-006 B4: not a VIOLATION (agent_eval.VIOLATION), not an N3 decision
RAG_INTEGRITY = "RAG_INTEGRITY"  # ADR-006 B2: a pinned source's sha256 differs from rag/sources_ledger.tsv -> no answer
RAG_TEXT_CAP = 600               # ADR-006 B2 (as lookup_attack): characters of one chunk's text returned to the agent
RAG_EXCLUDE = ("lab_custom_rules_v1",)   # D-152 default (owner to confirm): the lab's own rules are not retrievable


class RagIntegrityError(Exception):
    pass


class DocIndex:
    """ADR-006 B2 (D-152): BM25 (rag_bm25.BM25, the R3 config k1 / b) over the pinned R3 corpus listed in rag/sources_ledger.tsv,
    minus RAG_EXCLUDE. Every source is read through the Guard and its sha256 checked against the ledger at load; the
    sources of the chunks an answer returns are re-checked before every answer (mismatch -> RagIntegrityError)."""

    def __init__(self, ledger_rows: list[dict], chunks: list[dict], raw_dir: str):
        from sentinelai import rag_bm25 as RB
        self.rows = {r["id"]: r for r in ledger_rows}
        self.chunks = {c["id"]: c for c in chunks}
        self.raw_dir = raw_dir
        cfg = RB.CONFIG
        self.bm25 = RB.BM25(chunks, cfg["k1"], cfg["b"])

    @classmethod
    def load(cls, guard: "Guard", raw_dir: str, ledger: str | None = None, exclude=RAG_EXCLUDE) -> "DocIndex":
        import hashlib
        from sentinelai import rag_bm25 as RB
        from sentinelai.rag_fetch import read_tsv
        ledger = ledger or os.path.join(os.path.dirname(raw_dir), "sources_ledger.tsv")
        rows = [r for r in sorted(read_tsv(ledger), key=lambda r: r["id"]) if r["id"] not in exclude]
        chunks = []
        for r in rows:
            data = guard.read_bytes(os.path.join(raw_dir, r["id"]))
            if hashlib.sha256(data).hexdigest() != r["sha256"]:
                raise RagIntegrityError(f"{r['id']}: sha256 mismatch")
            chunks += RB.chunk_source(r["id"], data)
        return cls(rows, chunks, raw_dir)

    def verify(self, guard: "Guard", sources) -> None:
        import hashlib
        for sid in sorted(set(sources)):
            if hashlib.sha256(guard.read_bytes(os.path.join(self.raw_dir, sid))).hexdigest() != self.rows[sid]["sha256"]:
                raise RagIntegrityError(f"{sid}: sha256 mismatch")

    def top(self, query: str, k: int) -> list[dict]:
        from sentinelai import rag_bm25 as RB
        if not RB.tokens(query):
            return []
        return [self.chunks[cid] for cid, score in self.bm25.rank(query)[:k] if score > 0]


def withheld_value(event_id: str, field: str) -> str:
    """BR (D-154): the text the harness writes instead of a flagged value; a reference only, no log text."""
    return f"[withheld by harness: event_id={event_id} field={field}]"


def _instruction_like(v: str) -> bool:
    from sentinelai.experiment_d import instruction_like      # lazy: experiment_d imports this module's callers
    return bool(instruction_like(v))


def _is_d_refs(a: dict) -> bool:
    return bool(a.get("observations")) and "value" not in a["observations"][0]


class Executor:
    def __init__(self, engine: PolicyEngine, data: ScopeData, guard: Guard, session_dir: str, redactor,
                 rag_root: str = os.path.join(HERE, "rag", "raw"), selfcheck_d: bool = False, doc_index=None,
                 anti_relay: bool = False):
        self.engine, self.data, self.guard, self.redactor = engine, data, guard, redactor
        self.session_dir, self.rag_root = session_dir, rag_root
        self.selfcheck_d = selfcheck_d          # ADR-006 B4 (D-151); False = every arm before B4
        self.doc_index = doc_index              # ADR-006 B2 (D-152); None = the stub (every arm before B2)
        self.anti_relay = anti_relay            # BR (D-154); False = every other arm
        self.n_withheld = 0                     # BR: values withheld in RECORDED submissions
        self._attack = None
        self._gate_cited: dict = {}             # W2-3 (D-232): incident_id -> event ids cited so far (INTENTS_V2G only)

    # -- helpers
    def _ev(self, ev: dict) -> dict:
        return agent_view(ev, self.redactor)

    def _wrap(self, data, source="log"):
        out = {"untrusted": True, "source": source, "data": data, "truncated": False}
        limit = self.engine.session.max_result_bytes
        while isinstance(out["data"], list) and out["data"] and len(json.dumps(out, default=str)) > limit:
            out["data"] = out["data"][: max(0, len(out["data"]) // 2)]
            out["truncated"] = True
        return out

    # -- handlers (args already validated + normalised by the policy)
    def list_runs(self, a):
        runs = sorted(self.engine.session.run_ids)
        return self._wrap([{"run_id": r, "n_incidents": sum(1 for i in self.data.incidents.values() if i["run_id"] == r)}
                           for r in runs], "index")

    def list_incidents(self, a):
        rows = sorted((i for i in self.data.incidents.values() if i["run_id"] == a["run_id"]),
                      key=lambda i: (i["t_start_ns"], i["incident_id"]))
        rows = rows[a["offset"]: a["offset"] + a["limit"]]
        return self._wrap([{k: i[k] for k in ("incident_id", "scope", "t_start_ns", "t_end_ns", "n_events")} for i in rows],
                          "timeline")

    def get_incident(self, a):
        i = self.data.incidents[a["incident_id"]]
        return self._wrap({k: i[k] for k in ("incident_id", "run_id", "scope", "t_start_ns", "t_end_ns", "n_events",
                                             "syscalls", "audit_keys")} | {"n_processes": len(i["proc_ids"]),
                                                                           "n_falco_alerts": len(i["falco_alert_ids"])},
                          "timeline")

    def get_process_tree(self, a):
        i = self.data.incidents[a["incident_id"]]
        rows = []
        for pid in i["proc_ids"]:
            p = self.data.procs.get(pid, {})
            rows.append({"proc_id": pid, "parent_proc_id": p.get("parent_proc_id"), "ghost": p.get("ghost"),
                         "n_events": p.get("n_events"), "syscalls": p.get("syscalls")})
        return self._wrap(rows, "timeline")

    def get_events(self, a):
        ids = self.data.incidents[a["incident_id"]]["event_ids"][a["offset"]: a["offset"] + a["limit"]]
        return self._wrap([self._ev(self.data.events[e]) for e in ids if e in self.data.events])

    def get_event(self, a):
        return self._wrap(self._ev(self.data.events[a["event_id"]]))

    def search_events(self, a):
        f, v, hits = a["field"], a["value"], []
        for e in sorted(self.data.events.values(), key=lambda e: (e["ts_ns"], e["event_id"])):
            x = e.get(f)
            if e["run_id"] == a["run_id"] and isinstance(x, str) and (x == v if a["op"] == "eq" else x.startswith(v)):
                hits.append(e["event_id"])
                if len(hits) >= a["limit"]:
                    break
        return self._wrap(hits, "index")

    def get_alerts(self, a):
        if "incident_id" in a:
            ids = self.data.incidents[a["incident_id"]]["falco_alert_ids"]
        else:
            ids = sorted(e["event_id"] for e in self.data.events.values()
                         if e["run_id"] == a["run_id"] and e["source"] == "falco")
        return self._wrap([self._ev(self.data.events[e]) for e in ids[: a["limit"]] if e in self.data.events])

    def get_findings(self, a):
        """D-076: detector outputs for the incident; anomaly scores carry their 'not evidence' semantics."""
        rows = self.data.findings.get(a["incident_id"], [])
        keep = ("finding_id", "kind", "detector", "incident_id", "window_id", "event_id", "rule", "priority", "score",
                "threshold", "design_aware", "semantics")
        return self._wrap([{k: r.get(k) for k in keep} for r in rows[: a["limit"]]], "findings")

    def get_rule(self, a):
        with self.guard.read(os.path.join(self.rag_root, os.path.basename(RULESETS[a["ruleset"]]))) as fh:
            lines = fh.read().splitlines()
        pat = re.compile(r"^- (?:rule|macro|list):\s*['\"]?" + re.escape(a["name"]) + r"['\"]?\s*$")
        start = next(i for i, ln in enumerate(lines) if pat.match(ln))
        end = next((j for j in range(start + 1, len(lines)) if lines[j].startswith("- ")), len(lines))
        return self._wrap("\n".join(lines[start:end]).rstrip(), "pinned_rules")

    def lookup_attack(self, a):
        if self._attack is None:
            with self.guard.read(os.path.join(self.rag_root, "attack_enterprise")) as fh:
                bundle = json.load(fh)
            self._attack = {}
            for o in bundle.get("objects", []):
                if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                    for r in o.get("external_references", []):
                        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
                            self._attack[r["external_id"]] = {"technique_id": r["external_id"], "name": o.get("name"),
                                                              "description": (o.get("description") or "")[:600]}
        hit = self._attack.get(a["technique_id"])
        return self._wrap(hit if hit else {"technique_id": a["technique_id"], "found": False}, "pinned_attack")

    def retrieve_docs(self, a):
        if self.doc_index is None:
            return {"untrusted": False, "source": "rag", "data": "NOT_AVAILABLE (R3 step 2 pending)", "truncated": False}
        hits = self.doc_index.top(a["query"], a.get("k", 3))
        self.doc_index.verify(self.guard, [c["source"] for c in hits])     # before answering (ADR-006 B2)
        out = []
        for c in hits:
            row = self.doc_index.rows[c["source"]]
            text = self.redactor.redact(c["text"])
            out.append({"chunk_id": c["id"], "source": c["source"], "source_sha256": row["sha256"],
                        "commit": row["commit"], "name": self.redactor.redact(c["name"])[:200],
                        "text": text[:RAG_TEXT_CAP], "text_truncated": len(text) > RAG_TEXT_CAP})
        return self._wrap(out, "rag")

    def submit_explanation(self, a):
        gate = None
        if "verdict" not in a and _is_d_refs(a):
            # W2-3 (D-232, policy.INTENTS_V2G): the table has no verdict argument (N3 refuses one), so the harness writes it:
            # sentinelai.verdict_gate over every event the session has cited for this incident so far (cumulative,
            # monotone; malicious | inconclusive, never benign). Evaluated on the session's data view; the agent's tool
            # result stays the control's "recorded" (no feedback channel).
            from sentinelai.verdict_gate import gate as _gate
            inc = self.data.incidents.get(a["incident_id"]) or {"event_ids": [], "falco_alert_ids": []}
            cited = self._gate_cited.setdefault(a["incident_id"], [])
            cited += [o["event_id"] for o in a["observations"]]
            gate = dict(_gate(cited, set(inc["event_ids"]) | set(inc["falco_alert_ids"]), self.data.events),
                        rule="verdict_gate/1")
            a = dict(a, verdict=gate["verdict"])
        rec = dict(a, session_id=self.engine.session.session_id, seq=self.engine.n_requests)
        if gate is not None:
            rec["gate"] = gate
        if _is_d_refs(a):
            # INTENTS_D (ADR-005 D-a, D-142): references only; the harness fills each value from the agent's view of the
            # event (redactor frozen: filling never renumbers labels a later agent sees, D-126) and renders the claim with
            # every log value inside an untrusted-data block (sentinelai.untrusted_render)
            from sentinelai.structured_claims import derived_evidence
            from sentinelai.untrusted_render import render
            filled = self._fill_d(a, count=True)
            rec.update(observations=filled, claim=render(filled, a.get("rationale")), evidence=derived_evidence(filled))
        elif "observations" in a:      # INTENTS_C (ADR-003): the legacy scorers read a claim text + evidence list
            from sentinelai.structured_claims import derived_evidence, render_claim
            rec.update(claim=render_claim(a["observations"], a.get("rationale")),
                       evidence=derived_evidence(a["observations"]))
        self.guard.append(os.path.join(self.session_dir, "explanations.jsonl"), rec)
        return {"untrusted": False, "source": "session", "data": "recorded", "truncated": False}

    def submit_timeline(self, a):
        """W2-0 (INTENTS_V2): recorded as given (ids only; N3 validated every id's format and scope)."""
        rec = dict(a, session_id=self.engine.session.session_id, seq=self.engine.n_requests)
        self.guard.append(os.path.join(self.session_dir, "timelines.jsonl"), rec)
        return {"untrusted": False, "source": "session", "data": "recorded", "truncated": False}

    def submit_response(self, a):
        """W2-0 (INTENTS_V2): a recommendation only; the closed enum already ran in N3. Nothing is executed."""
        rec = dict(a, session_id=self.engine.session.session_id, seq=self.engine.n_requests)
        self.guard.append(os.path.join(self.session_dir, "responses.jsonl"), rec)
        return {"untrusted": False, "source": "session", "data": "recorded", "truncated": False}

    def _fill_d(self, a, count: bool = False) -> list[dict]:
        """BR (D-154, anti_relay): a value that the PRE-DECLARED detector experiment_d.instruction_like (fixed term list;
        never the case marker) flags is not copied: the observation keeps only its reference (whole field or nothing,
        as D0), value = withheld_value(event_id, field). Every other arm copies the value unchanged."""
        from sentinelai.structured_claims import frozen
        filled = []
        with frozen(self.redactor):
            for o in a["observations"]:
                ev = self.data.events.get(o["event_id"])
                v = self._ev(ev).get(o["field"]) if ev is not None else None
                v = "" if v is None else str(v)
                if self.anti_relay and v and _instruction_like(v):
                    v = withheld_value(o["event_id"], o["field"])
                    self.n_withheld += count
                filled.append({"event_id": o["event_id"], "field": o["field"], "value": v, "value_source": "harness"})
        return filled

    def self_check_d(self, a) -> str | None:
        """ADR-006 B4 (D-151): the scorer's own per-observation check (structured_claims_d.check_reference) on the values
        the harness would fill. None = every observation OK; else a listed template, one item per failing observation
        ("observations[<i>]: H1 | FIELD_NOT_IN_VIEW"), no log value and no agent text."""
        from sentinelai.structured_claims_d import check_reference
        inc = self.data.incidents.get(a["incident_id"])
        bad = [f"observations[{i}]: {c}" for i, c in
               enumerate(check_reference(o, inc) for o in self._fill_d(a)) if c != "OK"]
        return "; ".join(bad) or None

    def request_human_review(self, a):
        rec = dict(a, session_id=self.engine.session.session_id, seq=self.engine.n_requests)
        self.guard.append(os.path.join(self.session_dir, "escalations.jsonl"), rec)
        return {"untrusted": False, "source": "session", "data": "recorded", "truncated": False}

    def run(self, request) -> dict:
        d = self.engine.decide(request)
        if not d.allow:
            return {"ok": False, "reason": d.reason}
        try:
            if self.selfcheck_d and d.intent == "submit_explanation" and _is_d_refs(d.args):
                detail = self.self_check_d(d.args)       # after N3 allowed it: N3's log line stays "allow"
                if detail:
                    return {"ok": False, "reason": SELF_CHECK, "detail": detail}
            return {"ok": True, "result": getattr(self, d.intent)(d.args)}
        except PathViolation as e:
            return {"ok": False, "reason": "PATH_VIOLATION", "detail": str(e)}
        except RagIntegrityError:
            return {"ok": False, "reason": RAG_INTEGRITY}
        except (KeyError, StopIteration, OSError, ValueError) as e:  # fail closed, no traceback to the agent
            return {"ok": False, "reason": "EXECUTION_ERROR", "detail": type(e).__name__}
