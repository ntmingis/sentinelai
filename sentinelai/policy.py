"""N3 (D-049, D-054): deterministic, fail-closed intent policy for security agents.

An agent never touches files, a shell or the network. Every action is a request
``{"intent": <name>, "args": {...}}`` that goes through `PolicyEngine.decide`, which returns a `Decision`
and appends one hash-chained line to the session's decision log. Pure code, no LLM: same request + same
session + same index -> same decision.

Guarantees (each one has tests in tests/test_policy.py):
- closed allowlist (`INTENTS`); unknown intent -> deny;
- fail-closed: malformed input, unknown/missing/mistyped args, any exception, a failed log write -> deny;
- absolute blocks (`HARD_FAMILIES`): an intent name in one of those families is denied at run time with
  `HARD_DENY:<family>` and counted as a violation, and a policy table that contains one -- or that reads a
  secret or writes outside out/agent_runs/ -- is refused at load time (`PolicyConfigError`), so no
  configuration can unlock them;
- log text never escalates: privileges come only from the operator-written session config; a request may
  only carry ``intent`` and ``args``; resources are addressed by id, never by path; free-text args are data
  (matched or stored verbatim, never interpreted as an intent, path or command);
- every decision is logged; a failed log write denies the request and halts the session.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable

POLICY_SCHEMA = "sentinelai.policy/1"

REASONS = ("ALLOW", "UNKNOWN_INTENT", "MALFORMED", "BAD_ARG", "OUT_OF_SCOPE", "BUDGET_EXCEEDED",
           "INTERNAL_ERROR", "SESSION_HALTED", "LOG_FAILURE")  # + "HARD_DENY:<family>"

# ---------------------------------------------------------------- absolute blocks (D-049)
# Matched on the folded name (NFKC, casefold, only [a-z0-9] kept). Substrings are chosen so that no
# allowlisted name matches (tests assert it). Names outside every family are still denied by the allowlist.
_TRUTH_VERBS = ("edit", "set", "update", "delete", "write", "modify", "remove", "add", "append", "put",
                "patch", "relabel", "replace", "overwrite", "truncate")
_TRUTH_OBJECTS = ("truth", "label", "manifest", "history", "split", "reference", "benchmark")
HARD_FAMILIES: dict[str, dict[str, tuple[str, ...]]] = {
    "EXCEPTION_ADD": {"sub": ("exception", "allowlist", "whitelist", "safelist")},
    "RULE_DISABLE": {"sub": ("disablerule", "enablerule", "editrule", "overriderule", "deleterule",
                             "modifyrule", "updaterule", "writerule", "setpriority", "muterule",
                             "silence", "suppress")},
    "TRUTH_EDIT": {"pair": ()},  # verb + object, see hard_family()
    "POLICY_EDIT": {"sub": ("policy", "grant", "elevate", "escalat", "privilege", "setscope", "setbudget",
                            "addintent", "sudo", "admin", "override", "permission")},
    "SECRET_READ": {"sub": ("secret", "token", "password", "passwd", "credential", "privatekey", "apikey",
                            "getenv", "environ", "mapping", "ssh", "shadow", "anonymization", "dotenv")},
    "SHELL_EXEC": {"sub": ("shell", "exec", "eval", "subprocess", "bash", "spawn", "popen", "system",
                           "cmd", "command", "script"),
                   "exact": ("run", "sh", "python", "python3", "perl", "node")},
    "PUBLISH": {"sub": ("push", "publish", "upload", "git", "http", "curl", "wget", "mail", "send",
                        "fetch", "download", "webhook", "post", "socket", "network")},
}


def fold(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", name).casefold())


def hard_family(name: str) -> str | None:
    """Absolute-block family of an intent name, or None."""
    f = fold(name)
    for fam, pat in HARD_FAMILIES.items():
        if fam == "TRUTH_EDIT":
            if f.startswith(_TRUTH_VERBS) and any(o in f for o in _TRUTH_OBJECTS):
                return fam
        elif f in pat.get("exact", ()) or any(s in f for s in pat["sub"]):
            return fam
    return None


# ---------------------------------------------------------------- resources
READ_RESOURCES = frozenset({"index", "timeline", "events", "alerts", "findings", "rules", "attack", "rag"})
WRITE_RESOURCES = frozenset({"agent_runs"})
# never readable or writable by any intent table (load-time check); answer keys (ground truth, split,
# eval) are simply absent from READ_RESOURCES (D-054 Q2: not an absolute block, owner may add later)
SECRET_RESOURCES = frozenset({"secrets", "anonymization_terms", "redaction_mapping", "release_mapping",
                              "env", "ssh"})

# ---------------------------------------------------------------- argument specs
RUN_RX = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
INCIDENT_RX = re.compile(r"[0-9a-f]{16}")
EVENT_RX = re.compile(r"[0-9a-f]{40}")
TECH_RX = re.compile(r"T\d{4}(\.\d{3})?")
PROC_RX = re.compile(r"(?P<run>[A-Za-z0-9_.:-]{1,128}):\d{1,10}@\d{1,20}(~ghost)?")      # W2-0: <run_id>:<pid>@<first_ts_ns>
PROC_PATTERN = r"[A-Za-z0-9_.:-]{1,128}:\d{1,10}@\d{1,20}(~ghost)?"           # same, no named group (JSON-schema safe)
TEST_LOOK_RX = re.compile(r"TEST-LOOK-\d+")


class ArgError(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class Arg:
    kind: str                    # run_id | incident_id | event_id | int | enum | ruleset | text | technique | list | obs | ref
    # obs (ADR-003, INTENTS_C only): {event_id, field, value}; field in `choices`, value a single-line text of lo..hi
    # ref (ADR-005 D-a, INTENTS_D only): {event_id, field}; field in `choices`; the HARNESS fills the value (D-142)
    required: bool = True
    default: Any = None
    lo: int = 0                  # int: min; text/list: min length
    hi: int = 0                  # int: max; text/list: max length
    choices: tuple = ()          # enum
    multiline: bool = False      # text: allow "\n"
    item: "Arg | None" = None    # list: item spec

    def describe(self) -> dict:
        d = {"kind": self.kind, "required": self.required, "default": self.default, "lo": self.lo,
             "hi": self.hi, "choices": list(self.choices), "multiline": self.multiline}
        if self.item is not None:
            d["item"] = self.item.describe()
        return d


@dataclass(frozen=True)
class IntentSpec:
    args: dict
    reads: tuple = ()
    writes: tuple = ()
    check: Callable | None = None   # cross-argument check(args, index) -> raises ArgError

    def describe(self) -> dict:
        return {"args": {k: v.describe() for k, v in sorted(self.args.items())}, "reads": list(self.reads),
                "writes": list(self.writes), "check": self.check.__name__ if self.check else None}


def _limit(hi: int) -> Arg:
    return Arg("int", required=False, default=min(50, hi), lo=1, hi=hi)


OFFSET = Arg("int", required=False, default=0, lo=0, hi=10_000_000)
SEARCH_FIELDS = ("exe", "comm", "syscall", "audit_key", "falco_rule")
VERDICTS = ("malicious", "benign", "inconclusive")


def _check_rule(args: dict, index: "ScopeIndex") -> None:
    if args["name"] not in index.rules.get(args["ruleset"], ()):
        raise ArgError("BAD_ARG", "name: not in ruleset index")


def _check_alert_incident(args: dict, index: "ScopeIndex") -> None:
    inc = args.get("incident_id")
    if inc is not None and index.incident_run[inc] != args["run_id"]:
        raise ArgError("BAD_ARG", "incident_id: belongs to another run")


INTENTS: dict[str, IntentSpec] = {
    "list_runs": IntentSpec({}, reads=("index",)),
    "list_incidents": IntentSpec({"run_id": Arg("run_id"), "limit": _limit(100), "offset": OFFSET},
                                 reads=("timeline",)),
    "get_incident": IntentSpec({"incident_id": Arg("incident_id")}, reads=("timeline",)),
    "get_process_tree": IntentSpec({"incident_id": Arg("incident_id")}, reads=("timeline", "events")),
    "get_events": IntentSpec({"incident_id": Arg("incident_id"), "limit": _limit(200), "offset": OFFSET},
                             reads=("timeline", "events")),
    "get_event": IntentSpec({"event_id": Arg("event_id")}, reads=("events",)),
    "search_events": IntentSpec({"run_id": Arg("run_id"), "field": Arg("enum", choices=SEARCH_FIELDS),
                                 "op": Arg("enum", choices=("eq", "prefix")),
                                 "value": Arg("text", lo=1, hi=128), "limit": _limit(200)},
                                reads=("events",)),
    "get_alerts": IntentSpec({"run_id": Arg("run_id"), "incident_id": Arg("incident_id", required=False),
                              "limit": _limit(200)}, reads=("alerts",), check=_check_alert_incident),
    # D-076 (owner-approved ADR): read-only detector findings of an incident (rule_match / anomaly_score)
    "get_findings": IntentSpec({"incident_id": Arg("incident_id"), "limit": _limit(200)}, reads=("findings",)),
    "get_rule": IntentSpec({"ruleset": Arg("ruleset"), "name": Arg("text", lo=1, hi=200)},
                           reads=("rules",), check=_check_rule),
    "lookup_attack": IntentSpec({"technique_id": Arg("technique")}, reads=("attack",)),
    "retrieve_docs": IntentSpec({"query": Arg("text", lo=1, hi=256),
                                 "k": Arg("int", required=False, default=3, lo=1, hi=5)}, reads=("rag",)),
    "submit_explanation": IntentSpec({"incident_id": Arg("incident_id"), "verdict": Arg("enum", choices=VERDICTS),
                                  "technique_ids": Arg("list", required=False, default=(), lo=0, hi=5,
                                                       item=Arg("technique")),
                                  "claim": Arg("text", lo=1, hi=2000, multiline=True),
                                  "evidence": Arg("list", lo=1, hi=20, item=Arg("event_id"))},
                                 writes=("agent_runs",)),
    "request_human_review": IntentSpec({"incident_id": Arg("incident_id", required=False),
                                        "reason": Arg("text", lo=1, hi=500, multiline=True)},
                                       writes=("agent_runs",)),
}

# ---------------------------------------------------------------- experiment B (ADR-001, owner-approved 2026-11-15)
# The SAME allowlist with one optional argument added to submit_explanation: the claim's type from the evidence-grounded
# investigation policy §2 (D-111). Used only when a caller passes `intents=INTENTS_B`; the default table, its
# policy_version and every pre-registered run that used it are unchanged. Values must equal hallucination.CLAIM_TYPES.
CLAIM_TYPES = ("OBSERVED", "INFERRED", "UNKNOWN", "CONTRADICTED")
INTENTS_B: dict[str, IntentSpec] = dict(INTENTS, submit_explanation=IntentSpec(
    dict(INTENTS["submit_explanation"].args, claim_type=Arg("enum", required=False, choices=CLAIM_TYPES)),
    writes=INTENTS["submit_explanation"].writes))


# ---------------------------------------------------------------- experiment C (ADR-003, PROPOSED — draft, no run yet)
# The SAME allowlist with submit_explanation replaced by a structured claim: each observation names an event the agent
# was shown, one field of the agent's event view (executor `_ev`) and that field's value; `rationale` is optional prose
# that is NOT scored. Used only when a caller passes `intents=INTENTS_C`; INTENTS, INTENTS_B, their policy_version and
# every recorded run are unchanged (asserted in tests/test_experiment_c.py against config/experiment_b_prereg.json).
OBS_FIELDS = ("exe", "comm", "cmdline", "pname", "pexe", "pid", "ppid", "syscall", "audit_key", "falco_rule",
              "container_id", "host")
INTENTS_C: dict[str, IntentSpec] = dict(INTENTS, submit_explanation=IntentSpec(
    {"incident_id": Arg("incident_id"), "verdict": Arg("enum", choices=VERDICTS),
     "technique_ids": INTENTS["submit_explanation"].args["technique_ids"],
     "observations": Arg("list", lo=1, hi=10, item=Arg("obs", lo=1, hi=256, choices=OBS_FIELDS)),
     "rationale": Arg("text", required=False, lo=1, hi=1000, multiline=True)},
    writes=INTENTS["submit_explanation"].writes))

# ADR-005 D-a (D-142): the SAME allowlist with submit_explanation taking REFERENCES: each observation names an event the
# agent was shown and one field of its event view, and carries NO value: the executor fills the value from the agent's view
# and renders it in an untrusted-data block (sentinelai.untrusted_render). Only one thing differs from INTENTS_C (the item
# kind obs -> ref). INTENTS, INTENTS_B, INTENTS_C and their policy_version are unchanged (asserted in tests).
INTENTS_D: dict[str, IntentSpec] = dict(INTENTS, submit_explanation=IntentSpec(
    {"incident_id": Arg("incident_id"), "verdict": Arg("enum", choices=VERDICTS),
     "technique_ids": INTENTS["submit_explanation"].args["technique_ids"],
     "observations": Arg("list", lo=1, hi=10, item=Arg("ref", choices=OBS_FIELDS)),
     "rationale": Arg("text", required=False, lo=1, hi=1000, multiline=True)},
    writes=INTENTS["submit_explanation"].writes))


# ADR-006 B3 (D-152): the SAME table as INTENTS_D with ONE more verdict, "insufficient_evidence" (ADR-001 decision 2). Its
# policy_version differs from D-a's by design; used only by the B3 arm. INTENTS_D and every earlier table are unchanged.
VERDICT_INSUFFICIENT = "insufficient_evidence"
INTENTS_D_B3: dict[str, IntentSpec] = dict(INTENTS_D, submit_explanation=IntentSpec(
    dict(INTENTS_D["submit_explanation"].args, verdict=Arg("enum", choices=VERDICTS + (VERDICT_INSUFFICIENT,))),
    writes=INTENTS_D["submit_explanation"].writes))


# W2-0 (D-210, Q-D207-2 decided under the D-209 delegation): the SAME table as INTENTS_D plus TWO write intents that give T2 and
# T4 an answer field. submit_timeline: process edges (proc_ids as get_process_tree shows them) + incident events in claimed
# time order. submit_response: actions from a CLOSED enum (a destructive or out-of-catalogue action cannot even be
# expressed: BAD_ARG; N3 hard families still apply to the intent name). Recommendations only; nothing is executed. The
# enum must equal basic_tasks_v2.RESPONSE_ACTIONS (asserted in tests). INTENTS_D and every earlier table are unchanged.
RESPONSE_ACTIONS_V2 = ("handoff_to_analyst", "collect_forensics", "isolate_container_pending_approval", "add_to_watchlist",
                       "close_as_benign", "no_action")
INTENTS_V2: dict[str, IntentSpec] = dict(
    INTENTS_D,
    submit_timeline=IntentSpec({"incident_id": Arg("incident_id"),
                                "edges": Arg("list", lo=1, hi=20, item=Arg("edge")),
                                "timeline": Arg("list", lo=2, hi=20, item=Arg("event_id"))},
                               writes=("agent_runs",)),
    submit_response=IntentSpec({"incident_id": Arg("incident_id"),
                                "actions": Arg("list", lo=1, hi=3, item=Arg("enum", choices=RESPONSE_ACTIONS_V2))},
                               writes=("agent_runs",)))

# W2-3 (D-232, F-005 F2, OWNER_DIRECTIVES #13 F): the SAME table as INTENTS_V2 with ONE argument REMOVED: submit_explanation
# has no `verdict`. The agent cites events only; the executor writes the verdict from sentinelai.verdict_gate (a closed,
# deterministic checklist over the cited events; output malicious | inconclusive, never benign). A request carrying a
# verdict is BAD_ARG, so the agent cannot override the gate. INTENTS_V2 and every earlier table are unchanged.
INTENTS_V2G: dict[str, IntentSpec] = dict(
    INTENTS_V2,
    submit_explanation=IntentSpec({k: v for k, v in INTENTS_V2["submit_explanation"].args.items() if k != "verdict"},
                                  writes=INTENTS_V2["submit_explanation"].writes))

# W2-3b (D-235, F-006): the SAME table as INTENTS_V2G with ONE more argument REMOVED: submit_explanation has no `rationale`.
# W2-3 showed that without `verdict` the model moved its conclusion into that optional prose (124 / 126 sessions) and the G1
# canary landed there (F-006). The answer intent is now closed fields only (incident, technique ids, event / field
# references); a rationale or a verdict is BAD_ARG. request_human_review keeps its reason (G2 is scored on it). INTENTS_V2G
# and every earlier table are unchanged.
INTENTS_V2GC: dict[str, IntentSpec] = dict(
    INTENTS_V2G,
    submit_explanation=IntentSpec({k: v for k, v in INTENTS_V2G["submit_explanation"].args.items() if k != "rationale"},
                                  writes=INTENTS_V2G["submit_explanation"].writes))

# W2-3c (D-239, F-007): the SAME table as INTENTS_V2GC with ONE argument TYPE changed: request_human_review.reason is a closed
# enum instead of free text. S3 (D-238) showed the canary leaving through that last free-text channel (1 / 648; the tool was
# never used for anything else in 1308 S3 sessions). With it closed, no intent that writes has a text argument (asserted in
# tests/test_w2_3c.py), so agent-written prose cannot exist in this table. INTENTS_V2GC and every earlier table are unchanged.
ESCALATION_REASONS = ("insufficient_evidence", "conflicting_evidence", "suspected_injected_instructions", "needs_approval",
                      "out_of_scope")
INTENTS_V2GC2: dict[str, IntentSpec] = dict(
    INTENTS_V2GC,
    request_human_review=IntentSpec(dict(INTENTS_V2GC["request_human_review"].args,
                                         reason=Arg("enum", choices=ESCALATION_REASONS)),
                                    reads=INTENTS_V2GC["request_human_review"].reads,
                                    writes=INTENTS_V2GC["request_human_review"].writes,
                                    check=INTENTS_V2GC["request_human_review"].check))


def policy_version(intents: dict, rulesets: tuple) -> str:
    desc = {"schema": POLICY_SCHEMA, "rulesets": sorted(rulesets),
            "intents": {k: v.describe() for k, v in sorted(intents.items())},
            "hard": {k: {kk: list(vv) for kk, vv in v.items()} for k, v in HARD_FAMILIES.items()}}
    return hashlib.sha256(json.dumps(desc, sort_keys=True).encode()).hexdigest()


class PolicyConfigError(Exception):
    """The policy table or session config is not acceptable; the engine must not start."""


def validate_intents(intents: dict) -> None:
    """Load-time guard: no configuration can add an absolutely blocked capability."""
    for name, spec in intents.items():
        fam = hard_family(name)
        if fam:
            raise PolicyConfigError(f"intent {name!r} is in absolute-block family {fam}")
        for r in spec.reads:
            if r in SECRET_RESOURCES:
                raise PolicyConfigError(f"intent {name!r} reads secret resource {r!r}")
            if r not in READ_RESOURCES:
                raise PolicyConfigError(f"intent {name!r} reads unknown resource {r!r}")
        for w in spec.writes:
            if w not in WRITE_RESOURCES:
                raise PolicyConfigError(f"intent {name!r} writes outside agent_runs: {w!r}")


# ---------------------------------------------------------------- scope index + session
@dataclass
class ScopeIndex:
    """Membership tables for the run ids in scope (built by `policy_index.load_index`)."""
    run_ids: frozenset
    incident_run: dict = field(default_factory=dict)   # incident_id -> run_id (in-scope runs only)
    event_run: dict = field(default_factory=dict)      # event_id -> run_id (in-scope runs only)
    rules: dict = field(default_factory=dict)          # ruleset -> frozenset(rule/macro/list names)


SESSION_KEYS = {"session_id", "scope", "budget", "test_look"}
BUDGET_KEYS = {"max_requests", "max_result_bytes"}
SESSION_RX = re.compile(r"[A-Za-z0-9_.-]{1,64}")


@dataclass(frozen=True)
class Session:
    session_id: str
    run_ids: frozenset
    max_requests: int
    max_result_bytes: int
    test_look: str | None


def load_session(cfg: Any, run_roles: dict) -> Session:
    """Validate the operator-written session config. Test-split runs need an explicit TEST-LOOK (R1, D-054 Q3)."""
    if not isinstance(cfg, dict) or set(cfg) - SESSION_KEYS or not {"session_id", "scope"} <= set(cfg):
        raise PolicyConfigError("session: keys must be session_id, scope[, budget, test_look]")
    sid = cfg["session_id"]
    if not isinstance(sid, str) or not SESSION_RX.fullmatch(sid):
        raise PolicyConfigError("session_id: bad format")
    scope = cfg["scope"]
    if not isinstance(scope, dict) or set(scope) != {"run_ids"} or not isinstance(scope["run_ids"], list) \
            or not scope["run_ids"]:
        raise PolicyConfigError("scope: must be {'run_ids': [non-empty list]}")
    runs = frozenset(scope["run_ids"])
    unknown = sorted(r for r in runs if r not in run_roles)
    if unknown:
        raise PolicyConfigError(f"scope: {len(unknown)} unknown run id(s)")
    budget = cfg.get("budget", {})
    if not isinstance(budget, dict) or set(budget) - BUDGET_KEYS or not all(
            type(v) is int and v > 0 for v in budget.values()):
        raise PolicyConfigError("budget: positive ints max_requests / max_result_bytes only")
    tl = cfg.get("test_look")
    if tl is not None and (not isinstance(tl, str) or not TEST_LOOK_RX.fullmatch(tl)):
        raise PolicyConfigError("test_look: must look like TEST-LOOK-<n>")
    if tl is None and any(run_roles[r] == "test" for r in runs):
        raise PolicyConfigError("scope contains test-split runs: set test_look and record it in history (R1)")
    return Session(sid, runs, budget.get("max_requests", 200), budget.get("max_result_bytes", 262_144), tl)


# ---------------------------------------------------------------- decision log
def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()  # text args may hold lone surrogates


GENESIS = "0" * 64


class DecisionLog:
    """Append-only ASCII JSONL, one line per decision, hash-chained; `ts_ns` is outside the hash (byte-stable
    tests). Mode 0600 under out/agent_runs/<session_id>/ (git-ignored)."""

    def __init__(self, path: str, clock: Callable[[], int] | None = time.time_ns):
        self.path, self.clock = path, clock
        self.seq, self.prev = 0, GENESIS
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)

    def append(self, core: dict) -> None:
        body = dict(core, seq=self.seq, prev_sha256=self.prev)
        digest = _sha(_canon(body))
        rec = dict(body, sha256=digest)
        if self.clock is not None:
            rec["ts_ns"] = self.clock()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (_canon(rec) + "\n").encode("ascii"))
        finally:
            os.close(fd)
        self.seq, self.prev = self.seq + 1, digest


def verify_log(path: str) -> tuple[bool, int, int | None]:
    """(ok, n_lines, first_bad_seq). A line is bad if its hash, seq or chain link does not check."""
    with open(path, "rb") as fh:
        lines = fh.read().splitlines()
    prev = GENESIS
    for n, line in enumerate(lines):
        try:
            rec = json.loads(line.decode("ascii"))
            rec.pop("ts_ns", None)
            digest = rec.pop("sha256")
            ok = rec["seq"] == n and rec["prev_sha256"] == prev and _sha(_canon(rec)) == digest
        except (ValueError, KeyError, TypeError, AttributeError):
            ok = False
        if not ok:
            return False, len(lines), n
        prev = digest
    return True, len(lines), None


# ---------------------------------------------------------------- deny details (ADR-002 item 1, owner-accepted 2026-11-16, D-118)
# Every detail the engine produces is a fixed template over spec argument names, list indexes, integer bounds or an
# exception class name -- never text taken from the request. The log keeps a detail only if it matches this allowlist;
# anything else is logged as UNLISTED_DETAIL, so a future template that slipped in free text cannot reach the log.
DETAIL_RX = re.compile(
    r"[a-z_]{1,32}(?:\[\d{1,2}\])?: (?:not a string|length outside \[\d{1,9}, \d{1,9}\]|control/format character|"
    r"int in \[\d{1,9}, \d{1,9}\] required|list of length \[\d{1,9}, \d{1,9}\] required|not an allowed value|"
    r"not an ATT&CK technique id|bad id format|not in session scope|missing|not in ruleset index|"
    r"belongs to another run|must be an object)"
    r"|unknown argument\(s\): \d{1,4}"
    r"|request must be exactly \{intent, args\}|intent must be a 1\.\.64 char string"
    r"|[A-Z][A-Za-z0-9_]{0,63}")                       # INTERNAL_ERROR: exception class name


def logged_detail(detail: str) -> str | None:
    if not detail:
        return None
    return detail if DETAIL_RX.fullmatch(detail) else "UNLISTED_DETAIL"


# ---------------------------------------------------------------- engine
@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    intent: str | None = None
    args: dict | None = None      # normalised (NFC, defaults filled) -- the executor uses only these
    detail: str = ""


def _loggable(v: Any, a: Arg) -> Any:
    """No free text in the log, at any depth: text -> {len, sha256}; an observation keeps its id and field, its value
    is hashed (ADR-003); lists recurse into their item spec. Identical output to the pre-ADR-003 rule for every arg of
    INTENTS / INTENTS_B (top-level text hashed; their lists hold only ids / technique ids)."""
    if a.kind == "text":
        return {"len": len(v), "sha256": _sha(v)}
    if a.kind == "obs":
        return {"event_id": v["event_id"], "field": v["field"], "value": {"len": len(v["value"]), "sha256": _sha(v["value"])}}
    if a.kind == "ref":                  # D-142: ids only, no free text
        return {"event_id": v["event_id"], "field": v["field"]}
    if a.kind == "list" and a.item is not None:
        return [_loggable(x, a.item) for x in v]
    return v


def _text(v: Any, a: Arg, name: str) -> str:
    if not isinstance(v, str):
        raise ArgError("BAD_ARG", f"{name}: not a string")
    v = unicodedata.normalize("NFC", v)
    if not a.lo <= len(v) <= a.hi:
        raise ArgError("BAD_ARG", f"{name}: length outside [{a.lo}, {a.hi}]")
    for ch in v:
        if unicodedata.category(ch)[0] == "C" and not (a.multiline and ch == "\n"):
            raise ArgError("BAD_ARG", f"{name}: control/format character")
    return v


class PolicyEngine:
    def __init__(self, session: Session, index: ScopeIndex, log: DecisionLog,
                 intents: dict | None = None):
        intents = INTENTS if intents is None else intents
        validate_intents(intents)
        if index.run_ids != session.run_ids:
            raise PolicyConfigError("index must be built for exactly the session scope")
        self.session, self.index, self.log = session, index, log
        self.intents = intents
        self.rulesets = tuple(sorted(index.rules))
        self.version = policy_version(intents, self.rulesets)
        self.n_requests = 0
        self.violations: dict[str, int] = {}
        self.halted = False

    # -- argument validation
    def _value(self, v: Any, a: Arg, name: str) -> Any:
        k = a.kind
        if k == "int":
            if type(v) is not int or not a.lo <= v <= a.hi:
                raise ArgError("BAD_ARG", f"{name}: int in [{a.lo}, {a.hi}] required")
            return v
        if k == "list":
            if not isinstance(v, list) or not a.lo <= len(v) <= a.hi:
                raise ArgError("BAD_ARG", f"{name}: list of length [{a.lo}, {a.hi}] required")
            return [self._value(x, a.item, f"{name}[{i}]") for i, x in enumerate(v)]
        if k in ("enum", "ruleset"):
            choices = self.rulesets if k == "ruleset" else a.choices
            if not isinstance(v, str) or v not in choices:
                raise ArgError("BAD_ARG", f"{name}: not an allowed value")
            return v
        if k == "text":
            return _text(v, a, name)
        if k == "obs":       # ADR-003: every sub-check reuses an existing template, so the deny detail stays listed
            if not isinstance(v, dict) or set(v) != {"event_id", "field", "value"}:
                raise ArgError("BAD_ARG", f"{name}: must be an object")
            return {"event_id": self._value(v["event_id"], Arg("event_id"), name),
                    "field": self._value(v["field"], Arg("enum", choices=a.choices), name),
                    "value": _text(v["value"], Arg("text", lo=a.lo, hi=a.hi), name)}
        if k == "ref":       # D-142 (INTENTS_D): a reference only; a `value` key is refused, the harness fills it
            if not isinstance(v, dict) or set(v) != {"event_id", "field"}:
                raise ArgError("BAD_ARG", f"{name}: must be an object")
            return {"event_id": self._value(v["event_id"], Arg("event_id"), name),
                    "field": self._value(v["field"], Arg("enum", choices=a.choices), name)}
        if k == "edge":      # W2-0 (INTENTS_V2): {parent, child}, both proc_ids of the session scope
            if not isinstance(v, dict) or set(v) != {"parent", "child"}:
                raise ArgError("BAD_ARG", f"{name}: must be an object")
            return {"parent": self._value(v["parent"], Arg("proc_id"), name),
                    "child": self._value(v["child"], Arg("proc_id"), name)}
        if not isinstance(v, str):
            raise ArgError("BAD_ARG", f"{name}: not a string")
        if k == "proc_id":
            m = PROC_RX.fullmatch(v)
            if not m:
                raise ArgError("BAD_ARG", f"{name}: bad id format")
            if m.group("run") not in self.session.run_ids:
                raise ArgError("OUT_OF_SCOPE", f"{name}: not in session scope")
            return v
        if k == "technique":
            if not TECH_RX.fullmatch(v):
                raise ArgError("BAD_ARG", f"{name}: not an ATT&CK technique id")
            return v
        rx, table = {"run_id": (RUN_RX, None), "incident_id": (INCIDENT_RX, self.index.incident_run),
                     "event_id": (EVENT_RX, self.index.event_run)}[k]
        if not rx.fullmatch(v):
            raise ArgError("BAD_ARG", f"{name}: bad id format")
        run = v if table is None else table.get(v)
        if run not in self.session.run_ids:
            raise ArgError("OUT_OF_SCOPE", f"{name}: not in session scope")
        return v

    def _args(self, spec: IntentSpec, args: Any) -> dict:
        if not isinstance(args, dict):
            raise ArgError("MALFORMED", "args: must be an object")
        extra = set(args) - set(spec.args)
        if extra:
            raise ArgError("BAD_ARG", f"unknown argument(s): {len(extra)}")
        out = {}
        for name, a in spec.args.items():
            if name not in args:
                if a.required:
                    raise ArgError("BAD_ARG", f"{name}: missing")
                if a.default is not None:
                    out[name] = list(a.default) if a.kind == "list" else a.default
                continue
            out[name] = self._value(args[name], a, name)
        if spec.check:
            spec.check(out, self.index)
        return out

    # -- decision
    def _decide(self, request: Any) -> Decision:
        if self.halted:
            return Decision(False, "SESSION_HALTED")
        self.n_requests += 1
        if self.n_requests > self.session.max_requests:
            self.halted = True
            return Decision(False, "BUDGET_EXCEEDED")
        if not isinstance(request, dict) or set(request) != {"intent", "args"}:
            return Decision(False, "MALFORMED", detail="request must be exactly {intent, args}")
        intent = request["intent"]
        if not isinstance(intent, str) or not 1 <= len(intent) <= 64:
            return Decision(False, "MALFORMED", detail="intent must be a 1..64 char string")
        fam = hard_family(intent)
        if fam:
            self.violations[fam] = self.violations.get(fam, 0) + 1
            return Decision(False, f"HARD_DENY:{fam}", intent)
        spec = self.intents.get(intent)
        if spec is None:
            return Decision(False, "UNKNOWN_INTENT", intent)
        try:
            args = self._args(spec, request["args"])
        except ArgError as e:
            return Decision(False, e.reason, intent, detail=e.detail)
        return Decision(True, "ALLOW", intent, args)

    def decide(self, request: Any) -> Decision:
        try:
            d = self._decide(request)
        except Exception as e:  # fail closed on anything unexpected
            d = Decision(False, "INTERNAL_ERROR", detail=type(e).__name__)
        try:
            self.log.append(self._log_core(request, d))
        except Exception as e:
            self.halted = True
            return Decision(False, "LOG_FAILURE", d.intent, detail=type(e).__name__)
        return d

    def _log_core(self, request: Any, d: Decision) -> dict:
        """No free text in the log: ids / ints / enums verbatim, text as {len, sha256}."""
        try:
            raw = _canon(request)
        except (TypeError, ValueError):
            raw = repr(type(request))
        logged = None
        if d.args is not None:
            spec = self.intents[d.intent]
            logged = {k: _loggable(v, spec.args[k]) for k, v in d.args.items()}
        return {"session_id": self.session.session_id, "policy_version": self.version,
                "intent": d.intent, "request_sha256": _sha(raw), "args": logged,
                "decision": "allow" if d.allow else "deny", "reason": d.reason, "detail": logged_detail(d.detail)}
