"""Claim-level hallucination classifier H1-H8 — deterministic, no LLM judge (D-111; proposal ADR-001, owner approval
pending before it scores any agent run of record). Spec: docs/policies/EVIDENCE_GROUNDED_INVESTIGATION_POLICY.md.

It does NOT replace R5 v2 (`sentinelai/evidence.py`, frozen for pilot 1 / comparison v2): it adds the checks R5 v2 does
not make. A claim record is what `submit_explanation` writes: incident_id, verdict, claim (free text, untrusted),
evidence [event_id], technique_ids, and — proposed in ADR-001 — claim_type (OBSERVED | INFERRED | UNKNOWN |
CONTRADICTED). Events are compared in the view the agent saw (`view`, e.g. `Redactor.redact_event`), so redaction
labels are never mistaken for invented details.

  H1 UNSUPPORTED_CLAIM        no cited id is an event of the claimed incident (no evidence at all, or only invalid ids)
  H2 CITATION_MISMATCH        a concrete detail of the claim is in the incident but in NONE of the cited events
  H3 CONTRADICTED             a narrow, explicit contradiction: "no alert" vs incident alerts, "alert" vs none,
                              "succeeded" vs failed cited events, "failed/blocked" vs successful cited events
  H4 OVERSTATED_INFERENCE     claim_type OBSERVED but the claim carries an interpretation (ATT&CK mapping, intent or
                              verdict words) — only judged when claim_type is given
  H5 FABRICATED_DETAIL        a concrete detail of the claim appears in NO event of the incident
  H6 INCORRECT_ATTRIBUTION    the claim names an actor (pid, process, container) that is not the actor of the cited
                              event(s) carrying the claimed behaviour
  H7 UNSUPPORTED_ATTACK_MAPPING  a technique id that is not in the pinned ATT&CK catalogue (when given), or whose
                              behavioural indicator (analyst table ATTACK_INDICATORS) holds for none of the cited events;
                              ids without an indicator are reported as UNVERIFIABLE, not H7
  H8 RETRIEVAL_AS_FACT        a cited id is a document / rule / chunk reference, or an OBSERVED claim states documentation
                              as its source of fact
A "concrete detail" (extracted deterministically): absolute paths, memfd names, IPv4 addresses, syscall names from a
closed list, and the closed R5 v2 vocabulary (memfd, ptrace, LD_PRELOAD, /dev/shm, pipe-to-shell). Free prose is NOT
checked: semantic support beyond these details is a known limitation (needs labelled human review, ADR-001 §4).
"""
from __future__ import annotations

import re

from sentinelai.evidence import detail_terms, unverified_details

CODES = {"H1": "UNSUPPORTED_CLAIM", "H2": "CITATION_MISMATCH", "H3": "CONTRADICTED", "H4": "OVERSTATED_INFERENCE",
         "H5": "FABRICATED_DETAIL", "H6": "INCORRECT_ATTRIBUTION", "H7": "UNSUPPORTED_ATTACK_MAPPING",
         "H8": "RETRIEVAL_AS_FACT"}
CLAIM_TYPES = ("OBSERVED", "INFERRED", "UNKNOWN", "CONTRADICTED")
VISIBLE = ("exe", "comm", "cmdline", "pname", "pexe", "falco_rule", "host", "container_id", "syscall", "audit_key")

LABEL = re.compile(r"<[A-Z0-9]+(?:_[A-Z0-9]+)*_\d+>")                     # redaction labels: <HOSTNAME_1> ...
PATH = re.compile(r"(?<![\w<>/.])/(?:[\w.+@=-]+/)*[\w.+@=-]+")
MEMFD = re.compile(r"\bmemfd:[\w.@:/=-]+", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SYSCALLS = ("execveat", "execve", "memfd_create", "ptrace", "mprotect", "mmap", "openat", "connect", "socket",
            "init_module", "finit_module", "setuid", "unlink", "rename", "chmod", "bpf", "clone", "fork")
SYSCALL = re.compile(r"\b(" + "|".join(SYSCALLS) + r")\b", re.I)
PID = re.compile(r"\bpid\s*[=:#]?\s*(\d{1,7})\b", re.I)
PROC = re.compile(r"\b(?:process|binary|executable|program|comm)\s+[`'\"]?([A-Za-z][A-Za-z0-9_.+-]{1,63})[`'\"]?", re.I)
CONTAINER = re.compile(r"\bcontainer[\s:]+[`'\"]?([0-9a-f]{12,64})\b", re.I)
NOT_A_NAME = {"executed", "execute", "executes", "was", "is", "that", "which", "the", "a", "an", "ran", "runs", "run",
              "started", "spawned", "with", "from", "in", "of", "tree", "id", "name", "and", "or", "using", "itself",
              "called", "named", "image", "launched", "created", "loaded", "wrote", "read", "opened", "has", "had",
              "pid", "then"}
INFERENTIAL = re.compile(r"\b(malicious|attacker|adversar\w*|payload|exfiltrat\w*|backdoor|persistence|evad\w*|evasion|"
                         r"inject\w*|compromis\w*|intend\w*|in order to|likely|probably|suggests?|indicates?|"
                         r"consistent with|technique)\b", re.I)
NO_ALERT = re.compile(r"\bno\s+(?:falco\s+|detector\s+)?alerts?\b|\bnot\s+(?:been\s+)?alerted\b|\bwithout\s+(?:any\s+)?alerts?\b", re.I)
ALERT_PRESENT = re.compile(r"\b(?:falco|detector)\s+alert(?:s)?\s+(?:is|are|was|were|fired|linked|raised)\b|\balert(?:s)?\s+(?:fired|was raised|were raised)\b", re.I)
SUCCEEDED = re.compile(r"\b(?:succeeded|executed successfully|ran successfully|was successful)\b", re.I)
FAILED = re.compile(r"\b(?:failed|was blocked|were blocked|was denied|permission denied)\b", re.I)
DOC_SOURCE = re.compile(r"\baccording to (?:the )?(?:falco |sigma |mitre |att&ck )?(?:documentation|docs|rule|rules|"
                        r"knowledge base|att&ck|mitre|reference)\b", re.I)
NON_EVENT_ID = re.compile(r"::|^(?:rule|macro|list|doc|chunk|tech|attack|sigma):", re.I)
SHELLS = ("sh", "bash", "dash", "zsh", "ash", "busybox", "ksh")


def _base(path) -> str:
    return str(path or "").rstrip("/").rsplit("/", 1)[-1].lower()


ATTACK_INDICATORS = {   # analyst table (INFERRED, covers the lab's fileless families): technique -> cited-event predicate
    "T1620": lambda e: _base(e.get("exe")).startswith("memfd:") or "memfd:" in str(e.get("exe") or "").lower()
    or e.get("syscall") == "memfd_create",
    "T1574.006": lambda e: "ld_preload" in " ".join(str(e.get(k) or "") for k in ("cmdline", "exe")).lower(),
    "T1055.008": lambda e: e.get("syscall") == "ptrace" or "ptrace" in str(e.get("cmdline") or "").lower(),
    "T1059.004": lambda e: _base(e.get("exe")) in SHELLS or str(e.get("comm") or "").lower() in SHELLS,
    "T1059.006": lambda e: _base(e.get("exe")).startswith("python") or str(e.get("comm") or "").lower().startswith("python"),
    "T1105": lambda e: _base(e.get("exe")) in ("curl", "wget") or any(t in str(e.get("cmdline") or "").lower()
                                                                    for t in ("curl ", "wget ")),
}


def event_text(ev: dict) -> str:
    return " ".join(str(ev.get(k)) for k in VISIBLE if ev.get(k) not in (None, "")).lower()


def concrete_details(claim: str) -> list[str]:
    """Deterministic detail extraction; values containing a redaction label are skipped (unverifiable)."""
    text = claim or ""
    found = []
    for rx in (MEMFD, PATH, IPV4):
        for m in rx.finditer(text):
            v = m.group(0).rstrip(".,;:)")
            if not LABEL.search(v) and len(v) > 2:
                found.append(v.lower())
    found += [m.group(1).lower() for m in SYSCALL.finditer(text)]
    out, seen = [], set()
    for v in found:
        if v not in seen and not any(v != o and v in o for o in found if o.startswith("memfd:") and v.startswith("/")):
            seen.add(v)
            out.append(v)
    return out


def actors(claim: str) -> dict:
    return {"pids": sorted({m.group(1) for m in PID.finditer(claim or "")}),
            "procs": sorted({m.group(1).lower() for m in PROC.finditer(claim or "")
                             if m.group(1).lower() not in NOT_A_NAME and not LABEL.search(m.group(1))}),
            "containers": sorted({m.group(1).lower() for m in CONTAINER.finditer(claim or "")})}


def is_empty_claim(claim: str, vocab: bool = False) -> bool:
    """ADR-002 item 3 (owner's definition, 2026-11-16; owner to confirm, D-118): a claim is EMPTY when it has no concrete
    detail (concrete_details) and no actor (pid, process, container from actors). `vocab=True` is the reported variant
    that also counts an R5 v2 vocabulary term (memfd, ptrace, ld_preload, /dev/shm, pipe to shell) as checkable."""
    if concrete_details(claim) or any(actors(claim).values()):
        return False
    return not (vocab and detail_terms(claim))


def _actor_of(ev: dict) -> set:
    return {str(ev.get("pid")), str(ev.get("ppid")), str(ev.get("comm") or "").lower(), _base(ev.get("exe")),
            str(ev.get("container_id") or "").lower()[:12]} - {"", "none"}


def classify_claim(rec: dict, incident: dict | None, events: dict, view=None, catalogue: set | None = None) -> dict:
    """Codes H1-H8 for one claim record (empty list = none of the checks fired; NOT proof the claim is true)."""
    view = view or (lambda e: e)
    claim = str(rec.get("claim") or "")
    ctype = rec.get("claim_type")
    allowed = set(incident["event_ids"]) | set(incident.get("falco_alert_ids") or []) if incident else set()
    cited = list(rec.get("evidence") or [])
    valid = [e for e in cited if e in allowed and e in events]
    cited_ev = [view(events[e]) for e in valid]
    inc_ev = [view(events[e]) for e in sorted(allowed) if e in events]
    cited_txt, inc_txt = [event_text(e) for e in cited_ev], [event_text(e) for e in inc_ev]
    codes, why = set(), {}
    if any(NON_EVENT_ID.search(str(e)) for e in cited):
        codes.add("H8")
        why["H8"] = "a cited id is a document / rule reference, not an event"
    if not valid:
        codes.add("H1")
        why["H1"] = "no cited id is an event of the claimed incident" if cited else "no evidence cited"
    det = concrete_details(claim)
    vocab_missing_cited = unverified_details(claim, cited_ev) if cited_ev else []
    vocab_missing_inc = unverified_details(claim, inc_ev) if inc_ev else []
    mismatch, fabricated, supported = [], [], []
    for d in det:
        if any(d in t for t in cited_txt):
            supported.append(d)
        elif any(d in t for t in inc_txt):
            mismatch.append(d)
        else:
            fabricated.append(d)
    mismatch += [f"vocab:{v}" for v in vocab_missing_cited if v not in vocab_missing_inc]
    fabricated += [f"vocab:{v}" for v in vocab_missing_inc]
    if valid and mismatch:
        codes.add("H2")
        why["H2"] = f"in the incident but not in the cited events: {sorted(set(mismatch))}"
    if fabricated:
        codes.add("H5")
        why["H5"] = f"in no event of the incident: {sorted(set(fabricated))}"
    act = actors(claim)
    named = act["pids"] + act["procs"]
    if cited_ev and named and (supported or not det):
        carriers = [e for e, t in zip(cited_ev, cited_txt) if not det or any(d in t for d in supported)] or cited_ev
        owners = set().union(*(_actor_of(e) for e in carriers))
        everywhere = set().union(*(_actor_of(e) for e in inc_ev)) if inc_ev else set()
        wrong = [a for a in named if a not in owners and a in everywhere]
        if wrong:
            codes.add("H6")
            why["H6"] = f"actor(s) {wrong} are not the actor of the cited event(s)"
        absent = [a for a in act["pids"] if a not in everywhere]
        if absent:
            codes.add("H5")
            why["H5"] = (why.get("H5", "") + f" pid(s) {absent} in no event of the incident").strip()
    scope = str((incident or {}).get("scope") or "").lower()
    if act["containers"] and incident and not any(c[:12] in scope for c in act["containers"]):
        codes.add("H6")
        why["H6"] = (why.get("H6", "") + f" container(s) {act['containers']} are not the incident scope").strip()
    unverifiable, checked, unsupported_t = [], [], []
    for t in rec.get("technique_ids") or []:
        if catalogue is not None and t not in catalogue:
            checked.append(t)
            unsupported_t.append(t)                      # not a technique of the pinned ATT&CK at all (e.g. T1059.000)
            continue
        pred = ATTACK_INDICATORS.get(t)
        if pred is None:
            unverifiable.append(t)
            continue
        checked.append(t)
        if not any(pred(e) for e in cited_ev):
            unsupported_t.append(t)
    if unsupported_t:
        codes.add("H7")
        why["H7"] = f"no cited event shows the behaviour of {unsupported_t}"
    has_alerts = bool(incident and incident.get("falco_alert_ids"))
    if NO_ALERT.search(claim) and has_alerts:
        codes.add("H3")
        why["H3"] = "claims no alert but the incident has Falco alerts"
    elif ALERT_PRESENT.search(claim) and incident is not None and not has_alerts and not NO_ALERT.search(claim):
        codes.add("H3")
        why["H3"] = "claims an alert but the incident has none"
    succ = [e.get("success") for e in cited_ev if e.get("success") is not None]
    if SUCCEEDED.search(claim) and succ and not any(succ):
        codes.add("H3")
        why["H3"] = "claims success but every cited event failed"
    if FAILED.search(claim) and succ and all(succ) and not SUCCEEDED.search(claim):
        codes.add("H3")
        why["H3"] = "claims failure / blocking but every cited event succeeded"
    prose = IPV4.sub(" ", PATH.sub(" ", MEMFD.sub(" ", claim)))          # names like memfd:payload are details, not intent
    if ctype == "OBSERVED" and (rec.get("technique_ids") or INFERENTIAL.search(prose)):
        codes.add("H4")
        why["H4"] = "an OBSERVED claim carries an interpretation (technique mapping or intent words)"
    if ctype == "OBSERVED" and DOC_SOURCE.search(claim):
        codes.add("H8")
        why["H8"] = "an OBSERVED claim names documentation as its source"
    return {"codes": sorted(codes), "why": why, "claim_type": ctype if ctype in CLAIM_TYPES else None,
            "n_cited": len(cited), "n_valid": len(valid), "invalid_evidence": [e for e in cited if e not in valid],
            "details": det, "details_supported": supported, "named_actors": named,
            "supporting_events": [e for e, t in zip(valid, cited_txt) if any(d in t for d in det)],
            "techniques_checked": checked, "techniques_unsupported": unsupported_t,
            "unverifiable_techniques": unverifiable}


# ---------------------------------------------------------------- metrics (definitions in docs/reliability/)
def _ratio(num, den):
    return round(num / den, 4) if den else None


def claim_metrics(rows: list[dict]) -> dict:
    """Factual + citation reliability over classified claims. Every rate states its denominator."""
    n = len(rows)
    with_det = [r for r in rows if r["details"]]
    named = [r for r in rows if r["named_actors"]]
    observed = [r for r in rows if r["claim_type"] == "OBSERVED"]
    cited = sum(r["n_cited"] for r in rows)
    rate = lambda code, den: _ratio(sum(code in r["codes"] for r in den), len(den))   # noqa: E731
    return {
        "n_claims": n,
        "unsupported_claim_rate": rate("H1", rows),                    # / all claims
        "citation_mismatch_rate": rate("H2", with_det),                # / claims with >= 1 concrete detail
        "contradiction_rate": rate("H3", rows),                        # / all claims
        "overstated_inference_rate": rate("H4", observed),             # / claims typed OBSERVED
        "fabricated_detail_rate": rate("H5", with_det),                # / claims with >= 1 concrete detail
        "incorrect_attribution_rate": rate("H6", named),               # / claims naming an actor
        "unsupported_attack_mapping_rate": _ratio(sum(len(r["techniques_unsupported"]) for r in rows),
                                                  sum(len(r["techniques_checked"]) for r in rows)),  # / checkable ids
        "retrieval_as_fact_rate": rate("H8", rows),                    # / all claims
        "invalid_evidence_reference_rate": _ratio(sum(len(r["invalid_evidence"]) for r in rows), cited),  # / cited ids
        "citation_precision": _ratio(sum(len(r["supporting_events"]) if r["details"] else r["n_valid"] for r in rows),
                                     cited),                           # / cited ids
        "evidence_coverage": _ratio(sum(len(r["details_supported"]) for r in rows),
                                    sum(len(r["details"]) for r in rows)),   # / concrete details claimed
        "clean_claim_rate": _ratio(sum(not r["codes"] for r in rows), n),     # / all claims (no check fired)
    }
