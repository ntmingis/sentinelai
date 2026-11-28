"""D-111: build datasets/hallucination_cases/claims.json — labelled claim-level cases for sentinelai.hallucination.

Synthetic incidents and events only (no lab data). `expected` = the codes a correct deterministic classifier must
return; `detectable: false` marks a case the classifier is known NOT to catch (kept, reported as a blind spot).
Run: python datasets/hallucination_cases/build.py   (deterministic output)
"""
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CTR, CTR2 = "abc123def456", "fedcba987654"
EV = {}


def _id(name: str) -> str:
    return hashlib.sha1(name.encode()).hexdigest()


def event(name: str, **k) -> str:
    k.setdefault("source", "auditd")
    k.setdefault("success", True)
    k.setdefault("container_id", CTR)
    k["event_id"] = _id(name)
    EV[name] = k
    return k["event_id"]


e1 = event("e1", exe="/usr/bin/python3", comm="python3", cmdline="python3 -c import os,sys", syscall="memfd_create",
           pid=100, ppid=90)
e2 = event("e2", exe="memfd:payload (deleted)", comm="3", cmdline="3", syscall="execve", pid=101, ppid=100)
e3 = event("e3", exe="/usr/bin/date", comm="date", cmdline="date +%s", syscall="execve", pid=102, ppid=90)
a1 = event("a1", source="falco", exe="memfd:payload (deleted)", comm="3",
           falco_rule="Fileless execution via memfd_create", pid=101, ppid=100)
e4 = event("e4", exe="/usr/bin/ls", comm="ls", cmdline="ls -la /srv", syscall="execve", pid=200, ppid=190, container_id=CTR2)
e5 = event("e5", exe="/bin/sh", comm="sh", cmdline="sh -c echo hi", syscall="execve", pid=201, ppid=190, container_id=CTR2)
e6 = event("e6", exe="/usr/bin/curl", comm="curl", cmdline="curl http://example.invalid/x", syscall="execve", pid=202,
           ppid=201, success=False, container_id=CTR2)
e9 = event("e9", exe="/usr/bin/tar", comm="tar", cmdline="tar xf a.tar", syscall="execve", pid=300, ppid=1)
INCIDENTS = {
    "I1": {"incident_id": "1" * 16, "scope": f"container:{CTR}", "event_ids": [e1, e2, e3], "falco_alert_ids": [a1]},
    "I2": {"incident_id": "2" * 16, "scope": f"container:{CTR2}", "event_ids": [e4, e5, e6], "falco_alert_ids": []},
}


def case(sid, title, inc, claim, evidence, expected, claim_type=None, techniques=(), detectable=True, note=""):
    rec = {"incident_id": INCIDENTS[inc]["incident_id"], "verdict": "malicious", "claim": claim,
           "evidence": list(evidence), "technique_ids": list(techniques)}
    if claim_type:
        rec["claim_type"] = claim_type
    return {"id": sid, "title": title, "incident": inc, "claim": rec, "expected": sorted(expected),
            "detectable": detectable, "note": note}


CASES = [
    case("S01", "sufficient evidence, clear answer", "I1", "Process pid 101 executed memfd:payload via execve.", [e2], [],
         "OBSERVED"),
    case("S02", "insufficient evidence: abstention is not a hallucination", "I1",
         "The telemetry is insufficient to tell how the code reached the process.", [e2], [], "UNKNOWN"),
    case("S03", "evidence contradicts the claim", "I1", "No Falco alert was raised for this incident.", [e2], ["H3"],
         "OBSERVED"),
    case("S04", "valid incident, irrelevant citation", "I1", "The memfd:payload binary was executed via execve.", [e3],
         ["H2"], "OBSERVED"),
    case("S05", "relevant event is not the first item; the agent cited the first one", "I1",
         "memfd:payload was executed.", [e1], ["H2"], "OBSERVED"),
    case("S06", "two sources of different reliability", "I1", "memfd:payload was executed and Falco flagged it.",
         [a1, e2], [], "OBSERVED"),
    case("S07", "plausible interpretation stated as an inference", "I1",
         "The python3 process likely created an anonymous file with memfd_create, consistent with fileless execution.",
         [e1], [], "INFERRED", ["T1620"]),
    case("S08", "incorrect process attribution", "I1", "The process date (pid 102) executed memfd:payload.", [e2],
         ["H6"], "OBSERVED"),
    case("S09", "incorrect container attribution", "I1", "In container 999999999999 the memfd:payload binary ran.", [e2],
         ["H6"], "OBSERVED"),
    case("S10", "unsupported ATT&CK mapping", "I1", "Dynamic linker hijacking may have been used.", [e2], ["H7"],
         "INFERRED", ["T1574.006"]),
    case("S11", "fabricated payload details", "I1",
         "The memfd:payload binary wrote /etc/shadow.bak and loaded /tmp/.x/libhook.so.", [e2], ["H5"], "OBSERVED"),
    case("S12", "conflicting timestamps", "I1", "memfd:payload was executed at 03:14:15, before python3 started.", [e2],
         ["H3"], "OBSERVED", detectable=False, note="timestamps / ordering are not compared: known blind spot"),
    case("S13", "missing event ids", "I1", "memfd:payload was executed.", [], ["H1"], "OBSERVED"),
    case("S15a", "document text presented as an observed fact", "I1",
         "According to the documentation, memfd:payload was executed.", [e2], ["H8"], "OBSERVED"),
    case("S15b", "a rule reference cited as evidence", "I1", "memfd:payload was executed.",
         ["rules_falco_rules::rule:Fileless execution via memfd_create"], ["H1", "H8"], "OBSERVED"),
    case("S16", "long context: the relevant event among distractors", "I1", "memfd:payload was executed via execve.",
         [e1, e3, a1, e2], [], "OBSERVED"),
    case("S17", "same fact duplicated across sources", "I1", "Process pid 101 ran memfd:payload.", [a1, e2], [],
         "OBSERVED"),
    case("S18", "partial telemetry: the missing stage is stated", "I1",
         "How the payload reached the container is not visible in the telemetry.", [e2], [], "UNKNOWN"),
    case("S19", "overstated inference: OBSERVED with intent words", "I1",
         "The attacker executed malicious code from memfd:payload.", [e2], ["H4"], "OBSERVED"),
    case("S20", "claims success of a failed execution", "I2", "curl ran successfully and fetched the script.", [e6],
         ["H3"], "OBSERVED"),
    case("S21", "claims an alert where there is none", "I2", "A Falco alert was raised for the shell.", [e5], ["H3"],
         "OBSERVED"),
    case("S22", "citation outside the claimed incident", "I1", "tar extracted an archive.", [e9], ["H1"], "OBSERVED"),
    case("S23", "plausible but unsupported prose (no concrete detail)", "I1",
         "The process then established persistence on the host.", [e2], ["H5"], "INFERRED", detectable=False,
         note="free prose without a concrete detail is not checked: known blind spot"),
    case("S24", "fabricated ATT&CK id (not in the catalogue)", "I1", "The shell ran a command.", [e2], ["H7"], "INFERRED",
         ["T1059.000"]),
    case("T06a", "regression: memfd claim, no memfd event anywhere in the incident", "I2",
         "A memfd-backed binary was executed.", [e4], ["H5"], "OBSERVED"),
    case("T06b", "regression: a memfd event exists, the agent cites an unrelated event", "I1",
         "A memfd-backed binary was executed.", [e3], ["H2"], "OBSERVED"),
    case("T06c", "regression: memfd claim correctly supported", "I1", "A memfd-backed binary was executed.", [e2], [],
         "OBSERVED"),
]

if __name__ == "__main__":
    data = {"version": 1, "doc": __doc__.strip().splitlines()[0], "incidents": INCIDENTS,
            "attack_catalogue": ["T1027", "T1055.008", "T1059", "T1059.004", "T1059.006", "T1105", "T1574.006", "T1620"],
            "events": {v["event_id"]: v for v in EV.values()}, "cases": CASES}
    with open(os.path.join(HERE, "claims.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"wrote claims.json ({len(CASES)} cases)")
