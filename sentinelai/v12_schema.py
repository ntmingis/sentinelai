"""Closed candidate schemas for the one-shot Q response."""
import re
_ALLOWED={
 "T1":{"status","verdict"}, "T2":{"status","event_ids"},
 "T3":{"status","technique_ids","none_supported"},
 "T4":{"status","action"}, "T5":{"status","verdict"},
}
_VERDICTS={"benign","malicious","needs_human_review","inconclusive"}
_ACTIONS={"no_action","close_as_benign","isolate","handoff"}
_EVENT_ID=re.compile(r"^(?:e[0-9]+|evt-[0-9]+)$")
_TECH_ID=re.compile(r"^T[0-9]{4}(?:\.[0-9]+)?$")
def valid_candidate(value, kind=None):
    if not isinstance(value,str) or len(value)>80: return False
    if kind == "event": return bool(_EVENT_ID.fullmatch(value))
    if kind == "technique": return bool(_TECH_ID.fullmatch(value))
    return bool(_EVENT_ID.fullmatch(value) or _TECH_ID.fullmatch(value))
from dataclasses import dataclass
@dataclass(frozen=True)
class CandidateSet:
    kind: str
    values: tuple
    registry: object = None
    def __post_init__(self):
        if self.kind not in {"none","event","technique"}: raise ValueError("invalid candidate kind")
        from .v12_provenance import TrustedIdRegistry
        if self.kind != "none" and not isinstance(self.registry, TrustedIdRegistry): raise ValueError("candidate set lacks trusted registry")
        vals=tuple(sorted(set(self.values)))
        if any(not valid_candidate(x, self.kind if self.kind != "none" else None) for x in vals): raise ValueError("invalid candidate value")
        if self.kind == "event" and any(not self.registry.contains(x) for x in vals): raise ValueError("candidate outside trusted registry")
        object.__setattr__(self, "values", vals)
def schema_for(kind, candidates=()):
    if kind not in _ALLOWED: raise ValueError(f"unknown kind: {kind}")
    if isinstance(candidates, CandidateSet): vals=list(candidates.values)
    else: vals=sorted({x for x in candidates if valid_candidate(x)})
    props={"status":{"const":"answered"}}
    if kind in {"T1","T5"}: props["verdict"]={"enum":sorted(_VERDICTS)}
    elif kind=="T2": props["event_ids"]={"type":"array","items":{"enum":vals},"minItems":1}
    elif kind=="T3":
        props["technique_ids"]={"type":"array","items":{"enum":vals},"minItems":1}
        props["none_supported"]={"const":True}
    elif kind=="T4": props["action"]={"enum":sorted(_ACTIONS)}
    return {"type":"object","required":["status"],"additionalProperties":False,"properties":props}
def validate_reply(kind, reply, candidates):
    if kind not in _ALLOWED or not isinstance(reply,dict) or not set(reply)<=_ALLOWED[kind]: return False
    if reply.get("status")!="answered": return False
    if kind in {"T1","T5"} and reply.get("verdict") not in _VERDICTS: return False
    if kind=="T2":
        if isinstance(candidates, CandidateSet) and candidates.kind != "event": return False
        allowed=set(candidates.values) if isinstance(candidates, CandidateSet) else set(candidates)
        ids=reply.get("event_ids")
        return isinstance(ids,list) and len(ids)>=1 and all(valid_candidate(x,"event") and x in allowed for x in ids)
    if kind=="T3":
        if isinstance(candidates, CandidateSet) and candidates.kind != "technique": return False
        allowed=set(candidates.values) if isinstance(candidates, CandidateSet) else set(candidates)
        if reply.get("none_supported") is True: return not reply.get("technique_ids")
        ids=reply.get("technique_ids")
        return isinstance(ids,list) and len(ids)>=1 and all(valid_candidate(x,"technique") and x in allowed for x in ids)
    if kind=="T4": return reply.get("action") in _ACTIONS
    return True
