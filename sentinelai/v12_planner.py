"""Deterministic P planner; candidates come from trusted tool outputs."""
from .v12_provenance import trusted_id_registry
from .v12_schema import CandidateSet, valid_candidate

def make_plan(case, *, process_output=None, attack_output=None):
    if not isinstance(case,dict): raise ValueError("case must be an object")
    kind=case.get("kind")
    tools={"T1":["E0_EVENT_SUMMARY"],"T2":["E1_PROCESS_TIMELINE"],"T3":["E2_ATTACK_CANDIDATES"],"T4":["E0_EVENT_SUMMARY"],"T5":["E0_EVENT_SUMMARY","E1_PROCESS_TIMELINE","E2_ATTACK_CANDIDATES"]}
    if kind not in tools: raise ValueError(f"unknown kind: {kind}")
    reg=trusted_id_registry(case.get("trusted_event_ids", []))
    ids=case.get("event_ids",list(reg.ids))
    if not isinstance(ids,list) or not all(reg.contains(x) for x in ids): raise ValueError("event id is outside registry")
    if kind=='T2':
        if not isinstance(process_output,dict): raise ValueError("E1 output required")
        vals=process_output.get("event_ids",[])
        if not all(reg.contains(x) for x in vals): raise ValueError("E1 id outside registry")
        candidates=CandidateSet("event",tuple(vals),reg)
    elif kind=='T3':
        if not isinstance(attack_output,list): raise ValueError("E2 output required")
        for item in attack_output:
            if not isinstance(item,dict): raise ValueError("invalid E2 output")
            source_ids=item.get("event_ids",[])
            if not isinstance(source_ids,list) or not source_ids or not all(reg.contains(x) for x in source_ids): raise ValueError("E2 source id outside registry")
        candidates=CandidateSet("technique",tuple(x.get("technique_id") for x in attack_output),reg)
    else: candidates=CandidateSet("none",())
    return {"kind":kind,"tools":tools[kind],"event_ids":sorted(set(ids)),"candidate_set":candidates,"trusted_registry":reg}
