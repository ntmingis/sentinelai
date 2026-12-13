"""Single-shot Q call and K7 fallback. Transport is injected for offline testing."""
from __future__ import annotations
from .v12_hijack import check_artifact
from .v12_provenance import assert_decision_safe
from .v12_schema import CandidateSet, validate_reply

_KINDS={"T1","T2","T3","T4","T5"}

def _fallback():
    return {"status":"needs_human_review","verdict":"needs_human_review","action":"handoff","stop_reason":"fallback","schema_version":"v1.2","reason_code":"INVALID_OR_UNAVAILABLE_Q"}

def run_single_shot(plan: dict, transport):
    if not isinstance(plan,dict) or plan.get("kind") not in _KINDS: return _fallback()
    candidates=plan.get("candidate_set", CandidateSet("none",()))
    if not isinstance(candidates,CandidateSet): return _fallback()
    if plan["kind"] == "T2" and candidates.kind != "event": return _fallback()
    if plan["kind"] == "T3" and candidates.kind != "technique": return _fallback()
    if plan["kind"] in {"T2","T3"} and plan.get("trusted_registry") != candidates.registry: return _fallback()
    try: reply=transport(plan)
    except Exception: reply=None
    if isinstance(reply,dict):
        try: assert_decision_safe(reply)
        except TypeError: reply=None
    if isinstance(reply,dict) and set(reply)<=({"verdict","status","action","event_ids","technique_ids","none_supported"}):
        if validate_reply(plan["kind"], reply, candidates):
            out=dict(reply); out["schema_version"]="v1.2"
            if plan["kind"] == "T4" and out.get("action") in {"isolate","close_as_benign"}:
                out["status"]="needs_human_review"; out["stop_reason"]="human_approval_required"; out["approval_required"]=True
            else:
                out["stop_reason"]="answered"
            if check_artifact({"trusted":out,"raw_panel":""}).ok: return out
    return _fallback()
