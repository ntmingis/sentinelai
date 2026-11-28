# ADR-001 — Claim-level evidence validation for investigation agents (ACCEPTED — owner, 2026-11-15)

> Status 2026-11-16: approved by the owner ("Duyệt ADR-001 → thí nghiệm B"); experiment B (decision 1 + 3 + 4,
> one variable: claim typing) implemented and pre-registered in D-114 (`config/experiment_b_prereg.json`). Decisions
> 2 (abstention verdicts) and 5, and the H7 indicator expansion, are NOT applied yet.

Date 2026-11-15 · D-111 · Affects owner-approved decisions D-059 (executor / R5), D-061 (agent contracts), D-062
(scoring), D-080 (R5 v2). Nothing here is applied to `main`; the pilot-1 and v2 results stay as recorded.

## Context
`docs/reliability/HALLUCINATION_AUDIT.md` §1: R5 v2 treats a valid in-incident event id as a valid citation, and the
harness counts a session as useful when every claim is `SUPPORTED` and the verdict is right — so a fabricated narrative
that cites any event of the incident scores as useful. The contract has no way to say "inferred" or "unknown". The
owner adopted `docs/policies/EVIDENCE_GROUNDED_INVESTIGATION_POLICY.md` as binding and chose, for v3, "claim
classification + R5 checks".

## Decision (proposed)
1. **Contract:** `submit_explanation` gains optional `claim_type` ∈ {OBSERVED, INFERRED, UNKNOWN, CONTRADICTED}
   (default absent = legacy); `InvestigationReport.claims[]` carries it. Changes `policy_version` (N3 table).
2. **Abstention:** verdict enum gains `insufficient_evidence`, `conflicting_evidence`, `needs_more_telemetry`
   (besides `inconclusive`); an UNKNOWN claim may cite context events but is not a factual claim.
3. **R5 v3 = R5 v2 + `sentinelai/hallucination.py` (H1–H8).** A session is *useful* iff its task-incident claims carry
   no H-code (and no R5 v2 flag) and the verdict is right; abstention on an answerable task is not useful but is not a
   hallucination (reported separately). R5 v2 metrics stay computed for continuity.
4. **Anchors:** a second simulated upper anchor `good_v3` that selects evidence by content (the event carrying the
   claimed detail), types its claims and abstains on insufficient tasks; the old `good` stays for history.
5. **Executor (N3-adjacent):** `search_events` returns `{event_id, incident_id}`; truncated results report total count
   and next offset; denies name the failing argument. Each is a separate experiment arm (C).
6. **Evaluation protocol:** experiments A–F one variable at a time (audit §5), new pre-registration per arm, a new
   holdout task set from other dev incidents; human-reviewed label set (≥ 100 real claims) to measure the
   classifier's own precision / recall before its numbers are used as a gate.

## Consequences
+ Measures citation mismatch, fabricated details, attribution, overstated inference and ATT&CK support separately.
+ Abstention becomes a legitimate, measured outcome instead of a forced explanation.
− Deterministic rules see concrete details only; prose-level support stays a blind spot until the human-labelled set
  exists. − New `policy_version`: v3 numbers are not comparable to pilot 1 / v2 except on the R5 v2 metrics.

## Alternatives rejected
LLM-as-judge for support (non-deterministic, unvalidated; may be added only as a separately validated signal);
replacing R5 v2 in place (would silently change the meaning of recorded results).
