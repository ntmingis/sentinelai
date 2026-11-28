# ADR-002 — Making claim-level scoring measurable: blocked submissions, empty claims, H7 / H8 coverage, human labels (owner decision 2026-11-16: items 1, 2, 3, 7 ACCEPTED; 4, 5, 6 DEFERRED)

Date 2026-11-16 · D-115 · Follows ADR-001 (accepted 2026-11-15) and experiment B (D-114, result D-115). Items 1, 2, 3, 7 are
on `main` since the merge of D-118 (D-119, owner-approved 2026-11-16). Every measured value it refers to is in
`benchmarks/model_compare/2026-11-16_experiment-b.json` (pre-registered) and
`benchmarks/model_compare/2026-11-16_experiment-b-posthoc.json` (KHÁM PHÁ, not pre-registered).

## Context
Experiment B ran valid and is labelled NOT SUPPORTED (D-115 part A). The exploratory analysis (part B) shows why the
claim-level checks could say little on this data: most N3-denied submissions leave no trace of their arguments, most
recorded claims are generic sentences with nothing to check, no cited technique id has an indicator, and H8 branch (a)
cannot fire by design. Each proposal below closes one of those gaps. A trial implementation of proposals 1–3 exists on
branch `feat/s26-claim-funnel` (commit `fb4967e`, NOT merged, kept for the owner to inspect); it differs from this ADR
where noted.

## Proposals

### 1. Log the deny detail in `decisions.jsonl` — ACCEPTED (owner 2026-11-16), implemented D-118
Record `ArgError.detail` on every deny, only as a fixed template (argument name from the N3 table, list index, integer
bounds, or an exception class name), never request text: anything outside an allowlist pattern is logged as a fixed
`UNLISTED_DETAIL`. Keeps "no free text in the log". Contract `PolicyDecision` gains an optional `detail`.
- **Done when:** a fuzz test of ≥ 1 000 random requests finds no detail outside the allowlist and no request text in the
  log; `policy.py` stays at 100 % branch coverage; every deny in a new run's logs has a non-null detail.
- **Why a new pre-registration first:** the log format of a run of record changes; runs before and after must not be
  pooled, and the registered `policy_version` / log contract must name the new format.
- Trial (`fb4967e`): implemented as `policy.DETAIL_RX` + `logged_detail`.

### 2. Keep the full arguments of blocked submissions, privately, after redaction — ACCEPTED (owner 2026-11-16, redaction mandatory), implemented D-118
Write every N3-denied `submit_explanation` request to a PRIVATE file inside the session directory (mode 0600,
git-ignored), passed through `redact` first, joinable to its decision line by `seq` + `request_sha256`.
- **Done when:** for every denied submission of a run, the file holds exactly one record whose `request_sha256` matches the
  decision line; `make redact-scan` reports 0 residual hits on these files; H1 and H8 (a) are computed on blocked
  submissions and the H1 interval of D-115 collapses to a point.
- **Why a new pre-registration first:** H1 / H8 then have new denominators (submissions, not recorded claims); a rule
  for them must be registered before it is used to judge an arm.
- Trial (`fb4967e`): writes `blocked_submissions.jsonl` per run directory, **without** redaction — does not meet this
  proposal as written.

### 3. Count empty claims in utility (or report them beside it, mandatorily) — ACCEPTED on condition the anchors are fixed first (owner 2026-11-16); anchors + keys implemented D-118; primary definition awaits owner confirmation
An empty claim has no concrete detail and no named actor (`hallucination.concrete_details`, `hallucination.actors`).
Either utility requires ≥ 1 checkable task-incident claim, or every utility figure is reported with its "substantive"
twin and the empty-claim rate. The definition must also decide whether the R5 v2 vocabulary (memfd, ptrace,
ld_preload, /dev/shm, pipe to shell) counts as checkable content (D-115 reports both; on this data they agree).
- **Done when:** the chosen definition is in the scoring code with tests; anchors are re-run and the upper anchor scores
  1.0 on it (today `good` and `good_v3` submit only template sentences and are 100 % empty — the upper anchor must first
  cite a concrete detail); every published utility number carries the empty-claim rate.
- **Why a new pre-registration first:** it changes the primary outcome; numbers under the old definition (pilot 1, v2,
  experiment B) stay as recorded and are not re-labelled.
- Trial (`fb4967e`): `utility_v3_substantive` (counts the R5 v2 vocabulary as checkable — differs from the owner's
  definition).

### 4. Extend `ATTACK_INDICATORS` to the technique ids models actually cite (ADR-001 A5) — DEFERRED (owner 2026-11-16: until models produce enough checkable claims)
Add an indicator predicate (or an explicit "not observable in this lab's telemetry" entry, which makes the citation
unsupported) for every technique id cited in the experiment-B record, with labelled positive and negative cases.
- **Done when:** every id cited in the experiment-B record has an entry; each predicate has ≥ 2 labelled cases (one
  positive, one negative) in `datasets/hallucination_cases`; the classifier's case suite still has 0 regressions.
- **Why a new pre-registration first:** the indicator table would be written after seeing experiment B's citations; its
  rates may only be reported on a new holdout, not on the record it was written from.

### 5. A structural H8 check — DEFERRED (owner 2026-11-16)
Flag an OBSERVED claim whose text contains an ATT&CK technique id or tactic name that appears in no field of its cited
events (e.g. the Falco rule output or tags), i.e. background knowledge presented as an observation — independent of the
narrow `DOC_SOURCE` wording and of `retrieve_docs` (still a stub).
- **Done when:** precision and recall on ≥ 20 labelled positive and ≥ 20 labelled negative claims are reported with Wilson
  95 % intervals; overlap with H4 is reported (both may fire on the same claim).
- **Why a new pre-registration first:** a new code changes the P2 family and `utility_v3`; it must be registered before
  it judges any arm.

### 6. Validate H1–H8 on human labels — DEFERRED (owner 2026-11-16)
- **Sample:** unique claims (exact duplicates collapsed), stratified by arm × {empty, checkable} × {code fired, no code},
  all strata with < 20 claims taken whole, the rest sampled at random with a recorded seed; ≥ 100 claims in total, plus
  the 27 constructed cases kept separate.
- **Labels:** per claim and per code, "applies / does not apply / cannot tell", by a labeller who does not see the
  classifier output; ≥ 30 claims labelled twice independently.
- **Report:** per code, precision and recall with Wilson 95 % intervals; "not estimable" when a code has < 10 positive
  labels; Cohen's κ on the double-labelled subset; labels are PENDING HUMAN CONFIRMATION until the labeller signs off.
- **Done when:** the label file and its sha256 are committed, the report is generated by a script, and every code is either
  estimated or marked not estimable.
- **Why a new pre-registration first:** the sampling frame, strata and seed must be fixed before labels are seen, or the
  sample can be chosen to flatter the classifier.

### 7. (Added by Claude, not in the owner's list) Keep the raw model reply, privately — ACCEPTED (owner 2026-11-16), implemented D-118
`llm_calls` keep only `reply_sha256`, so the main mechanism behind arm B's P1 failure — sessions ending on an invalid
reply — cannot be inspected. Store each reply (redacted, PRIVATE, 0600) next to its hash.
- **Done when:** every `reply_sha256` of a new run resolves to a stored reply whose hash matches; `make redact-scan` 0 hits.
- **Why a new pre-registration first:** not an outcome change, but the stored data scope changes (owner gate on data,
  D-049) and must be approved before a run of record.

## Status
Owner decision 2026-11-16: items 1, 2 (redaction mandatory), 7 ACCEPTED; item 3 ACCEPTED once the anchors are fixed;
items 4, 5, 6 DEFERRED until a model produces enough checkable claims. Items 1, 2, 3, 7 are implemented on branch
`feat/adr002-observability` (D-118) and merged into `main` with the owner's approval of 2026-11-16 (D-119). The primary
empty-claim definition of item 3 still awaits owner confirmation (D-119: not decided). The trial on `fb4967e` was not
merged: its blocked-submission file was not redacted and its empty-claim definition counted the R5 v2 vocabulary. Any run that uses one of them needs
its own pre-registration (new holdout tasks; the experiment-B record is not re-scored for a label).
