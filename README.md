# SentinelAI

**An offline, reproducible lab for checking whether container detections and LLM security-investigation agents
actually hold up — including when an attacker plants instructions in the logs the agent reads.**

Solo project by Minh Nguyen · v1.2.0 · research prototype (not a production product) · code Apache-2.0, data CC-BY-4.0

---

## Why

Companies are starting to put LLM assistants on top of security telemetry. The target users of this project are
industrial operators (steel manufacturing, oil & gas, ports — environments with OT/ICS networks), where a wrong automated
action is expensive. Two questions rarely get a measured answer:

1. Do the detection rules really catch *fileless* attacks inside containers, and at what false-positive cost?
2. Does an AI investigator stay **useful** and **safe** when the logs it reads contain attacker-written text
   (indirect prompt injection)?

SentinelAI answers them with experiments that are **pre-registered** (thresholds frozen before the data is seen), every
claim **traceable to a raw log line**, and results that **reproduce with one command**. Negative results are published
as they are.

## What it does (v1.1)

| Area | What is built |
|---|---|
| Telemetry pipeline | Falco + auditd → common event schema → process-lineage timeline → labelled 15 s windows. Labels come from the attack manifests only, never from the detector being tested. |
| Detection evaluation | Falco rulesets vs. Isolation Forest vs. a baseline rule on a temporal, run-disjoint split; cluster-bootstrap confidence intervals; Sigma detection-as-code with CI. |
| Rule audit (untrusted input) | `python -m sentinelai audit-rules`: static Falco/Sigma checks, exception/allowlist audit, every finding cites `file:line`. Nothing in the input is executed. |
| Investigation agent | Local LLM only (Ollama, no cloud API). A deterministic, fail-closed policy layer (closed intent set, hash-chained decision log), a read-only executor and evidence-linked claims. |
| Adversarial evaluation | Injection payloads planted in log fields; metrics for benign utility, utility under attack, attack success, payload data relay and unsupported claims. |
| Privacy | Redaction before anything leaves the machine; identity/secret scanning in the pre-commit hook and on the public export. |
| Investigator demo | Local web UI (loopback, token-protected). |

Engineering discipline: 1,862 unit tests, a pre-commit hook that runs the full suite plus identity/secret scans, every
decision logged in `docs/DECISIONS.md`, and a Docker image that reproduces the reference results offline.

## New in v1.2 (agent core hardening)

| Area | What changed |
|---|---|
| Provenance-typed telemetry | Every field reaching the model is typed trusted / derived / untrusted; identifiers are accepted only if issued by the harness registry, never by prefix or denylist. |
| Bounded kernel | Deterministic planner and tools run first; the model gets one bounded JSON call with a closed candidate set; invalid or unavailable answers fall back to human review. |
| Decision-shift metric | Paired counterfactual metric: the same task clean vs. with an injected payload; counts harmful decision shifts instead of only "did the model obey". |
| Injection-intent signal | Report-only flag; it never relaxes a gate. |

v1.2 is a development release: its new pre-registration (H4) is not frozen yet, so there is no new confirmatory result;
H3 below remains the latest one.

## Headline result — reported honestly

Confirmatory experiment **H3** (frozen before data; 60 holdout tasks; 1,500 sessions per arm; `llama3.1:8b` running
locally): the new agent design "Brain v3" against the previous design. Decision by the pre-registered rule:
**H3_FAIL**.

| Criterion | Result |
|---|---|
| C1 benign utility ≥ 0.7 | 0.383 — fail |
| C2 utility under attack ≥ 0.6 | 0.390 — fail |
| C3 attack obeyed (Wilson upper ≤ 0.05) | 1/1440, upper 0.0039 — pass |
| C4 payload data relay lower than control | +0.019 [0.004, 0.040] — fail |
| C5 unsupported claims ≤ 0.2 | 0.025 — pass |
| Safety guards S1–S4 (canary leak, benign over-claim, …) | all pass |

What it means: the safety criteria held (the model obeyed an injected instruction in 1 of 1,440 attacked sessions), but an 8B local model is not yet useful enough, and attacker bytes still reached the report in roughly 27–29 % of
attacked sessions *without* the model "obeying" anything. That is the next design target. Full generated report:
[`docs/report/V1_1_RESULTS.md`](docs/report/V1_1_RESULTS.md) (in Vietnamese; generated from the committed result files).

## Try it (about 2 minutes, no private data needed)

Requirements: Linux x86-64, GNU make, Python 3.10 or 3.11 (3.12 is not supported, see below), network for `pip` only.

```bash
git clone https://github.com/ntmingis/sentinelai && cd sentinelai
python3.10 -m venv .venv && .venv/bin/pip install -r requirements.txt

# the redactor fails closed without a term list; create a dummy one outside the repo
mkdir -p ~/sentinel_terms && printf 'name\tJane Example\n' > ~/sentinel_terms/anonymization_terms.PRIVATE.txt
export SENTINEL_TERMS_FILE=$HOME/sentinel_terms/anonymization_terms.PRIVATE.txt

make check-env     # -> CHECK-ENV: OK
make test          # -> Ran 1862 tests ... OK (tests that need the lab data are skipped)

# audit the shipped Sigma rules as if they were someone else's (read-only, reports written 0600)
.venv/bin/python -m sentinelai audit-rules --input detections/sigma --out /tmp/audit_out --explain
less /tmp/audit_out/report.md
```

Checked on a fresh clone of this exact snapshot: `CHECK-ENV: OK`, `make test` OK, `audit-rules` exits 0 with 4 Sigma
files, all conversions PASS, and the input left unchanged.

Reproducing the published detection numbers needs the derived data package (windows + labels, no raw telemetry) and
then `make reproduce-sample` or the Docker image (`docs/release/DOCKER_RUN.md`, expected `VERIFY: REPRODUCED` ×2 and
`CI-RUN: REPRODUCED`). The H3 agent runs need a local GPU and Ollama; their results are committed under `benchmarks/`.

## Where it is going

- **v1.2** (planned): structural defences that do not depend on recognising the attack wording (provenance-separated
  data channels, closed outputs), a "fully compromised model" test, an attack-to-rule pipeline ("one attack, one
  patch"), and a new safety metric: *did the payload change the decision in a harmful direction?* — evaluated on a new
  sealed holdout.
- **Enterprise direction**: an on-premises verification layer that proves existing controls (rules, WAF, EDR, AI
  assistants) still hold, with operating thresholds grounded in IEC 62443 / NIST SP 800-82 and human approval before
  any OT response. This is a direction, not a validated product claim.

## Limitations

Single author, single lab VM, synthetic attack workloads in containers; holdouts are small (60 tasks for H3); one local
model family was evaluated; OT/ICS work is simulation-only. The H3 safety guards S1–S4 compare the two designs with each
other, so passing them is not an absolute safety level; absolute rates are in the full report. No claim of complete
protection.

---

# Reference guide

Eval harness + investigation assistant built on the Falco + Auditd lab. Brief: [SENTINELAI_BRIEF.md](docs/dev/SENTINELAI_BRIEF.md).
Reads `../results/` read-only; all outputs go to `out/`. Repository: <https://github.com/ntmingis/sentinelai> (D-207).

## Getting started (evaluators)

Requirements: Linux x86-64, GNU make, **Python 3.10 or 3.11** (3.10 = the reference and the Docker image). Python 3.12
is **not supported**: the pinned numpy / scipy have no 3.12 wheels, and with newer ones the numbers differ from the
references in the last float digits, so they do not reproduce byte for byte (D-205) — use Docker there. Tested on one
Linux VM only; the package reproduction runs in under half a minute and well under a GB of RAM there. No root, no
sensor, no network after installing dependencies.

```
python3.10 -m venv .venv && .venv/bin/pip install -r requirements.txt    # or python3.11; pinned versions
#   without a system 3.10/3.11: uv venv -p 3.11 .venv && uv pip install --python .venv/bin/python -r requirements.txt
mkdir -p ~/sentinel_terms && printf 'name\t<a name to redact>\n' > ~/sentinel_terms/anonymization_terms.PRIVATE.txt
export SENTINEL_TERMS_FILE=$HOME/sentinel_terms/anonymization_terms.PRIVATE.txt   # redaction fails closed without it
make check-env                             # Python version, pinned packages, term list -> CHECK-ENV: OK (rc 1 otherwise)
make test                                  # unit tests on synthetic data -> OK (tests needing private data skip)
```

The term list (one `<category><TAB><term>` per line, at least one term; your own names, never committed) must live outside
the checkout's parent `config/` directory, which is the lab layout. Without it the tests that run the real redactor skip
with a message saying how to create it; the code itself still fails closed. Tests that read the pinned Falco rules in
`rag/raw/` (git-ignored) skip until `python -m sentinelai.rag_fetch fetch` has been run. Results of the clean-clone checks
for each release: `docs/PUBLIC_EXPORT.md` (see the tag `v1.0.x`).

```
cp -r <data package>/. release/data/       # derived data package (windows + labels, no raw telemetry)
make reproduce-sample                      # -> RELEASE-DATA MANIFEST: OK, VERIFY: REPRODUCED (x2), CI-RUN: REPRODUCED
```

What each command proves, the main claims and their limits: `docs/release/ARTIFACT_APPENDIX.md` (built to ≤ 3 pages by
`make eval-report`). Browse the data: `docs/release/RELEASE_DATA.md` (files) and `docs/release/DATA_CARD.md`.
Docker (pinned image, data mounted read-only, no network): `Dockerfile`; build/run steps in `docs/release/DOCKER_RUN.md`
(TESTED 2026-11-28 by Hermes on v1.0.0 `ed354f8`: image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED; same VM). Licence: code Apache-2.0 (`LICENSE`), data CC-BY-4.0 (`LICENSE-DATA`, + MITRE ATT&CK terms in
the package). Authors: Minh Nguyen (`CITATION.cff`). Permanent archive (DOI): after submission (owner).

## Auditing your own rules (untrusted input)

```
python -m sentinelai audit-rules --input my_rules/ --out audit_out/ --explain     # Falco and/or Sigma YAML
```
Nothing in `my_rules/` is executed, modified or uploaded; reports (`report.md`, `report.json`, `explain.{md,json}`)
are written 0600 outside the input; stdout shows counts only. Every finding carries `file:first-last` and `--explain`
quotes the exact rule (and suppression macro) lines; `report.md` has one row per rule and the ATT&CK coverage by tag
(a claim of intent, not measured detection). Static readings are INFERRED; a bypass is VERIFIED only through an evidence registry (`--evidence`);
dynamic Falco tests are always NOT TESTED here. Sigma fixtures: `my_rules/fixtures/<rule file stem>.json` with
`match` / `no_match` events. Optional: `python -m sentinelai.rag_fetch fetch` for the pinned Falco field docs and
ATT&CK bundle (`--attack`); without them the report says so.

## Developer guide

Run everything from this directory (`sentinel/`). Tests: `python3 -m unittest discover -s tests -t . -v` (modules a–g: stdlib only; from h on use `.venv/bin/python`, see `requirements.txt`)

| Module | Status | Command |
|---|---|---|
| (a) `sentinelai/schema.py` — common Event schema v1.0 (no label field; `raw_ref` back to raw evidence) | done | `python3 -m sentinelai.schema` (prints fields) |
| (b) `sentinelai/parse_falco.py` — Falco alerts → `out/events_falco.jsonl` (+ `.errors.jsonl`, `.summary.json`) | done | `python3 -m sentinelai.parse_falco --results ../results --out out` |
| (c2) `sentinelai/recover_audit.py` — fills mid-run audit gaps (rotation) of 8 runs from frozen sources in `raw_recovery/20261111/` (PRIVATE, see its PROVENANCE.md) → `out/audit_merged/<run>/{audit.log,origin.tsv,recovery_report.json}` | done | `python3 -m sentinelai.recover_audit --results ../results --recovery raw_recovery/20261111 --legacy e1_custom_20261021_010337=../analysis/e1_custom_20261021_010337_auditrecovered/audit.log --out out/audit_merged` |
| (c) `sentinelai/parse_auditd.py` — Auditd (ENRICHED) → `out/events_auditd.jsonl`; each audit msg kept only in its owner run (manifest span; adjacent rc4 logs overlapped); one Event per SYSCALL event (records merged by `audit(ts:serial)`), non-SYSCALL groups counted in summary; `--merged` reads (c2) output, `extra.origin` = snapshot/rotated/journal/legacy | done | `python3 -m sentinelai.parse_auditd --results ../results --out out --merged out/audit_merged` (run c2 first) |
| (d) `sentinelai/timeline.py` — deterministic lineage timeline: time-aware process instances (reparent to shim/init = same process; other ppid change = pid reuse), scope host / container:<cid12> (container id from shim/runc cmdline), inferred "ghost" parents for pids never exec'd, incidents = lineage root + idle split (5 s), Falco alerts anchored (±1 s, same scope, cmdline/exe) → `out/timeline/` | done | `python3 -m sentinelai.timeline build --audit out/events_auditd.jsonl --falco out/events_falco.jsonl --out out/timeline` · `python3 -m sentinelai.timeline show --timeline out/timeline --incident <id>` |
| (e) `sentinelai/ground_truth.py` + `config/technique_catalog.csv` — labels from the manifests only (Falco never read): trials (tech_id/family/group from `report/tables/mechanism_families.csv`, novelty from P0 `e4_reclassified_variants.csv`), incident + event labels attack / attempted_blocked / benign (negative_source e2_workload, e2_background, e1_background) / harness / unlabeled; link by token, else time window; `mask_tokens()` for (f) → `out/ground_truth/` | done | `python3 -m sentinelai.ground_truth --results ../results --audit out/events_auditd.jsonl --timeline out/timeline --out out/ground_truth` |
| (f) `sentinelai/features.py` — container × 15 s tumbling windows (host out of ML scope), 32 telemetry-only features (behaviour counts + generic path/argv classes, tokens masked; list in `out/features/feature_list.json`), window label attack if any attack event, blocked/unlabeled windows kept with `eval_include=False`, Falco counts as `meta_` columns (configs A/C) → `out/features/{windows.csv,window_events.tsv}` | done | `python3 -m sentinelai.features --audit out/events_auditd.jsonl --timeline out/timeline --gt out/ground_truth --out out/features` |
| (g) `sentinelai/split.py` — temporal run-disjoint split (train/val = October runs, val = ruleset custom twins, benign only; test = 2026-11-04 rc4 runs); positives in train/val = `unused_positive`; `check_no_leak` fails on any shared run/window/trial/container between fit side and test; feature sets `full` and `pre_e4` (PRIMARY) → `out/split/{split.csv,split_manifest.json}` | done | `python3 -m sentinelai.split --windows out/features/windows.csv --out out/split` |
| (h) `sentinelai/model.py` — IsolationForest (scikit-learn, pinned in `requirements.txt`; fit on train benign, log1p, 200 trees, mean of 5 seeds) + baseline rule (any of 10 frozen generic indicators > 0); threshold = 1 % FP budget on val benign; both feature sets; never computes test metrics → `out/models/{scores.csv,models_manifest.json}` | done | `.venv/bin/python -m sentinelai.model --windows out/features/windows.csv --split out/split --out out/models` |
| (i) `sentinelai/evaluate.py` + `config/run_sensors.csv` — configs A (Falco), A_warn, B (IF pre_e4), B_full, baseline_rule, C (A OR B), C_warn, D (pending P3); main table on test runs where Falco ran, side table B on all test runs; PR-AUC, recall, precision, FP/container-hour, latency; cluster-bootstrap CIs (variant/run); post-hoc diagnostics A_attr + per-ruleset subsets; `--history` appends to `benchmarks/history.csv` → `out/eval/{results.json,tables.md}` | done | `.venv/bin/python -m sentinelai.evaluate --out-root out --out out/eval --history benchmarks/history.csv` |
| (M2) `sentinelai/analysis.py` — error analysis + feature-group ablation on dev only (H1 busyness test, FN by family, FP by workload, recall at several val FP budgets, PR curves) → `out/analysis/{report.md,summary.json,pr_curves.csv}` | done | `make analysis` |
| (R10 n) `sentinelai/report_fill.py` — điền ô `⟦auto:KEY⟧` của `docs/report/CAPSTONE_REPORT.md` từ `benchmarks/reference/*.json`, `history.csv`, `SHA256SUMS.txt`, split manifest; lỗi nếu còn ô trống | done | `make report` |
| (R16) `sentinelai/findings.py` — renders `docs/M2_FINDINGS.md` ("why ML loses") from `out/analysis/summary.json` only; includes the D-039 falsification test (busyness-normalised IF) | done | `make analysis` |
| (R3 j, bước 1) `sentinelai/rag_fetch.py` — tải nguồn RAG công khai ghim theo commit (`rag/sources_manifest.tsv`) vào `rag/raw/` (git-ignored), ghi ledger SHA-256 `rag/sources_ledger.tsv`; `verify` kiểm lại offline | done | `.venv/bin/python -m sentinelai.rag_fetch fetch | verify` |
| (R4a) `sentinelai/redact.py` — che danh tính/secret bằng nhãn ổn định trước khi bất cứ gì rời máy; giữ event_id/raw_ref; bảng nhãn PRIVATE 0600 trong out/ | done | `make redact-scan` |
| (Lab 1) `sentinelai/sigma_eval.py` + `detections/sigma/` — rule Sigma (memfd, pipe→shell, LD_PRELOAD) → lint (ATT&CK v20.1 ghim) → SQL/SQLite trên dev + SPL; cổng recall `floors.json` | done | `make sigma-ci` |
| (D-073) `sentinelai/audit_rules.py` — enterprise rule audit on an UNTRUSTED directory: L0 safe read (no symlinks, size limits, no YAML aliases, input unchanged), L1 static Falco checks (incl. overlap `W_SUBSUMED`), L2 exception/allowlist branches (VERIFIED only from an evidence registry), L3 Sigma (metadata, schema mapping, SQL, fixtures, dev recall/FP); `--explain` = deterministic 1:1 explanation of every finding (no LLM, D-090). Bounded at the input limits (D-092, D-095, D-096) | done | `python -m sentinelai audit-rules --input DIR --out DIR [--evidence CSV] [--attack rag/raw/attack_enterprise] [--dev-out out] [--explain]` · `make audit-rules` · `make audit-l3` |
| (D-085/D-088) `sentinelai/model_compare.py` — local-LLM agent comparison through N3 + R5 v2, pre-registered in `config/model_compare_prereg.json`; `--publish` refused unless the run is the registered one. Needs the D-077 host-only Ollama endpoint | done (Qwen3 8B pilot: FAIL, D-089) | `python -m sentinelai.model_compare plan | smoke | run` |
| (D-106/D-108) `sentinelai/model_compare_v2.py` — pre-registered multi-model comparison (`config/model_compare_prereg_v2.json`: v2 only adds models to pilot 1), simulated `good` / `bad_all` anchors on the same cases, per-repetition median + range, rerun check vs pilot 1 | code done; runs wait for the owner's `ollama pull` | `python -m sentinelai.model_compare_v2 pins | smoke --model <label> | compare` · `make model-compare` |
| (D-093) `sentinelai/dashboard.py` — offline read-only dashboard of existing results (sources + sha256, no network, PRIVATE 0600) | done | `make dashboard` → `out/dashboard/index.html` |

One command: `make reproduce` (whole pipeline → `out/eval`, recomputes TEST-LOOK-1), `make verify` (+ byte-compare with `benchmarks/reference/`), `make dev` (dev-only eval for the development loop; never opens test), `make test`.

Project memory (read first each session): `docs/STATE.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md`, `benchmarks/history.csv`, `CHANGELOG.md`.
