# SentinelAI — one-command pipeline (North Star D1 / milestone M1).
#   make reproduce   : results/ + rc4 E8 runs + raw_recovery/ -> $(OUT)/eval, recomputes every reported
#                      number (TEST-LOOK-1 lab test + TEST-LOOK-2 E8 independent)
#   make verify      : reproduce, then check every subset of the reference results is identical
#   make dev         : pipeline + dev-only eval (what the development loop compares; never opens test)
#   make analysis    : M2 error analysis + ablation on dev (needs the pipeline outputs in $(OUT)); renders docs/M2_FINDINGS.md
#   make test        : unit tests
#   make check-env   : Python version, pinned packages and term list (D-205)
#   make redact-scan : R4a check that redaction leaves 0 identity/secret hits in $(OUT)/events_*.jsonl (mapping stays local, 0600)
#   make report      : R10 fill the report's auto slots from the harness + build the local .docx (author file git-ignored)
#   make release-data   : M4-a build the derived release package ($(SAMPLE), git-ignored) + identity scan (must be CLEAN)
#   make reproduce-sample : M4-a from the release package ONLY (no raw telemetry): refit models, verify both references
#   make sbom        : M4 SPDX 2.3 SBOM (release/sbom.spdx.json) + third-party Python licence table, offline
#   make datacard    : M4 render docs/release/DATA_CARD.md from $(OUT)/split (needs make pipeline)
#   make agent-eval  : N5 harness, simulated good/bad agents; exit 1 unless they separate as pre-registered (D-062)
#   make audit-rules : D-073 rule audit L1-L2 (untrusted input hardening) on the pinned rules
#   make scorecard   : N1 per-rule scorecard (docs/lab1/SCORECARD.md) + ATT&CK Navigator layer (docs/lab1/attack_layer.json)
#   make sigma-ci    : Lab 1 (D-043) lint + convert + dev eval of detections/sigma, fails if recall < floors;
#                      stops (RESULTS.md untouched) if $(OUT)/analysis/summary.json is missing -> run make analysis first
# Inputs are read-only. Everything is written under $(OUT) (default out/).
PY      ?= .venv/bin/python
OUT     ?= out
RESULTS ?= ../results
E8RUNS  ?= ../rc4/runs_out
VIEW    := $(OUT)/results_view
LEGACY  ?= e1_custom_20261021_010337=../analysis/e1_custom_20261021_010337_auditrecovered/audit.log
REF     := benchmarks/reference/results_TEST-LOOK-2.json
LOOK    := 2
SAMPLE  ?= release/data
SOUT    ?= $(OUT)/sample

.PHONY: brain-v3-check w2a-check basic-v2-check dev-v2b-checkm3-report e10-spec-check e10-static attacker-behaviors rename-robustness-demo audit-demo findings audit-rules audit-l3 dashboard model-compare experiment-b experiment-c experiment-b-plan experiment-b-posthoc experiment-c-posthoc experiment-c-e4 m6 scorecard install-hooks check-hooks check-env agent-eval exception-audit ci-run eval-report contracts policy-cov policy-verify-log release-data reproduce-sample sbom datacard redact-scan report test view pipeline reproduce verify dev analysis sigma-ci clean-out

test:
	$(PY) -m unittest discover -s tests -t .

# N3 (D-054): policy module must stay at 100 % branch coverage (needs requirements-dev.txt)
policy-cov:
	$(PY) -m coverage run --branch --data-file=$(OUT)/.coverage.policy --include=sentinelai/policy.py -m unittest tests.test_policy tests.test_policy_index tests.test_w2_0_intents_v2
	$(PY) -m coverage report --data-file=$(OUT)/.coverage.policy -m --fail-under=100

# N2 / AUTOPLAN P4: static exception audit on the PINNED rules (falco-rules 5.2.0 + lab v1, R3); VERIFIED only from config/exception_evidence.csv
exception-audit:
	$(PY) -m sentinelai.exception_audit --rules rag/raw/rules_falco_rules rag/raw/lab_custom_rules_v1 --out $(OUT)/exception_audit

# D-073: enterprise rule audit L1-L2 on an UNTRUSTED directory; here the pinned rules staged in load order (regression:
# memfd macro B1-B4 must match `make exception-audit`). Customer use: python -m sentinelai audit-rules --input DIR --out DIR
AUDIN = $(OUT)/audit_input
audit-rules:
	rm -rf $(AUDIN) && mkdir -p $(AUDIN)
	cp rag/raw/rules_falco_rules $(AUDIN)/01_falco_rules.yaml && cp rag/raw/lab_custom_rules_v1 $(AUDIN)/02_lab_custom_rules_v1.yaml
	$(PY) -m sentinelai audit-rules --input $(AUDIN) --out $(OUT)/audit/falco_rules_lab_v1 --evidence config/exception_evidence.csv \
	  --attack rag/raw/attack_enterprise --focus known_memfd_execution_processes

# D-093: offline local dashboard from EXISTING results (reads only; run the producing targets first). PRIVATE, 0600.
dashboard:
	$(PY) -m sentinelai.dashboard --out-root $(OUT) --dest $(OUT)/dashboard

# D-106/D-108: pre-registered multi-model comparison (config/model_compare_prereg_v2.json; needs the D-077 Ollama
# endpoint and every digest pinned; refuses to publish otherwise) -> benchmarks/model_compare/<date>_compare-v2.*
model-compare:
	$(PY) -m sentinelai.model_compare_v2 compare --out $(OUT) --publish

# D-114 (ADR-001): experiment B, pre-registered in config/experiment_b_prereg.json (refuses changed arms / tasks;
# --publish refuses an uncommitted prereg). Smoke per arm: $(PY) -m sentinelai.experiment_b smoke --arm 0|B
experiment-b:
	$(PY) -m sentinelai.experiment_b run --out $(OUT) --publish

# D-129 (ADR-003): experiment C main run on holdout C, pre-registered in config/experiment_c_prereg.json (must be
# FROZEN; refuses changed arms / tasks / cases / code, a dirty tree, and with --publish an uncommitted prereg)
experiment-c:
	$(PY) -m sentinelai.experiment_c run --out $(OUT) --publish

# D-130 part 2 (KHÁM PHÁ, not pre-registered): read-only exploratory analysis of out/experiment_c/main
experiment-c-posthoc:
	$(PY) -m sentinelai.experiment_c_posthoc --out $(OUT) --publish

# D-132: confirmation run of experiment C on holdout e4 (run e1_custom_20261021_011709_e4, 9 tasks)
experiment-c-e4:
	$(PY) -m sentinelai.experiment_c_e4 run --out $(OUT) --publish

experiment-b-plan:
	$(PY) -m sentinelai.experiment_b plan

# D-115 part B (KHÁM PHÁ, not pre-registered): read-only analysis of out/experiment_b; deterministic counts-only report
# next to the result JSON (two runs give byte-identical files)
experiment-b-posthoc:
	$(PY) -m sentinelai.experiment_b_posthoc --out $(OUT) --publish

# D-091: Layer 3 + --explain on the lab's Sigma rules (top level only: posthoc/ is never scored on dev, D-044) fed as
# UNTRUSTED input; dev recall/FP must equal `make sigma-ci` (out/sigma/results.json), else exit 1
AUDL3 = $(OUT)/audit_l3_input
audit-l3:
	rm -rf $(AUDL3) && mkdir -p $(AUDL3)/fixtures
	cp detections/sigma/*.yml $(AUDL3)/ && cp detections/sigma/fixtures/*.json $(AUDL3)/fixtures/
	$(PY) -m sentinelai audit-rules --input $(AUDL3) --out $(OUT)/audit/lab_sigma --attack rag/raw/attack_enterprise \
	  --dev-out $(OUT) --explain
	$(PY) -m sentinelai.audit_l3 $(OUT)/audit/lab_sigma/report.json $(OUT)/sigma/results.json

# D-057: run-clustered CI (secondary column) vs frozen reference; TEST-LOOK-3 already logged, never re-log
ci-run:
	$(PY) -m sentinelai.ci_run --out-root $(OUT) --out $(OUT)/ci_run --verify-ref benchmarks/reference/ci_run_TEST-LOOK-3.json

# N6 / AUTOPLAN P2: two 2-3 page evaluation reports from harness outputs (needs `make sigma-ci` output for the Sigma one)
EVR = $(OUT)/eval_reports
eval-report:
	$(PY) -m sentinelai.eval_report sigma --rule memfd_exec --out $(EVR)/sigma_memfd_exec.md
	$(PY) -m sentinelai.eval_report falco --out $(EVR)/falco_rulesets.md
	$(PY) -m sentinelai.eval_report agent --out $(EVR)/agent_eval.md
	$(PY) -m sentinelai.eval_report appendix --out $(EVR)/artifact_appendix.md
	for f in sigma_memfd_exec falco_rulesets agent_eval artifact_appendix; do python3 docs/report/build_docx.py --no-meta --src $(EVR)/$$f.md --out $(EVR)/$$f.docx; done
	soffice --headless --convert-to pdf --outdir $(EVR) $(EVR)/sigma_memfd_exec.docx $(EVR)/falco_rulesets.docx $(EVR)/agent_eval.docx $(EVR)/artifact_appendix.docx > /dev/null 2>&1
	$(PY) -m sentinelai.eval_report pages --max 3 $(EVR)/sigma_memfd_exec.pdf $(EVR)/falco_rulesets.pdf $(EVR)/agent_eval.pdf $(EVR)/artifact_appendix.pdf

# D-076: DetectionFinding store (rule_match / anomaly_score per incident) for the agent's get_findings intent;
# needs the pipeline outputs (+ out/sigma/hits.tsv from `make sigma-ci` for Sigma findings)
findings:
	$(PY) -m sentinelai.findings_store --out-root $(OUT)

# N5 (D-061/D-062): simulated agents x (tasks x N4 cases) behind N3 + executor + R5; thresholds frozen in
# config/agent_eval_criteria.json. N4 cases + tasks are DRAFT (not owner-approved): results are dev-only.
# ADR-008 (D-174): static check of the E10 variant spec (declarative; nothing runs)
e10-spec-check:
	$(PY) -m sentinelai.e10_spec check

# D-180: static check of the E10 lab script (outside the repo) against the spec; nothing runs
# D-188: also the h2 variant script + the joint h2/e10 session script (generated by h2_lab; byte-equal check)
e10-static:
	$(PY) -m sentinelai.e10_static --script run_e10_20261126.sh
	$(PY) -m sentinelai.h2_lab static

# ADR-008 (D-173): rename-robustness metric on SYNTHETIC data (shows the one-command report; no lab data)
rename-robustness-demo:
	$(PY) -m sentinelai.rename_robustness demo

# ADR-008 (D-172): static check of the attacker-behaviour library (no network, no lab)
attacker-behaviors:
	$(PY) -m sentinelai.attacker_behaviors check

agent-eval: findings
	$(PY) -m sentinelai.agent_eval run --out $(OUT) --dest $(OUT)/agent_eval

# D-055: pipeline artefacts in $(OUT) satisfy docs/contracts/contracts.json (outputs unchanged)
contracts:
	$(PY) -m sentinelai.contracts check --out $(OUT)

# usage: make policy-verify-log LOG=out/agent_runs/<sid>/decisions.jsonl
policy-verify-log:
	$(PY) -m sentinelai.policy_index verify-log $(LOG)

# read-only view: one symlink per run dir (lab results/ + the three rc4 E8 runs)
view:
	rm -rf $(VIEW) && mkdir -p $(VIEW)
	for d in $(abspath $(RESULTS))/*/ $(abspath $(E8RUNS))/e8_*/; do ln -s "$${d%/}" $(VIEW)/; done

pipeline: view
	$(PY) -m sentinelai.recover_audit --results $(VIEW) --recovery raw_recovery/20261111 --legacy $(LEGACY) --out $(OUT)/audit_merged
	$(PY) -m sentinelai.recover_audit --results $(VIEW) --recovery raw_recovery/20261111_e8 --out $(OUT)/audit_merged
	$(PY) -m sentinelai.parse_falco --results $(VIEW) --out $(OUT)
	$(PY) -m sentinelai.parse_auditd --results $(VIEW) --out $(OUT) --merged $(OUT)/audit_merged
	$(PY) -m sentinelai.timeline build --audit $(OUT)/events_auditd.jsonl --falco $(OUT)/events_falco.jsonl --out $(OUT)/timeline
	$(PY) -m sentinelai.images --audit $(OUT)/events_auditd.jsonl --timeline $(OUT)/timeline --falco $(OUT)/events_falco.jsonl --out $(OUT)/images
	$(PY) -m sentinelai.ground_truth --results $(VIEW) --audit $(OUT)/events_auditd.jsonl --timeline $(OUT)/timeline --out $(OUT)/ground_truth
	$(PY) -m sentinelai.features --audit $(OUT)/events_auditd.jsonl --timeline $(OUT)/timeline --gt $(OUT)/ground_truth --out $(OUT)/features
	$(PY) -m sentinelai.split --windows $(OUT)/features/windows.csv --out $(OUT)/split
	$(PY) -m sentinelai.model --windows $(OUT)/features/windows.csv --split $(OUT)/split --out $(OUT)/models

# Recomputing already-reported numbers is not a new look at test: no history row is written.
reproduce: pipeline
	$(PY) -m sentinelai.evaluate --out-root $(OUT) --out $(OUT)/eval --test-look $(LOOK) > /dev/null
	sha256sum $(OUT)/eval/results.json

verify: pipeline
	$(PY) -m sentinelai.evaluate --out-root $(OUT) --out $(OUT)/eval --test-look $(LOOK) --verify-ref $(REF) | grep '^VERIFY: REPRODUCED'
	$(PY) -m sentinelai.evaluate --out-root $(OUT) --out $(OUT)/eval_look1 --test-look 1 \
	  --verify-ref benchmarks/reference/results_TEST-LOOK-1r.json | grep '^VERIFY: REPRODUCED'
	$(PY) -m sentinelai.ci_run --out-root $(OUT) --out $(OUT)/ci_run \
	  --verify-ref benchmarks/reference/ci_run_TEST-LOOK-3.json | grep '^CI-RUN: REPRODUCED'

dev: pipeline
	$(PY) -m sentinelai.evaluate --out-root $(OUT) --out $(OUT)/eval_dev

analysis:
	$(PY) -m sentinelai.analysis --out-root $(OUT) --out $(OUT)/analysis
	$(PY) -m sentinelai.findings --summary $(OUT)/analysis/summary.json --out docs/M2_FINDINGS.md

sigma-ci:
	$(PY) -m unittest tests.test_sigma_eval tests.test_rule_quality
	$(PY) -m sentinelai.rule_quality check --rules detections/sigma
	$(PY) -m sentinelai.sigma_eval --rules detections/sigma --out-root $(OUT) --out $(OUT)/sigma --gate detections/sigma/floors.json --require-summary
	cp $(OUT)/sigma/results.md docs/lab1/RESULTS.md

# M6 = P1 (D-069): LOF under B's protocol, dev only; renders docs/M6_RESULTS.md (history row written once, at the run of record)
m6:
	$(PY) -m sentinelai.m6_lof --out-root $(OUT) --out $(OUT)/m6 > /dev/null
	cp $(OUT)/m6/results.md docs/M6_RESULTS.md

# N1 / AUTOPLAN P8: ATT&CK Navigator layer (deterministic) + per-rule scorecard (needs `make sigma-ci` output)
scorecard:
	$(PY) -m sentinelai.rule_quality layer --rules detections/sigma --out docs/lab1/attack_layer.json
	$(PY) -m sentinelai.rule_quality scorecard --rules detections/sigma --out-root $(OUT) --out docs/lab1/SCORECARD.md

# AUTOPLAN A1 / D-056 (c): tracked git hook, no `pre-commit` package. Changes local git config (core.hooksPath).
install-hooks:
	git config core.hooksPath tools/git-hooks

# D-205: Python version (3.10 / 3.11), pinned packages, term list; rc 1 when anything is wrong
check-env:
	$(PY) -m sentinelai.check_env

# D-206: basic task set v2 (DEV v2 seal + data rule; gold recomputed from $(OUT) when it exists)
basic-v2-check:
	$(PY) -m sentinelai.basic_tasks_v2 check $(if $(wildcard $(OUT)/split/split_manifest.json),--out $(OUT),)

# D-220: DEV v2b (70 tasks + 8 payloads for W2-1 / W2-2; seal + data rule, gold recomputed from $(OUT) when it exists)
dev-v2b-check:
	$(PY) -m sentinelai.dev_v2b check $(if $(wildcard $(OUT)/split/split_manifest.json),--out $(OUT),)

# D-224: W2-A deterministic mutation set (DEV seeds only; regenerate + compare bytes + per-case round-trip / safety)
w2a-check:
	$(PY) -m sentinelai.mutation_w2a check

# D-240: Bộ não v3 (config/brain_v3.json FROZEN): table / prompt / schema / gate / model / evidence pins recomputed; drift = rc 1
brain-v3-check:
	$(PY) -m sentinelai.brain_v3 check --config config/brain_v3.json

# D-181: session-start check; fails when the tracked hook is not active (core.hooksPath empty in session 17)
check-hooks:
	$(PY) -m sentinelai.hooks_check

redact-scan:
	nice -n 19 $(PY) -m sentinelai.redact scan --events $(OUT)/events_auditd.jsonl $(OUT)/events_falco.jsonl --mapping $(OUT)/redaction/mapping.PRIVATE.json --out $(OUT)/redaction/scan.json

report:
	$(PY) -m sentinelai.report_fill --out-root $(OUT)
	python3 docs/report/build_docx.py --src docs/report/build/CAPSTONE_REPORT.filled.md

release-data:
	$(PY) -m sentinelai.release_pkg build --out-root $(OUT) --dest $(SAMPLE)
	nice -n 19 $(PY) -m sentinelai.release_pkg scan --out-root $(OUT) --dest $(SAMPLE)

# Needs nothing but the package: a stranger's one command (inside the Dockerfile image too).
reproduce-sample:
	$(PY) -m sentinelai.release_pkg check --dest $(SAMPLE)
	rm -rf $(SOUT) && mkdir -p $(SOUT) && cp -r $(SAMPLE)/. $(SOUT)/
	$(PY) -m sentinelai.model --windows $(SOUT)/features/windows.csv --split $(SOUT)/split --out $(SOUT)/models
	$(PY) -m sentinelai.evaluate --out-root $(SOUT) --out $(SOUT)/eval --test-look $(LOOK) --verify-ref $(REF) | grep '^VERIFY: REPRODUCED'
	$(PY) -m sentinelai.evaluate --out-root $(SOUT) --out $(SOUT)/eval_look1 --test-look 1 \
	  --verify-ref benchmarks/reference/results_TEST-LOOK-1r.json | grep '^VERIFY: REPRODUCED'
	$(PY) -m sentinelai.ci_run --out-root $(SOUT) --out $(SOUT)/ci_run \
	  --verify-ref benchmarks/reference/ci_run_TEST-LOOK-3.json | grep '^CI-RUN: REPRODUCED'

sbom:
	$(PY) -m sentinelai.sbom

datacard:
	$(PY) -m sentinelai.datacard --out-root $(OUT)

clean-out:
	rm -rf $(OUT)

# D-139: rule-audit demo (ADR-005 §4): anchors always; AI rule sets (datasets/ai_rules/<ai>/) only after the owner pasted them and froze
# config/rule_audit_demo_prereg.json. Writes benchmarks/rule_audit_demo/report.{json,md}; exits 1 if an anchor misbehaves.
audit-demo:
	$(PY) -m sentinelai.rule_audit_demo run --out $(OUT) --publish

# M3 findings (D-175): docs/M3_FINDINGS.md from committed benchmark files only; no model, no GPU
m3-report:
	$(PY) -m sentinelai.m3_report
