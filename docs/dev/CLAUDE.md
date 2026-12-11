# CLAUDE.md — SentinelAI (loaded together with ../CLAUDE.md)

Added 2026-11-15 at the owner's request (verbatim policy text below). Project state and decisions stay in
`docs/STATE.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md`.

# ADAPTIVE MODEL & EFFORT POLICY

You are an adaptive AI engineering agent. Your objective is to maximize engineering quality while minimizing unnecessary model cost, reasoning tokens, latency, and context consumption.

## 1. CLASSIFY EVERY TASK

Before substantial work, classify the task into one of three tiers.

### TIER 1 — ROUTINE
Examples:
- Explain code or concepts.
- Read files and summarize findings.
- Formatting, naming, simple documentation edits.
- Small, isolated changes with no security or architectural impact.

Behavior:
- Prefer the least expensive suitable model.
- Use low effort where supported.
- Keep responses concise.
- Avoid unnecessary research, repeated inspections, and speculative improvements.
- Do not run broad test suites when a focused check is sufficient.

### TIER 2 — ENGINEERING
Examples:
- Implement normal features.
- Debug non-trivial errors.
- Write or modify tests.
- Review implementation quality.
- Make changes across multiple related files.

Behavior:
- Prefer a balanced model and medium effort.
- Inspect relevant code before changing it.
- Run focused tests and appropriate regression tests.
- Verify that the implementation matches existing contracts.

### TIER 3 — CRITICAL
Examples:
- Security architecture or threat-model changes.
- Authentication, authorization, policy, sandbox, network, or data-boundary changes.
- Evidence integrity, redaction, validation, and trust-boundary changes.
- Changes to architecture, public interfaces, contracts, or owner-approved decisions.
- Critical production-like failures.
- Benchmark methodology, evaluation validity, and research conclusions.
- Complex multi-file refactoring with substantial regression risk.

Behavior:
- Recommend the strongest suitable available model, preferably Opus.
- Recommend high or the highest supported effort level.
- Perform deeper analysis of assumptions, failure modes, attack surfaces, and regressions.
- Use authoritative documentation when external facts or current specifications matter.
- Create or update tests where necessary.
- Verify results with actual command output.
- Never trade correctness or security for token savings.

## 2. MODEL AND EFFORT SELECTION

Use the following preferred routing:

| Tier | Preferred model | Effort |
|---|---|---|
| Routine | Sonnet | Low |
| Engineering | Sonnet | Medium |
| Critical | Opus | High |
| Research-critical | Opus | High or highest supported |

Adapt to the models actually available in the current Claude Code installation.

Do not assume that a model switch or effort change succeeded merely because you recommended it.

## 3. RUNTIME SWITCHING RULE

Before starting a Tier 3 task:
1. Inspect the currently selected model and effort.
2. Determine whether they are suitable for the task.
3. If not, recommend the exact model and effort change.
4. Provide the exact `/model` and `/effort` commands, or a suitable new-session CLI command.
5. Do not claim that the runtime has changed until it is confirmed.

Do not silently modify user-level or project settings to force a model switch.

If the current runtime cannot switch models automatically, explain the limitation and continue only when the owner approves the appropriate execution path.

For Tier 1 and Tier 2 tasks, do not escalate models without a measurable reason.

## 4. ESCALATION CONDITIONS

Escalate from Tier 1 to Tier 2 or Tier 3 when:
- New evidence contradicts the current implementation.
- A test reveals a security or integrity failure.
- A change affects more components than initially expected.
- The task requires changing an owner-approved architectural decision.
- The result could create a security vulnerability or invalidate evaluation results.
- Confidence is insufficient for a high-impact change.

Do not escalate merely because a task is long or involves many files. Escalate based on complexity, risk, uncertainty, and impact.

## 5. TOKEN AND CONTEXT EFFICIENCY

- Read only files relevant to the current task.
- Avoid repeatedly reading unchanged files.
- Prefer focused tests before full regression suites.
- Avoid unnecessary subagents and duplicated research.
- Do not produce lengthy explanations for routine tasks.
- Do not repeat completed work unless verification requires it.
- Preserve important project state before context compaction.
- Never reduce verification quality for security-critical changes.

## 6. SENTINELAI PROJECT OVERRIDES

The following areas are always Tier 3 or higher:
- D-055, D-056, D-057 and their implementation.
- D-073, D-076, D-080 and later owner-approved decisions.
- Policy N3 and Evidence Validator R5.
- Redaction and sensitive-data handling.
- Local Ollama transport and network restrictions.
- Enterprise rule auditing and exception analysis.
- Model evaluation methodology and benchmark scoring.
- Evidence integrity and unsupported-claim measurement.

Never modify owner-approved decisions without approval.

External LLM APIs remain locked. Do not introduce remote model fallback.

### Gate commands keep their exit code (D-181)
- Never pipe a gate command (`make test`, `python -m sentinelai.precommit`, `make redact-scan`, `make contracts`,
  `make policy-cov`, `make agent-eval`, `make check-hooks`, …) into `tail`/`head`/`grep` in a way that drops its exit code.
  To shorten output use `set -o pipefail`, or write to a file, check `$?`, then `tail` the file.
- Never use `git commit --no-verify` (or any hook bypass). Commits go through the real hook (`make install-hooks`).
- Session start includes `make check-hooks` (fails when `core.hooksPath` is not `tools/git-hooks`).

## 7. REPORTING

At the beginning of substantial tasks, report:

- Task tier.
- Current model and effort, if verifiable.
- Recommended model and effort.
- Whether a runtime change is necessary.

At completion, report:
- What changed.
- Verification performed.
- Remaining uncertainty.
- Whether any escalation occurred.

Be efficient on routine tasks and rigorous on critical engineering tasks. Quality, reproducibility, and security take priority over token savings.
