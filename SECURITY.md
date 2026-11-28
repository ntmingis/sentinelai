# Security policy — SentinelAI

Maintainer: **Group 8 — IAM302**, reachable through the GitHub account that hosts this repository
(<https://github.com/ntmingis/sentinelai>, Security tab). Channel and
timelines set 2026-11-28 (D-203: decided by Hermes under the owner's delegation; the owner can change them).

## Scope
- SentinelAI code (`sentinelai/`, `campaigns/`, `detections/`), its benchmark data and reports.
- Findings about third-party detectors (e.g. Falco rule exceptions) are **not** fixed here: they are reported to the
  upstream project under its own policy (see below).

## Reporting a vulnerability in SentinelAI
- Use **GitHub Private Vulnerability Reporting**: on the repository page open the **Security** tab and choose
  **"Report a vulnerability"**. Please do not open a public issue, pull request or discussion for a security problem.
  No e-mail channel is offered.
- Include: affected file/commit, steps to reproduce, impact. Do not include real credentials or personal data.
- Timelines: we acknowledge a report **within 7 days**. Coordinated disclosure (in the spirit of ISO/IEC 29147): the
  default embargo is **90 days** from the report, shorter or longer only by agreement with the reporter.

## Findings about upstream detectors
- The memfd exception bypass studied in the lab relates to public upstream items (falcosecurity/rules PR #268,
  falco issue #3444, per the project record). Any new upstream report goes through the upstream project's own
  security process and is **only sent with the owner's explicit approval** (owner gate: "gửi email cho Falco").
- Lab payloads are harmless (print a marker or run `/bin/echo`); the repository must not ship weaponised payloads.

## Data handling
- Raw telemetry (`out/`, `raw_recovery/`) contains host identifiers and is never published; release data must pass
  `make redact-scan` with 0 residual hits first.
