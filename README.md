# SentinelAI 1.3

**In short:** If an attacker takes over an application running in a Linux container, SentinelAI limits where that application can send data. Every destination needs a signed approval that expires and can be revoked.

**What this project shows:** Linux container and network security (Docker, nftables), attack detection (Falco), signed approvals and tamper-evident logging, Python, and testing with pass criteria fixed in advance.

**Results, one lab:** no data reached an unapproved destination in 20 of 20 runs in each of four variants of a program running from memory. Data did leak through approved destinations (20 of 20). 539 automated tests pass.

> **Status: student research prototype, tested in one lab.** On a real system it is fit to observe, not to cut connections by itself.
> Do not rely on it as your only protection. Attack programs, test cases and reviews were produced largely with automated tools,
> and no outside expert has repeated the results.

This branch (`release/v1.3-ready`) holds version 1.3 — the `nftables` exit gate, signed approvals and hash-chained ledger (539 tests).
Version 1.2 — the Falco/auditd telemetry pipeline, Falco/Sigma rule checks and local LLM agent evaluation (1,862 unit tests) — is on the
[`main`](https://github.com/ntmingis/sentinelai/tree/main) branch and is a different code base.

## What it does

- **Refuses by default.** A container that is attached only to the internal network of the gateway **and cannot build its own network packets**
  can reach only destinations that are open in the gateway. A container with another Docker network, with the network of the host, or with the
  ability to forge packets (see the limits below) is not controlled.
- **Uses signed approvals.** Each approval has an end date and a limit on how much data may be sent. It can be revoked.
- **Closes when it cannot know.** If the approvals cannot be read, or the program that reads them stops, approved paths end by themselves.
- **Detects.** A Falco sensor records program starts and connections. Suspicious combinations raise an alert.
- **Cuts, in the lab only.** With strong evidence the container's network is cut for at most 15 minutes, for at most two containers at once.
- **Records.** Approvals, revocations and automatic cuts go into an append-only record with a hash chain. The budget program
  logs faults, paths it refuses and amounts that are used up, but not every opening or closing, and none of this goes into that record.

## Architecture

```mermaid
flowchart LR
  C[Container] -->|all outgoing traffic| G[Exit gate<br/>nftables, refuses by default]
  G -->|approved destination| D[Destination]
  L[(Approval ledger<br/>signed approvals and revocations)] --> B[Budget program]
  B -->|opens, limits and closes paths| G
  C -.->|program and network events| F[Falco sensor]
  F --> E[Evidence check]
  E -->|strong evidence| X[Temporary cut]
  E -->|weaker evidence| P[Person on duty]
  X --> G
  E --> R[(Evidence record)]
```

The gate does not need to recognise an attack to refuse an unapproved destination, so a missed detection does not open it.

## What is in this repository

| Path | Content |
|---|---|
| `sentinelai/v13_ledger.py`, `migrations/v13/` | The append-only record, its schema and its hash chain |
| `sentinelai/v13_access*.py` | Signed approvals and revocations, and the comparison with what the gate really allows |
| `sentinelai/v13_gateway_budget.py` | Budget program: amounts, end dates, revocation, and paths that end by themselves |
| `sentinelai/v13_event.py`, `v13_ingest_*.py`, `parse_falco.py`, `schema.py`, `schemas/` | Events of the sensor |
| `sentinelai/v13_response_*.py`, `v13_lab_executor.py`, `config/` | The decision whether to cut, the cut itself, and its rules |
| `lab/` | The gateway, the sensor configuration and the setup of a separate disk for the ledger |
| `tests/` | Tests for all of the above |

**Left out on purpose:** the programs that ran the attacks and made the measurements below, because some of them hold a ready list of attack
variants, including variants that are not cut automatically. One comment in the tests names `lab.ledger_disk.run`, which is one of the programs left out. The
measured results cannot be repeated with this branch alone.

Some comments name internal decision numbers (`D-...`) and documents that are not part of this branch. The package still calls itself 1.2.0.

## Run the tests

Requirements: Linux, Python 3.10 or later without further packages, **`nft` 1.0.2**, `ip`, `nsenter`, `unshare`, `ssh-keygen`,
`/etc/protocols` (package `netbase`) and unprivileged user namespaces. Without the network tools 8 tests are skipped, not passed.
**With newer `nft` two tests fail** (tried: 1.0.9, 1.1.5 and 1.1.6). It prints the rules in a form that this version does not understand. According to
the code no approved path is then opened; this was not measured. The gateway image in `lab/` has its own `nft` 1.0.2.
Measured with Ubuntu 22.04.5, kernel 6.8.0-149, Python 3.10.12, nftables 1.0.2 and OpenSSH 8.9p1.
The tests need neither a network, nor Docker, nor Falco. A plain `git clone` gives version 1.2, so name the branch. The second command runs the tests in
a network namespace that has no network:

```bash
git clone -b release/v1.3-ready https://github.com/ntmingis/sentinelai.git && cd sentinelai
unshare -rn python3 -m unittest \
  tests.test_v13_access tests.test_v13_access_log tests.test_v13_ledger tests.test_v13_ledger_term \
  tests.test_v13_response_gate tests.test_v13_lab_executor tests.test_v13_block_full_disk tests.test_v13_live_model \
  tests.test_v13_gateway_budget tests.test_v13_gateway_real tests.test_v13_event
```

Expected result with the versions above: 539 tests, all passed, none skipped.

The scripts in `lab/` need Docker, Falco or administrator rights, and build and delete containers, networks and disks. `labctl.sh open` opens a
path by hand and asks for no signature. It is meant for the lab. **Use them only on a machine that you can throw away.**

## Measured results

The pass criteria of each table in the [technical report](docs/TECHNICAL_REPORT.md) were written down before its runs. Meeting them does
not mean that no data leaked. Every line was measured in one lab, with harmless attack programs.

| Question | Result |
|---|---|
| Did a program running from memory send data to an unapproved destination? | None arrived, 20 of 20 in each of four variants |
| Was that program's container cut automatically? | 20 of 20, 20 of 20 and **18 of 20** in three variants. The other 2 raised an alert |
| Did data leak through an **approved** destination? | **Yes, 20 of 20**, with an alert |
| How long did data flow after a revocation? | At most 11.0 s |
| The same, with the system disk completely full | At most 10.044 s in 6 runs, against a limit of 15 s |
| The same, under faults of the ledger, the budget program or the gateway | Up to 33.59 s, against a limit of 35 s |
| How long until the automatic cut, with the system disk completely full? | At most 1.76 s in 9 runs (5 by the author, at most 1.68 s; 4 by the reviewer, at most 1.76 s), against a limit of 10 s. In the reviewer's heavier cases: up to 2.95 s with three containers attacked at once (3 runs, two containers cut in each), up to 2.72 s with the processor overloaded as well (3 runs) |
| Was a legitimate tool that runs from memory cut by mistake? | **Yes, 20 of 20** (earlier version) |

## Known Limitations & NOT TESTED

**Known limitations**
- **Approved destinations are a way out.** The data limit reduces what can leave. It does not stop a small or slow leak.
- **Closing when in doubt has a price.** If the ledger cannot be read for about 30 seconds, approved connections are interrupted too, until it can be read again.
- **A revocation is not instant.** Under faults it can take up to 35 seconds. A path that is revoked just after such a fault was seen open again for up to 0.2 seconds.
- **A revocation can be refused.** If it cannot be stored, the command says so and all paths close. It must then be given again, or the path opens
  again when there is room.
- **Detection misses things, and the automatic cut makes mistakes.** Only programs that run from memory are cut automatically. This is why
  the cut stays off outside the lab. There are at most three automatic cuts an hour for the whole machine.
- **No automatic cut when the sensor loses events.** A person is told instead.
- **A very active container costs.** With enough program starts and connections, or by making the sensor lose events, it can **switch the automatic
  cut off, not only delay it**; a person is then told and nothing is cut. It also makes the evidence record grow quickly.
- **The gate only controls traffic routed through it.** A container that can build its own network packets (the `NET_RAW` capability, which Docker
  grants by default), or a host that has an address on the container's network, can send traffic that never passes the gate. That traffic is not
  covered, and neither is the automatic cut. The lab launcher drops that capability and keeps the host off the network; a setup that does not do
  both is not protected. On one kernel with reverse-path filtering off this escaped to an outside machine; on another it did not. We did not establish why, so do not rely on it.
- **Many approvals slow it down, and then the time limit is missed.** Reading the ledger takes longer with every approval ever stored. At about
  1,200 stored approvals a revoked path was measured closing after 23 to 32 seconds, past the 15-second limit (simulated kernel, real signatures). The
  measurements in the report used only a few approvals.
- If very many approvals are stored, the ledger is slow to read and a revocation can then take longer than its 15-second limit; those approvals are added by a trusted operator, not by a container.
- If the administrators replace the root key, approvals that were revoked under the old key count as approved again and nothing warns of it; this needs administrator rights, not a container, and has so far been reproduced only in simulation, not on the real lab.
- If the system clock is set back, a revocation stops counting until the clock catches up. This has been reproduced only in simulation, not on the real lab.
- If an old copy of the ledger is put back while the program is stopped, a revoked path can open again and nothing warns of it. This was shown in simulation on two later patched versions; for this version it is inferred, not tested.
- **The automatic cut can come late or not at all** when the host itself is in trouble. A person is told then. The refusal by default does not depend on it.
- **Keep the sensor's output and the record on a disk that containers cannot fill.** If Sentinel's own log shares the system disk, the disk is full,
  and the link to the gateway breaks at the same time, Sentinel goes completely silent (seen 3 of 3).
- **Administrator rights on the host or the gate defeat it**, and not every change made with those rights is noticed.
- **Narrow scope.** Docker containers on Linux with IPv4. No Windows, Microsoft 365 or IPv6.
- **No independent confirmation.** The attack programs, test cases and reviews were produced inside the project, largely with automated
  tools. Blind spots may be shared. No outside expert has repeated the results.

**NOT TESTED**
- Real malware or ransomware, a real company's data or load, a second machine, or long periods of running.
- Power loss, and a physically broken disk.
- A sensor whose own files are on a full disk.
- Other versions of the kernel, Docker, nftables or Falco.

## Security and licence

Report security problems privately, see [SECURITY.md](SECURITY.md).

No licence has been chosen for the code on this branch yet. The licence on `main` was given for version 1.2.
