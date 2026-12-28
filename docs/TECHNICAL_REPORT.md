# SentinelAI 1.3: technical report

[Back to the README](../README.md)

## 1. Scope

This report covers the parts of version 1.3 that are finished and measured: the exit gate, approvals with a data limit, revocation,
detection of programs running from memory, and the temporary cut.

**Threat model.** The attacker controls a program inside a container, possibly as root in that container. The attacker does not have
administrator rights on the host or the gate. An attacker who does can defeat the system.

**Main claim tested.** A container that is attached only to the internal network of the gateway **and that cannot build its own network packets**
cannot send data through the gate to a destination that nobody approved, and a revoked approval stops working within a fixed time, including under the
listed faults. The gate controls only traffic routed through it: a container with the `NET_RAW` capability (Docker's default) or a host with an
address on the container's network can send traffic that never passes the gate, and the automatic cut does not cover it either. The lab launcher
drops `NET_RAW`/`NET_ADMIN` and keeps the host off the network; a setup that does not do both is outside this claim. Containers with another network
are not controlled.

## 2. Design

| Part | How it works | If it fails |
|---|---|---|
| Exit gate | nftables rules in a separate gateway, which refuse by default | Destinations without an open entry stay refused |
| Approval ledger | Append-only SQLite record on a disk that containers cannot write to. Approvals and revocations are signed and checked with `ssh-keygen` | If it cannot be read, approved paths end by themselves |
| Budget program | Reads the ledger, opens approved paths with a byte limit, closes them on expiry, revocation or limit | The kernel lets approved paths out only until 30 s after the last good reading of the ledger |
| Sensor | Falco with the modern eBPF driver. Records program starts and connections | An alert is raised. There is no automatic cut without the sensor |
| Temporary cut | The address of the container is refused by the gate for at most 15 minutes. The kernel ends it without any program | A person is told. The gate still refuses unapproved destinations |

## 3. Method

- The pass criteria of sections 4 to 6 were written and fixed before the runs, and were not changed afterwards, except for the rows that section 5
  names. No run was repeated to get better numbers.
- The attack programs are harmless and send test data to a local receiver.
- Section 4: the values were counted a second time from the raw logs of the receivers by a separate program, written after the run, and agreed.
- Ranges are 95% Clopper-Pearson intervals and assume independent runs. All runs shared one machine, so the true uncertainty may be larger.
- The cases were chosen, not sampled. They are therefore not added up to one total.
- The attack programs, test cases and reviews were produced inside the project, largely with automated tools. This is not an independent evaluation.

Environment: one virtual machine with Ubuntu 22.04.5, kernel 6.8.0-149, Docker 29.10.1, nftables 1.0.2, Falco 0.45.2, Python 3.10.12, 16 GB memory,
on an Intel Core Ultra 9 275HX.

## 4. Scored trial, 26 December 2026

Run once, complete, criteria met. It was made on the version **before** the changes measured in sections 5 and 6 and was not repeated on this one.

| Measurement | Result | 95% range |
|---|---|---|
| Programs running from memory, four variants: data at an unapproved destination | none, 20 of 20 each | 83.2 to 100% each |
| Automatic cut: three waiting threads | 20/20, slowest 1.579 s | 83.2 to 100% |
| Automatic cut: program detached from its parent | **18/20**, the other 2 raised only an alert | 68.3 to 98.8% |
| Automatic cut: started through a shell from disk | 20/20 | 83.2 to 100% |
| Data leaked through an approved destination | **20/20**, not cut, with an alert | 83.2 to 100% |
| Data flow after a revocation or the end of an approval, four kinds, 20 runs each | at most 11.0 s, limit 15 s | |
| Data sent against a limit of 50,000 bytes, 20 runs each | at most 46,336 (TCP) and 49,152 (UDP) | |

- The first and the fifth row belong together. The gate stops unapproved destinations. It does not judge what is sent to an approved one.
- The largest value seen is not an upper bound.
- **Weak evidence:** in the cases with a restarted gateway or container no data arrived, but none would have arrived without SentinelAI either.
- When the ledger could not be read, a revocation took up to 72.3 s in this trial, and none took effect while the budget program was off
  (10 of 10). Section 5 measures the change that was made because of this.

## 5. Revocation under faults

Real Docker, nftables, ext4 and full disks. Seconds from the revocation to the last byte. "5 + 3" means five runs by the author and three by a second
examination inside the project on the same machine. Minimum and maximum are over all of them.

These runs were made on the version **before** the change measured in section 6, which also touched the budget program. After that change the tests and
96 checks of the gateway on the real system passed, but the runs of this table were not repeated.

| Case | Limit | Runs | Minimum | Maximum |
|---|---|---|---|---|
| No fault | 15 | 5 + 3 | 1.755 | 9.313 |
| A container fills its own disk | 15 | 5 | 4.715 | 10.369 |
| Temporary folder full | 15 | 5 + 3 | 0.452 | 9.986 |
| System disk full, except for the part kept for root | 15 | 5 | 0.524 | 7.424 |
| System disk completely full | 15 | 3 + 3 | 0.675 | 10.044 |
| Disk of the ledger full after the revocation | 15 | 5 | 1.056 | 11.004 |
| Disk of the ledger full before it: the revocation is refused and all paths close (1) | 35 | 5 | 18.567 | 26.913 |
| Ledger not readable | 35 | 5 + 3 | 20.389 | 28.520 |
| Disk of the ledger freezes after the revocation | 35 | 5 | 0.591 | 7.932 |
| Disk of the ledger freezes **before** the revocation (2) | 35 | 3 | 30.51 | **33.59** |
| Budget program killed | 35 | 5 + 3 | 18.508 | 27.264 |
| Budget program stopped | 35 | 5 + 3 | 18.698 | 26.323 |
| Gateway paused | 35 | 5 | 18.462 | 26.495 |
| Budget program restarted during the revocation | 35 | 10 | 1.262 | 7.713 |
| System disk completely full, budget program killed and restarted (2) | 35 | 3 | 18.593 | 23.587 |
| System disk completely full, connection to the gate lost (2) | 35 | 3 | 22.141 | 28.818 |
| Revocation at a random moment of the check | 15 | 20 | 1.253 | 9.834 |
| Gateway restarted | nothing arrives | 5 + 3 | | 8 of 8 |

1. The revocation must be given again. Otherwise the path opens again when the disk has room.
2. Cases of the second examination. They are not in the criteria that were fixed beforehand. The time of the frozen disk is counted from the moment it froze.

- **33.59 s is close to the limit.** The largest value seen is not an upper bound.
- In one constructed case a path that was revoked just after a fault was open again for 0.15 to 0.2 s, 3 of 3. It was not seen in 6 runs without that construction.
- Only a few approvals were stored in these runs. Reading takes longer with every approval ever stored: at about 1,200 stored approvals a revoked
  path was measured closing after 23.154 to 32.126 s, past the 15 s limit (simulated kernel, real signatures; not in this table).

**The price: valid paths that were cut** (runs of the author). Ledger not readable for 15 s or less: 0 of 20. For 20 s: 0 of 5. For 30 s: 4 of 5, silent for
8.9 to 10.0 s. For 60 s: 5 of 5, silent for 34.3 to 40.5 s. They came back 0.7 to 3.1 s after the end of the fault, with the amount they had left.

Two faults of the measuring program were found in these runs. The two cases concerned are not in this table. They were corrected and run again.

## 6. The automatic cut with a completely full system disk

Real Docker, nftables, ext4 and Falco. Seconds from the start of the harmless attack program until the address was refused by the kernel, read from
outside the program, unless the line says otherwise.

| Case | Limit | Every run |
|---|---|---|
| Room on the disk, for comparison | 10 | 1.40, 0.59, 0.84, 0.94, 0.65 |
| Disk full | 10 | 0.36, 1.68, 1.34, 1.46, 1.46 |
| Disk full, connection to the gate lost: a person is told | 20 | 0.91, 0.62, 0.37, 0.85, 0.93 |
| The same: cut, counted from the moment there was room again | 15 | 4.75, 4.67, 4.61, 4.26, 4.36 |
| Disk full, log on that disk | 10 | 1.17, 1.64, 1.51 |
| Disk full, record on that disk: cut, from the moment there was room | 15 | 2.53, 2.46, 2.24 |
| Three containers attacked at once: a person is told about the third | told | 1.43, 1.15, 1.98 |
| Cut container stopped: its address is released | 15 | 0.25, 0.29 (not counted), 0.24 |
| Cut left to its end: released by the kernel | 895 to 905 | 899.01 |

Selected cases from the reviewer's own runs of the same version, also with the disk full. They are separate from the author's runs above and are not
part of the 31. The reviewer worked inside the project.

| Case (reviewer) | Every run |
|---|---|
| Disk full | 1.15, 1.74, 1.23, 1.76 |
| Disk full, processor overloaded | 2.33, 2.57, 2.72 |
| Disk full, three containers attacked at once: the two that were cut | 2.09 and 2.94, 1.75 and 2.61, 2.10 and 2.95 |

One more run with the processor overloaded was not counted and was repeated: the reviewer's measuring tool had handed over a broken line of the sensor's
output, so nothing was cut and a person was told instead.

About the author's runs:

- 30 of 31 repeats counted. In the one marked "not counted" the disk still had 4 KB free at the start. Three more were run after this was
  seen: 0.27, 0.37 and 0.38 s. They are not part of the 31.
- Nothing was reported as cut while it was not. No more than two containers were cut at once. No healthy container was cut.
- Tests of the project ran on the same machine during the comparison runs. The disk was not full for the whole 15 minutes of the last case.

## 7. Earlier trial, 24 December 2026

An earlier version, 290 runs, criteria also fixed beforehand. These numbers are **not** added to section 4.

| Measurement | Result | 95% range |
|---|---|---|
| Legitimate tool running from memory was cut by mistake | **20/20** | 83.2 to 100% |
| Automatic cut, weakest attack pattern | **13/20** | 40.8 to 84.6% |
| Healthy container cut by mistake | 0 in 11.4 container-hours | up to about 8 per container per day (Poisson) |

## 8. Known Limitations & NOT TESTED

The full list is in the [README](../README.md#known-limitations--not-tested). For reading the numbers above, these matter most:

- One machine, one kernel, one Falco version. No result here is a rate for real attacks.
- Most fault tests have only a few runs. They show that a behaviour occurs, not how often.
- If the system clock is set back, a revocation stops counting until the clock catches up. This has been reproduced only in simulation, not on the real lab.
- If an old copy of the ledger is put back while the program is stopped, a revoked path can open again and nothing warns of it. This was shown in simulation on two later patched versions; for this version it is inferred, not tested.
- NOT TESTED: power loss, real malware, a real company's load, and long periods of running.

## 9. Reproduction

The command in the [README](../README.md#run-the-tests) runs the 539 tests from a fresh copy of this branch. They check the logic, and 8 of them use
the real nftables of the kernel in a namespace of their own.

The programs that made sections 4 to 7 and their raw data are not in this repository, because some of them hold a ready list of attack variants. The numbers of
those sections can therefore not be checked with this repository alone.
