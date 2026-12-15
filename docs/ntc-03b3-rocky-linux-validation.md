# NTC-03B3 Rocky Linux functional smoke validation

Status: **functional smoke PASS for the tested Rocky Linux 9.9 laboratory
configuration only**, 15 December 2026. Formal Rocky Linux distribution
qualification is **UNVERIFIED**. RHEL validation, NTC-03B4 operational impact,
M5 and the integrated M7 gate remain open. This record supplements the
[NTC-03A acceptance protocol](ntc-03a-enterprise-linux-validation.md); it does
not revise the [product roadmap](product/PRODUCT_ROADMAP.md).

## Objective, scope and provenance

The operator ran four one-shot NTC-01 invocations on a Rocky Linux VM. A
separate offline central validation checked the original private outputs with
the existing strict NTC-02 loader and evaluator. No new collection, VM action,
package installation, Wazuh integration or deployment occurred during central
validation or this documentation consolidation. The original samples and
central report remain outside Git. Their hashes establish byte integrity,
not execution authenticity or counter correctness.

The source baseline was branch `feat/m4-wazuh-alert-contract`, commit
`e5f6b3cc441fb0df0fb48d3734dc1075251aa120`. At consolidation preflight,
the tracked tree and index were clean; the existing untracked `experiments/`
and `review/` directories were preserved. The 206-entry source manifest
passed its index-blob check. NTC-01 SHA-256 was
`eddca0d88bcc9aa3116ded4cff487d634662c2d5fbf1e9090fefa7e063bb860d`;
NTC-02 SHA-256 was
`fd6a84188cd90ab08f7a2f34dda3f3d0adc555c2e3410f8bcb6cbe8640fd34a8`.

## Tested environment and native executions

The operator reports Rocky Linux 9.9 Minimal, x86_64, kernel
`5.14.0-741.22.1.el9_9.x86_64`, one vCPU, approximately 3.6 GiB
guest-visible RAM and an XFS root filesystem. `/bin/sh` resolved to Bash.
SELinux was Enforcing with targeted policy; the interactive account ran in
`unconfined_t` with UID/GID 1000 and zero effective capabilities. Firewalld
was active. All four NTC-01 runtime utilities (`sh`, `awk`, `od` and `date`)
were available. No additional packages were installed. Chrony and GNU Time
were unavailable. These environment facts are operator-reported, not fresh
independent measurements or a complete image and package inventory.

The operator performed separate `lo` and `ens18` smoke calls, followed by two
combined-interface calls. The four original `stdout.json` files are 681,
700, 1162 and 1162 bytes respectively; all four `stderr.log` files are empty.
The retained execution metadata reports exit code 0, UID 1000 and zero
effective capabilities for each call. The first smoke wrapper used `$$` for
capability inspection; subsequent wrappers used `BASHPID`. The first wrapper's
process attribution is therefore limited. The central validation did not
reproduce native execution or independently establish the VM's SELinux
context, capability state or package inventory.

The four original `ntc-01/v1` samples all passed strict loading and sample
validation with `status=ok`. They contain 48/48 valid canonical decimal
counter observations. Interface ordering matched the selected configurations:
`lo`; `ens18`; then `lo, ens18` twice. Observed `lo` identity was stable with
ifindex/iflink 1/1 and operstate `unknown`; `ens18` was stable with 2/2 and
operstate `up`. The four endpoint labels exactly matched the separately
supplied authorized laboratory label. The four boot identifiers matched one
another and each matched an independently supplied SHA-256 digest calculated
from the ASCII boot value without a newline. Neither raw identifier is
reproduced here. Sample timestamps agreed with the respective execution
metadata. Absolute clock accuracy and continuity remain unverified.

## Evidence integrity and local access

Central validation verified all 12 original file hashes before and after the
offline evaluation. The report lists each file size and digest. Its SHA-256 is
`1037745a98ec35181ec82e0e1448b3e46418b6e53b91c16d417821e8b53cf1ae`;
this digest was rechecked during consolidation. The original stdout digests,
in sample order, are:

| Sample | SHA-256 |
| --- | --- |
| smoke-lo | `e63a7692fa14e6f98da9b2e3acecdd5c1134d3c772d5aa254165e6a203ada5f5` |
| smoke-ens18 | `fb8c7c58d3d242f3df065a0c53164ae688e6b0f832ac563f042da48a9670ae90` |
| combined-A | `e074390ab916e3164c968b9d7c57c3b285beb47996090bc2e77b3389c00f2331` |
| combined-B | `c1de2375082e27eb0b2628758d2585b2a5902fb3e29b452c2ccadc0b642dbc2a` |

The metadata digests were calculated centrally but had no independently
recorded historical digest in this task. Windows ACL inspection showed the
operator as owner with FullControl, SYSTEM and Administrators with
FullControl, and `CodexSandboxUsers` with ReadAndExecute access on the private
evidence. This access was observed, not independently authorized. Permissions
were not changed. The supplementary identity and ACL checks are recorded
separately outside Git; the original report and evidence were preserved.

## NTC-02 success-pair evaluation

Combined-A was the previous sample and combined-B the current sample. The
existing evaluator returned `ntc-02/v1`, `pair_eligibility=eligible`,
`status=complete`, 16 qualified deltas, no unknown or unavailable deltas, and
null top-level reason. Both interfaces had `identity_consistency=observed_match`,
`continuity=unknown` and null interface reason. Independent subtraction of
the validated decimal values matched every evaluator delta:

| Interface | Counter | Expected | Actual |
| --- | --- | ---: | ---: |
| ens18 | rx_packets | `123` | `123` |
| ens18 | tx_packets | `117` | `117` |
| ens18 | rx_bytes | `9216` | `9216` |
| ens18 | tx_bytes | `13146` | `13146` |
| ens18 | rx_dropped | `0` | `0` |
| ens18 | tx_dropped | `0` | `0` |
| ens18 | rx_errors | `0` | `0` |
| ens18 | tx_errors | `0` | `0` |
| lo | rx_packets | `0` | `0` |
| lo | tx_packets | `0` | `0` |
| lo | rx_bytes | `0` | `0` |
| lo | tx_bytes | `0` | `0` |
| lo | rx_dropped | `0` | `0` |
| lo | tx_dropped | `0` | `0` |
| lo | rx_errors | `0` | `0` |
| lo | tx_errors | `0` | `0` |

All 16 results were `qualified_delta` with null reason, null `average_rate`
and `rate_reason=unreliable_time_basis`. Four deltas were positive and twelve
were zero; none were negative. Qualification establishes arithmetic on
reported cumulative observations, not uninterrupted continuity, measured
traffic over the interval or a reliable rate.

## Regression and NTC-03A gates

The prior central validation ran the exact Python block in the current GitHub
Actions native endpoint step under non-root WSL UID 1000 with `python3 -B`:
53/53 tests passed in 35.370 seconds, with zero failures, errors, skips,
expected failures or unexpected successes. Both NTC-01 and NTC-02 modules
were discovered. This consolidation rechecked the source manifest and
evidence; it did not rerun the regression suite or CI.

| Gate | Disposition | Scope or remaining evidence |
| --- | --- | --- |
| A. Repository and synthetic | PASS in verified offline scope | Exact baseline, source hashes, manifest and 53/53 WSL regressions. |
| B. Environment inventory | UNVERIFIED | Operator inventory is incomplete; image provenance and full policy, mount, namespace and package ownership checks remain. |
| C. Unprivileged native collection | PASS for functional smoke only | Four successful samples and metadata; native error/partial paths and confined execution remain unverified. |
| D. Security/read-only | UNVERIFIED | No runtime syscall trace, complete mutation audit or process-tree containment proof. |
| E. Operational impact | UNVERIFIED | No calibrated CPU/RSS measurement, process-tree accounting or representative statistical campaign. |
| F. Collector/evaluator interoperation | PASS for the tested success pair only | Exact 16/16 deltas; native error/partial interoperability and clock continuity remain open. |
| G. Distribution decision | UNVERIFIED | Formal independent maintainer and focused security reviews of A-F are outstanding. |

## Independent report review and disposition

The owner reports a document-based review in the BlueGuard ChatGPT project:
**APPROVED WITH MINOR FINDINGS**, limited to functional smoke validation and
NTC-02 interoperability. It did not independently rerun tests or inspect the
original local files, and it does not replace Gate G review. No critical or
high-severity findings were reported.

| Finding | Severity | Disposition |
| --- | --- | --- |
| F01 | Low | The initial report checked boot consistency without comparing the environment inventory. The supplementary strict-loader digest check passed for all four originals. |
| F02 | Low | The first wrapper used `$$` instead of `BASHPID`; its capability-inspection attribution remains limited. |
| F03 | Low | `CodexSandboxUsers` read access was observed in the Windows ACL. Its authorization remains unverified; ACLs were not modified. |
| F04 | Informational | The first one-off central validation wrapper had a configuration-list error. The corrected wrapper passed; no repository remediation was needed. |
| F05 | Medium | Formal distribution qualification gates remain incomplete and open. |

## Residual limitations and next activity

Absolute clock accuracy and continuity, calibrated CPU/RSS, runtime syscall
behavior, complete process-tree containment, a full pre/post system mutation
audit and all native error paths remain unverified. No capture completeness,
packet-loss, Wazuh integration, live-source admission or production-readiness
claim follows. The interactive `unconfined_t` run does not qualify a future
confined service account. RHEL validation is pending. NTC-03B4 operational
impact remains pending. M5 and integrated M7 gates are unchanged.

The next proposed activity is to plan the remaining NTC-03A and NTC-03B4
measurements, including a reviewed standard-image inventory, native error and
confinement checks, runtime security evidence and calibrated resource
assessment, under separate authorization. A narrowly scoped distribution
support decision requires the formal Gate G reviews after that evidence.
