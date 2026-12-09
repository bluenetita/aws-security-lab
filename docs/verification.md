# Verification matrix and read-only checks

## NTC-03B2 operator-supplied native functional pilot (9 December 2026)

The operator reports a **PASS within the tested laboratory configuration**.
Documentation review HEAD is `37e50ab0e6d0aa41ccfd3f6e4d1b57a3673418b0`;
Codex did not access the VM or reproduce collection. The environment was
Ubuntu 24.04.4 LTS, x86_64, unsigned Mainline Linux 6.9.9-060909-generic,
one vCPU, approximately 3.8 GiB RAM, UID 1000 with zero effective
capabilities, and AppArmor enabled with an unconfined execution context.
It had dash 0.5.12-6ubuntu5, GNU Coreutils 9.4-3ubuntu6.3, GNU AWK 5.2.1
and GNU Time 1.9. No additional
packages were installed. Original VM image provenance is unverified.

| Native observation | Interface selection | Valid counters | Wall / reported CPU | JSON bytes |
| --- | --- | --- | --- | --- |
| T01 | Loopback | 8/8 | 40 / 40 ms | 690 |
| T02 | Ethernet | 8/8 | 40 / 30 ms | 701 |
| T03 | Loopback and Ethernet | 16/16 | 70 / 60 ms | 1181 |
| T04 | Loopback and Ethernet | 16/16 | 70 / 70 ms | 1181 |

The four calls occurred in separate execution windows: two individual
observations and one bounded two-observation campaign. They were **not** one
five-minute campaign. All four had exit zero, empty stderr, no timeout and
3840 KiB reported maximum RSS. Totals: 4/4 successful, 48/48 valid counter
observations, 16/16 evidence checksums verified centrally, and 33980 bytes
retained in the private VM pilot directory. Operator-supplied postflight
observations report
unchanged kernel, UID/GID, observed capabilities and AppArmor execution
context; the same observed interfaces; available sysfs and procfs; and no
recorded monitor PID/PGID groups observed. The private evidence directory
had mode 700 and retained 33980 bytes. These observations do not constitute
complete system-state attestation or complete process-tree cleanup proof;
deletion of retained evidence was not reported. Maximum RSS is not calibrated
aggregate process-tree peak RSS.

Exactly one temporal native pair, T03–T04, was evaluated across the two
interfaces. NTC-02 returned `status=complete`, `pair_eligibility=eligible`
and `delta_counts` of 16 qualified, zero unknown and zero unavailable. The
central validation wrapper independently checked same boot identity and
arithmetic correctness for all 16 qualified deltas. Ethernet had eight
qualified deltas (four positive, four zero); loopback had eight (all zero).
Each had `identity_consistency=observed_match`, `continuity=unknown` and
`average_rate=null`. These are conditional counter observations, with no
capture completeness, loss or Zeek reconciliation claim. The earlier
NTC-03B1 results below are synthetic fixture evidence, not native pilot
observations. The [NTC-03A gate map](ntc-03a-enterprise-linux-validation.md)
keeps full qualification open, as do M5 and integrated M7. No statistical
performance acceptance, execution authenticity guarantee, runtime syscall
trace or complete no-network/no-write proof follows from this pilot.

## NTC-03B1 offline consolidation (9 December 2026)

The owner reports an independent **GO for offline consolidation** of
`review/BlueGuard-NTC-03B1-scenario-abort-20261209-0fc3732.zip`, SHA-256
`d59c7705cdf9ec90d2ce5a725c1c36aa2d1095e7217e603717b71e96e7d00c61`.
The reviewer verified ZIP CRC, all ten internal hashes, the earlier NTC-01
15/15 and NTC-02 12/12 manifests, archived smoke/pilot evidence, and
independently recalculated benchmark quantiles. The reconstructed Debian
13.3/Python 3.13.5 suite passed 53/53 tests without skips in 31.904 seconds
under UID 1000 with zero effective capabilities (17 NTC-01, 13 NTC-02,
23 NTC-03B1). A synthetic local Git commit stood in for the unavailable
original checkout. Additional missing-TX, invalid-boot and missing-RX-error
faults stopped at calls 7, 15 and 20. The reviewer found F03-R2 and all
earlier NTC-03B1 findings resolved within this offline scope, with no new
blocking finding. These are owner-supplied independent results.

| Fresh local WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, ordinary UID | 53/53 passed: 17 NTC-01, 13 NTC-02, 23 NTC-03B1 |
| Exact existing Native Endpoint Regression Tests Python block | 53/53 passed without skips; `test_ntc03b1.py` discovered |
| Host pipeline discovery | 99/99 passed |
| App-local pytest | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Fresh standalone smoke and pilot | 21/21 and 46/46 completed; 15/15 comparisons each; zero failed, timed-out or excluded |

The two campaigns are synthetic fixture executions and do not establish
execution authenticity, native distribution compatibility, operational
impact or approved performance thresholds. The harness assumes trusted local
fixtures and utilities; filesystem swap races and uninterruptible kernel I/O
remain limitations. Process-tree CPU/RSS attribution is Unavailable.
NTC-03A native gates B-G, M5 and integrated M7 remain open. No NTC-03B2,
native collection, VM access, merge or deployment occurred.

## NTC-03B1 scenario-abort remediation (9 December 2026)

The owner reports independent integrity verification of the prior archive,
SHA-256 `9f108b9f3325ca56ad097e38c8e5f4f335a6b65eabf7cce8a47749543cca01a3`,
all ten manifest entries, 50/50 native tests without skips, ten additional
packager rejections and successful smoke/pilot acceptance. F02-R1 and the
earlier F03-R1 benchmark and cleanup cases were resolved. F03-R2 reproduced
an unexpected partial baseline scenario that ran through all 21 smoke calls
and failed to return diagnostic evidence. These are owner-supplied results.

| Fresh local offline WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, ordinary UID | 53/53 passed: 17 NTC-01, 13 NTC-02, 23 NTC-03B1; no skips |
| Host pipeline discovery | 99/99 passed |
| App-local pytest | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Fresh standalone smoke and pilot | 21/21 and 46/46 completed; 15/15 comparisons each; zero failed, timed-out or excluded |

Focused regressions run the unchanged collector on private synthetic
fixtures. A missing `rx_packets` value in the sixth smoke invocation, the
baseline scenario, now produces exactly six attempted and completed calls,
one scenario record classified `partial`, an explicit baseline abort reason,
known cleanup success, a nonzero CLI exit and valid diagnostic evidence.
An unexpected error envelope in that ordinary scenario also stops after six
calls with valid aborted evidence. Full campaigns retain the intended
`partial` classifications for `missing_counter` and `invalid_counter` and
the intended error-envelope classification and reason. The actual packager
rejects the aborted scenario report and accepts valid complete reports;
existing benchmark abort and cleanup regressions remain passing.

These are synthetic local checks only. Process-tree CPU/RSS attribution is
Unavailable; native distribution compatibility, operational impact and
performance acceptance remain Unverified. NTC-03A native gates, M5 and
integrated M7 remain open. No native collection, VM access, CI change,
package installation or deployment occurred.

## NTC-03B1 final focused remediation (9 December 2026)

The owner reports independent verification of the preceding remediation ZIP,
SHA-256 `7210a6f734ea1c9d2a7ee3faee7e6f1097f0d94d348a27781b5d68847910d361`,
all ten manifest entries, 45/45 reconstructed native tests on Debian 13.3,
165 evaluator-result mutations, and both archived smoke and pilot reports.
Git HEAD retrieval was simulated in that reconstructed environment. Findings
NTC03B1-F02-R1 and NTC03B1-F03-R1 prompted this final local candidate.

| Fresh local offline WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, ordinary UID | 50/50 passed: 17 NTC-01, 13 NTC-02, 20 NTC-03B1; no skips |
| Host pipeline discovery | 99/99 passed |
| App-local pytest | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Fresh standalone smoke and pilot | 21/21 and 46/46 completed; 15/15 comparisons each; zero failed, timed-out or excluded |

Focused tests use the actual packager to reject oversized successful output,
impossible calibration, boolean exit codes, boolean or floating evaluator
counts, changed fixture hashes, incomplete reports, and genuine aborted
reports. The packager accepts valid complete reports. Separate regressions
produce an actual missing-counter partial observation, an unexpected error
envelope, and preparation failures with known cleanup failure; aborted reports
pass semantic validation only with `require_complete=False`. The fixture hash
is independently reconstructed for the fixed local synthetic tree, while
SHA-256 and JSON validation cannot prove execution authenticity. Native
distribution support, process-tree CPU/RSS attribution, operational impact
and performance acceptance remain Unverified or Unavailable as specified in
the [harness contract](../tools/ntc03b1/README.md). NTC-03A native gates,
M5 and integrated M7 remain open. No native collection, VM access, CI change,
package installation or deployment occurred.

## NTC-03B1 independent-review remediation (9 December 2026)

The owner reports independent verification of the initial NTC-03B1 archive
SHA-256 `0d23e3ec470ac9dba24cea708374cc201189fe277c6fe9d9870f0b47ebd39b95`,
CRC, all ten internal hashes, source hashes, archived quantiles and 39/39
reconstructed tests on Debian 13.3/Python 3.13.5/UID 1000 with zero effective
capabilities. Git HEAD retrieval alone was mocked due to the absent full
checkout. Findings F01-F03 blocked consolidation. The local remediation and
[versioned evidence contract](../tools/ntc03b1/README.md) require exact
collector shape and error reason, full NTC-02 outcomes including null deltas,
complete validated reports before packaging, and structured abort evidence.
The review manifest verifies bytes, not execution or authenticity.

| Fresh local WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, ordinary UID | 45/45 passed: 17 NTC-01, 13 NTC-02, 15 NTC-03B1; no skips |
| Host pipeline discovery | 99/99 passed |
| App-local pytest | 143 tests and 87 subtests passed; existing Starlette/TestClient deprecation warning |

Finding-specific tests mutate evaluator results, report completeness,
classifications, source hashes, statistics, cleanup and JSON encoding; they
exercise successful packaging and rejection of failed or incomplete reports.
Fresh standalone smoke and pilot reports in `review/` record 21/21 and 46/46
completed collector calls respectively, 15/15 full comparisons each, and
zero failed, timed-out or excluded calls. The strict packager accepted these
reports for a replacement local review archive; CRC, internal hashes and
workspace source bytes were checked after packaging.
These are synthetic local results. Native compatibility, reliable process-tree
CPU/RSS, syscall trace, operational impact and performance acceptance remain
Unverified. NTC-03A gates B-G, M5 and integrated M7 remain open. No native VM,
CI, package installation or deployment action was performed.

## NTC-03B1 offline harness review candidate (9 December 2026)

At HEAD `0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract`, the tracked tree and index were clean before
edits; existing untracked `review/` and `experiments/` were preserved. The
owner reports successful GitHub Actions run `47903612387` for that baseline;
its remote logs were not checked and it does not cover this candidate. The
[harness contract](../tools/ntc03b1/README.md) defines private synthetic
fixtures, bounded smoke/pilot execution, strict versioned evidence, real
collector JSON passed to NTC-02, monotonic timing, supervision and explicit
unavailable process-tree resource metrics. It is an offline review candidate,
not an authorized native VM run or a distribution support result.

Fresh local WSL Python 3.12.3 checks under the ordinary account passed the
new harness suite 9/9, full native endpoint discovery 39/39 (the prior 30
plus nine), host pipeline 99/99, and app-local pytest 143 tests plus 87
subtests. The application emitted its existing Starlette/TestClient
deprecation warning. The smoke and pilot profiles both completed within the
new suite with all 15 evaluator comparisons matching expected status,
reason and exact deltas. These are synthetic WSL results only. CPU and memory
process-tree attribution, native compatibility, runtime syscall trace,
operational impact and performance acceptance remain Unverified. NTC-03A
gates B through G, M5 and integrated M7 remain open. No CI workflow change,
package installation, native telemetry collection or deployment occurred.

## NTC-03A independent review and consolidation (7 December 2026)

The approved proposal archive
`review/BlueGuard-NTC-03A-proposal-20261207-8d33b59.zip` matched SHA-256
`1da3ba2343ebe5036619763807f88e32c9169b3450e8e5e21572a6c6b81b808e`.
Fresh local inspection at HEAD `8d33b599a3259cf8b30ec55d50f981666196ad5e`
confirmed the branch, empty index, intended five-file scope, six internal
SHA-256 entries and byte-for-byte match of all five repository files before
the review-record edits. Existing untracked `review/` and `experiments/`
were preserved. The owner reports independent archive CRC integrity, review
of all five files, consistency with NTC-01 and NTC-02, 15/15 and 12/12
previous archive manifest entries respectively, and historical-document
preservation. The independent verdict was **GO for documentation-only
proposal consolidation** with no blocking architectural finding. Those
review results are owner-supplied; no native VM, runtime or resource test
was performed.

The independent observations are execution prerequisites, not completed
validation:

| Observation | Required before future NTC-03B execution |
| --- | --- |
| NTC03A-O01 | Run smoke and small pilot benchmarks first; approve total invocations, runtime, storage budget and abort conditions before the full 6,000-run-per-configuration campaign. |
| NTC03A-O02 | Calibrate tools and report maximum RSS, aggregate process-tree RSS and cgroup memory as distinct metrics; do not substitute one for another when evaluating thresholds. |
| NTC03A-O03 | Define the precise acceptance statistic for every resource metric, handling of failures, observer overhead, per-run deadlines and campaign stop conditions. Separate syscall tracing from normal performance runs. |
| NTC03A-O04 | Use ordered sample pairs for NTC-02 interoperability, separate from rapid benchmark calls. Account for second-resolution timestamps, duplicate/conflicting observations and existing pair-comparability rules without changing NTC-01/NTC-02. |

The [proposal](ntc-03a-enterprise-linux-validation.md) remains a planning
document. Its performance thresholds are unapproved hypotheses, and no
Ubuntu Server, RHEL or Rocky Linux support claim follows. NTC-03B1 is the
next proposed isolated offline harness implementation and review; no such
implementation or native VM operation is authorized by this consolidation.

## NTC-03A validation proposal (7 December 2026)

The [NTC-03A plan](ntc-03a-enterprise-linux-validation.md) proposes native
Ubuntu Server, RHEL and Rocky Linux configuration-specific evidence gates.
It records no new test run, VM inventory, runtime trace or resource result.
The owner's reported baseline CI run is `47888885205` at
`8d33b599a3259cf8b30ec55d50f981666196ad5e`; its status is reported
successful, while remote logs returned HTTP 403 and exact native-test counts
remain unverified. Earlier synthetic and WSL results below retain their
original provenance and do not close NTC-03 gates.

## NTC-CI-01 final offline consolidation (7 December 2026)

The approved remediation archive
`review/BlueGuard-NTC-CI-01-remediation-20261207-809a5e4.zip` matched SHA-256
`559e6de2b5a360bffd43648f29f376b35a3171acecbfa5694a0f57c536153102`.
Fresh local inspection before this documentation update verified ZIP CRC,
all five internal SHA-256 entries, the three reviewed working-tree files
and the complete patch. The index was empty and no unrelated tracked files
were changed.

The owner reports independent **GO for offline consolidation** after
verifying the ZIP and five manifest entries, normalized Git blob identities,
workflow structure, preserved documentation, YAML and Bash syntax. The
reviewer ran the exact step on Debian 13.3/Python 3.13.5 under UID 65534:
30/30 tests passed without skips (17 NTC-01, 13 NTC-02). Seventeen
additional synthetic workflow scenarios produced expected exit codes;
simulated UID 0 was separately rejected. The combined suite came from
previously approved NTC archives with reverified manifests. NTC-CI01-F01
and NTC-CI01-O01 are resolved within the reviewed offline scope. These are
owner-supplied independent results, not fresh local or remote CI results.

| Fresh local WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, UID 1000 | 30/30 passed (17 NTC-01, 13 NTC-02), no skips |
| Exact extracted workflow step, UID 1000 | Exit 0; 30/30 passed without skips |
| Full host pipeline discovery | 99/99 passed |
| App-local `.venv/bin/python -B -m pytest -q -p no:cacheprovider tests` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Existing PyYAML parse, `bash -n`, both trigger path lists | Passed |
| `git diff --check` | Passed |

These local checks ran on the full checkout and used no new dependencies.
Remote GitHub Actions validation for the consolidation commit is a separate
post-push check. Synthetic CI fixture testing does not verify Ubuntu, RHEL
or Rocky Linux enterprise compatibility, operational impact, absolute
interface or network namespace identity, counter continuity, complete
capture, packet-loss bounds or production readiness. M5 and integrated M7
gates remain open.

## NTC-CI-01 independent-review remediation (7 December 2026)

The owner reports that the first review archive at SHA-256
`5851f7df5af479e99a4134f5d3db1929f9af9b379ee6512674c3b24689ae45ae`
passed integrity, five manifest-entry, patch, YAML and Bash checks.
Independent Debian 13/Python 3.13.5/UID 1000 testing passed 30/30 NTC
tests without skips; that suite was reconstructed from approved NTC
archives. The reviewer reproduced NTC-CI01-F01: output greps allowed skipped
tests and expected failures to exit zero. NTC-CI01-O01 identified the two
missing native endpoint trigger paths. Those are owner-supplied review
findings, separate from the local checks below.

The remediated step still runs on the existing `ubuntu-24.04` job with a
five-minute timeout. Standard-library `unittest` discovers the complete
`test_*.py` suite and prints verbose results. The gate checks discovered
tests in both required modules and rejects zero tests, failures, errors,
skips, expected failures, unexpected successes and UID 0. No fixed total
test count or separate runner script is needed. The existing push and
pull_request path lists each add only `blue-team/native-endpoint/**` and
`tests/native_endpoint/**`.

| Fresh local WSL Python 3.12.3 check | Result |
| --- | --- |
| Full native endpoint discovery, UID 1000 | 30/30 passed: 17 NTC-01, 13 NTC-02, no skips |
| Actual extracted workflow step on the full checkout | Exit 0, 30 tests, both modules, no skips |
| Full host pipeline discovery | 99/99 passed |
| App-local `.venv/bin/python -B -m pytest -q -p no:cacheprovider tests` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Existing PyYAML parse, `bash -n`, both trigger path lists | Passed |
| Temporary synthetic suite: both modules pass | Exit 0 |
| Temporary synthetic suites: failure, import error, empty discovery, missing NTC-01, missing NTC-02 | Each exited nonzero |
| Temporary synthetic suites: all skipped, NTC-01 fully skipped, NTC-02 fully skipped, one individual skip | Each exited nonzero |
| Temporary synthetic suites: expected failure, unexpected success | Each exited nonzero |
| Temporary `sitecustomize` shim reporting UID 0 | Guard exited nonzero; this simulated root, without privileged execution |
| `git diff --check` | Passed |

The 12 synthetic suite scenarios and UID shim used temporary directories
outside tracked source. They validate the workflow gate's local exit
behavior, not GitHub-hosted execution. A new pushed commit and successful
remote CI run remain pending after independent review and authorization.
Fixture testing cannot establish Ubuntu, RHEL or Rocky Linux enterprise
compatibility, operational impact, capture coverage or production
readiness. M5 and integrated M7 gates remain open.

## NTC-CI-01 offline CI coverage candidate (7 December 2026)

At pre-edit HEAD `809a5e4d07898ad2d9ed52d263c8f2ad0e59e6aa`, the
owner reported GitHub Actions run `47873423494` successful. That run was
not queried here and predates this candidate. The existing workflow ran
host and application regressions but omitted `tests/native_endpoint`.
The new named step runs on the existing `ubuntu-24.04` job, with a five-minute
timeout and the runner's existing Python, from the repository root:

```bash
python3 -B -m unittest discover -s tests/native_endpoint -p 'test_*.py' -v
```

The step uses `set -euo pipefail`, captures output with `tee`, requires a
nonzero `Ran ... tests` line and requires verbose test lines from both
`test_ntc01` and `test_ntc02`. It introduces no package installation,
privilege elevation, new runner, credential or external service.

| Fresh local check | Result |
| --- | --- |
| WSL Python 3.12.3, full native endpoint discovery | 30/30 passed: 17 NTC-01 and 13 NTC-02; both modules appeared in verbose output |
| WSL Python 3.12.3, full host pipeline discovery | 99/99 passed |
| App-local WSL `.venv/bin/python -B -m pytest -q -p no:cacheprovider tests` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| Existing PyYAML 6.0.1 parse and `bash -n` on the new step | Passed |
| New step run locally against the real suite | Passed, 30 tests and both module checks |
| New step with temporary synthetic fixtures outside tracked source | Failing test, zero tests and missing NTC-02 each returned nonzero |
| `git diff --check` | Passed |

These are local offline checks of an unstaged review candidate. Remote CI
validation requires a later authorized commit, push and successful run.
Synthetic CI fixtures do not establish Ubuntu, RHEL or Rocky Linux
enterprise endpoint compatibility, operational impact, capture coverage
or production readiness. M5 and integrated M7 gates remain open.

## NTC-02 final independent review and consolidation (7 December 2026)

The owner reports a GO for offline consolidation of the approved remediation
archive at SHA-256
`118069fb802b15b156dd15afc2972fc77afb141f33e829075b6054e41d88f8b9`.
The reviewer verified ZIP CRC, all 12 manifest entries, and seven changed
files relative to the original candidate. NTC02-F01 and NTC02-F02 passed
with no additional blocking finding. Reported independent Debian 13,
Python 3.13.5 validation passed 13/13 focused NTC-02 and 30/30 combined
NTC tests under UID 65534, plus 11,120 parameterized scenarios: 6,561
aggregate counter-state combinations, 225 four-interface collision patterns,
225 interface presence patterns, 4,096 uint64 arithmetic pairs, six global
precedence cases, six malformed structures, and one synthetic
collector-to-evaluator integration test. The combined suite used verified
NTC-01 files recovered from its prior approved archive rather than a full
repository checkout. These are owner-supplied independent results, not
fresh local or CI execution.

Fresh WSL Python 3.12.3 consolidation checks on the complete checkout
passed 30/30 native endpoint tests, 99/99 host pipeline tests, and 143
application tests plus 87 subtests. The application suite emitted one
existing Starlette/TestClient deprecation warning. `git diff --check`
passed with Git's existing README LF-to-CRLF working-copy warning. No
packages were installed. These checks are distinct from the independent
Debian review and from CI; no local image build or live operation ran.
The current CI workflow does not run NTC-specific tests. A successful CI
result cannot validate NTC-01/NTC-02 behavior. Adding that coverage is the
next separate proposed activity.

## NTC-02 independent-review remediation candidate (7 December 2026)

The owner reports independent verification of the original
`review/BlueGuard-NTC02-offline-review-20261207-0b57d28.zip` at SHA-256
`35e994f0cc620ce4cfda4c23e3daed97000ec846fd54aa68bda1a08b69fe226c`
and all 12 manifest entries. The reviewer reports 10/10 NTC-02 tests,
27/27 combined NTC-01/NTC-02 tests under UID 65534 on Debian 13,
4,968 additional parameterized checks including 4,096 uint64 arithmetic
checks, and one synthetic original-collector-to-evaluator integration test.
The combined suite used verified NTC-01 files recovered from the previous
review archive, not a complete repository checkout. The reviewer accepted
the core arithmetic and offline architecture but reproduced NTC02-F01
(aggregate `qualified` with zero deltas) and NTC02-F02 (duplicate stable
`ifindex` across names). These are owner-supplied independent-review results,
not fresh local execution.

The local unstaged remediation adds distinct pair eligibility and
complete/partial/unknown/unavailable aggregate states with deterministic
mixed-result precedence. Duplicate stable `ifindex` values within either
sample now make only affected interfaces ambiguous. The focused regressions
cover all-missing, all-decreased, disjoint interfaces, mixed available and
unavailable counters, collisions in either or both samples, a third
unaffected interface, and shared `iflink` values.

Fresh local WSL Python 3.12.3 checks on this remediation candidate:

| Check | Result |
| --- | --- |
| `python3 -B -m unittest discover -s tests/native_endpoint -p 'test_ntc02.py' -v` | 13/13 passed |
| `python3 -B -m unittest discover -s tests/native_endpoint -p 'test_*.py' -v` | 30/30 passed (17 NTC-01, 13 NTC-02) |
| `python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -q` | 99/99 passed |
| App-local `.venv/bin/python -B -m pytest -q` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| `git diff --check` | Passed; Git emitted the existing README LF-to-CRLF working-copy warning |

These are synthetic offline checks. The replacement review candidate is
`review/BlueGuard-NTC02-remediation-20261207-0b57d28.zip` with an internal
`SHA256SUMS.txt` and an external same-stem `.sha256` digest file. No CI,
live endpoint, deployment, AWS or Wazuh validation was performed. Independent
review of this remediation remains pending; NTC-specific CI coverage is a
separate later activity.

## NTC-02 local offline review candidate (7 December 2026)

At pre-edit HEAD `0b57d28054501fdb79367ca6b2e07431fe5b87df` on
`feat/m4-wazuh-alert-contract`, the tracked tree and index were clean.
Existing untracked `review/` and `experiments/` were preserved. The owner
reported GitHub Actions run 47854238627 successful; that run was not queried
here and the workflow has no NTC-specific step. The new NTC-02 evaluator is
an offline source candidate, not an operational result.

Fresh local WSL Python 3.12.3 checks after the implementation:

| Check | Result |
| --- | --- |
| `python3 -B -m unittest discover -s tests/native_endpoint -p 'test_*.py' -q` | 27/27 passed (17 NTC-01, 10 NTC-02) |
| `python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -q` | 99/99 passed |
| App-local `.venv/bin/python -B -m pytest -q` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |

These are synthetic offline checks. There was no endpoint compatibility
experiment, network-system-call trace, image build, CI run, AWS/cluster/Wazuh
access, deployment, independent review, or continuity proof. NTC-specific CI
coverage is a separate follow-up.
The scoped candidate is packaged as
`review/BlueGuard-NTC02-offline-review-20261207-0b57d28.zip` with
`SHA256SUMS.txt` inside and an external same-stem `.sha256` digest file.

## NTC-01 final consolidation evidence (7 December 2026)

Before evidence-only documentation edits, fresh local SHA-256 inspection
matched `review/BlueGuard-NTC01-remediation-20261207-e036fd6.zip` to
`4af404551195f861f681a5540e25aabfc774a5399176ff001ab678b6502ea28b`.
All 15 internal manifest entries matched both ZIP contents and working-tree
files. No unrelated implementation change was found. The owner reports that
the final independent offline review passed 17/17 tests on Debian 13 under
UID 65534 and 169 additional checks. Reported checks include normal samples
on dash, Bash POSIX mode and BusyBox ash; round trips for all 95 printable
ASCII characters in repeated 64-byte endpoint labels; exact uint64 values;
partial read failure, FIFO rejection, four-interface output bounds and
read-only fixtures. The reviewer found NTC01-F01, F02, F03 and F04 remediated
within the offline scope, with no further blocking finding. These are
owner-reported independent results, not fresh local runs.

Fresh local WSL checks on the same implementation candidate:

| Check | Result |
| --- | --- |
| `python3 -B -m unittest discover -s tests/native_endpoint -p 'test_*.py' -v` | 17/17 passed under UID 1000, including dash and Bash POSIX normal samples, JSON, bounds, read-only and failure regressions |
| `sh -n blue-team/native-endpoint/ntc-01.sh` | Passed |
| `python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -q` | 99/99 passed |
| App-local `.venv/bin/python -B -m pytest -q` | 143 tests and 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| `git diff --check` | Passed |

The current `.github/workflows/blueguard-ci.yml` has no NTC-01 test step.
It runs the source-manifest check, host pipeline suite, QA/application image
builds, isolated application regression and Kustomize lab overlay checks.
The `MANIFEST.sha256` path triggers CI on this feature branch; any resulting
run validates those configured steps, not the NTC-01 suite. No live endpoint,
customer host, AWS, Wazuh, systemd activation or deployment was used. There
was no local network system-call trace or Ubuntu/RHEL/Rocky compatibility or
resource-impact validation.

## NTC-01 independent-review remediation (7 December 2026)

The owner reports that an independent reviewer verified the original
15-entry review archive at SHA-256
`652ecdcaa033c90175fb1f5c973775c705584c09b658370a911594e7339fab8e`,
ran the original 9/9 suite on Debian 13 dash (also as UID 65534), and
reproduced F01–F04. Normal samples also succeeded on Bash POSIX mode and
BusyBox ash in that reviewer environment. These are reviewer-reported
results, distinct from local remediation checks.

Fresh WSL Python 3.12.3 `python3 -B -m unittest discover -s
tests/native_endpoint -p 'test_*.py' -v` passed **17/17** under unprivileged
UID 1000. It includes the original scenarios and regression cases for extra
LF in counters, ifindex and boot UUID; trailing LF in endpoint and interface
arguments; 64 repeated `A` bytes, all 64 printable ASCII characters from
space through underscore, quotes and backslashes; serializer utility failure
and malformed output; a read that emits valid-prefix bytes then fails, a
read that fails without output, an unreadable regular file, a FIFO rejected
without opening, and a valid symlinked interface directory. The harness
parses every resulting success, partial or error stdout as JSON and enforces
a five-second subprocess-group deadline with cleanup. It also checks boot
change, reversed wall-clock order, exact uint64, bounds, read-only fixture
content and `sh -n`. Normal samples passed under local dash and Bash POSIX
mode within the same suite.

WSL has GNU `timeout` available, but the collector does not depend on it;
the test harness uses its own deadline. BusyBox and `strace` are absent in
this local environment. The static network-command check is not a network
system-call trace. There was no package installation, distribution-specific
Ubuntu/RHEL/Rocky test, resource-impact measurement, live endpoint, AWS,
Wazuh, CI or deployment. `MANIFEST.sha256` remains the committed index
baseline because no staging was authorized.

## NTC-01 offline candidate (7 December 2026)

At pre-edit HEAD `e036fd6e4036250186b7add08958a5c141443905` on
`feat/m4-wazuh-alert-contract`, local Git inspection found a clean tracked
tree and index, with existing untracked `review/` and `experiments/` retained.
The owner reported baseline GitHub Actions run 47329793293 as successful;
it was not queried for this offline task and does not validate NTC-01.

The WSL Python 3.12.3 synthetic suite at `tests/native_endpoint/` passed
9/9 after fixing initial multiline-label acceptance. It checks `sh -n`,
read-only fixture content, bounded output, absent network command primitives,
large exact values, invalid/missing values, disappearance and simulated
recreation, escaping and explicit failure. This does not substitute for
distribution tests, a system-call network trace, resource measurement or
independent security review. No package install, live endpoint, AWS, Wazuh,
CI, image build or deployment was used. The indexed source manifest remains
the committed baseline and was not regenerated without staging authority.

## F-02 consolidation validation (4 December 2026)

At HEAD `947482c938ccd73e9ec2aec4c658af40474367f8`, the reviewed F-02
archive matched its expected SHA-256
`4832da4e64c1efeddc384217b1841b029675ce98273af4539a35559b25d3d710`.
All 57 included repository files matched the working tree; the nine changed
tracked files and eight new scoped files matched the archive review manifest.
After comparison, two extra terminal blank lines were removed from the preview
module so that the staged whitespace check passed. Executable statements were
unchanged. The final staged manifest verified 190 canonical Git checksums.
The owner reports a successful independent offline review, separate verification
of F02-F01 and F02-F02 remediation, completed manual browser acceptance, and
acceptance of the refined desktop design. Those are owner-reported outcomes;
the agent did not independently reproduce the real-browser checks.

| Environment | Fresh check | Result |
| --- | --- | --- |
| WSL Python 3.12.3, app-local `.venv` | `.venv/bin/python -B -m pytest -q` | 143 passed, 87 subtests passed; one existing Starlette/TestClient deprecation warning |
| WSL Python 3.12.3, app-local `.venv` | `.venv/bin/python -B -m pytest -q tests/test_imported_ui.py tests/test_api.py` | 9 passed; the same warning |
| WSL system Python, repository root | `python3 -B -m unittest discover -s tests/host_pipeline -p "test_*.py" -q` | 99 passed |
| App-local `.venv` | `.venv/bin/python -m pip check` | No broken requirements |
| V8 JavaScript runtime | Parse shipped `imported-alerts.js` and transition harness; run `runBlueGuardUITests(source)` | Passed executable state-transition scenarios |
| Git working tree and index | `git diff --check`; `git diff --cached --check` | Both passed after staging |

The simulated DOM does not establish real-browser rendering. No live Wazuh,
AWS, deployment, production readiness, or M5 closure follows from these checks.

## F-02 refinement and F02-F01/F02-F02 remediation (3 December 2026)

The owner supplied the current-preview screenshot
`review/BlueGuard-F02-Current-UI.png`; local SHA-256 was
`5049d595b72d7fe4286f590fdb6402112a72ddacd94db9c2991c278ea12e393d`.
It shows the first F-02 candidate before this refinement. The approved target
`review/BlueGuard-F02-UI-Reference.webp` was accessible and retained its
previously verified SHA-256. No live source or infrastructure was queried.

| Environment | Check | Result |
| --- | --- | --- |
| WSL Python 3.12.3, app-local `.venv` | `.venv/bin/python -m pip check` | No broken requirements |
| WSL Python 3.12.3, `applications/blueguard-api/` | `.venv/bin/python -B -m pytest -q` | 143 passed, 87 subtests, one existing Starlette/TestClient deprecation warning; includes normal/preview mode, private headers and M4 API compatibility |
| WSL system Python, repository root | `python3 -B -m unittest discover -s tests/host_pipeline -p test_*.py -q` | 99 passed |
| V8 JavaScript runtime | Parse `app/static/imported-alerts.js`; evaluate `tests/imported_ui_state_harness.js` and call `runBlueGuardUITests(source)` | Passed normal/fixture mode, marker HTTP 500 and malformed responses, timeout, failure-after-success and recovery, stale completion, empty/unconfigured states, filtering, pagination and read-only detail selection against the shipped script |
| PowerShell XML parser | Parse `blueguard-icons.svg`, `blueguard-mark.svg`, `blueguard-wave.svg` | All three parsed |

The JavaScript harness uses a deterministic simulated DOM and fetch model; it
does not validate CSS layout or a real browser engine. Browser inventory had
no available surfaces in this session. The [manual browser checklist](../applications/blueguard-api/README.md#manual-browser-acceptance)
remains the owner acceptance path for visual density, responsive drawer and
interactive behavior. These results are local source checks, not CI or
deployment assurance.

## F-02 local UI candidate (3 December 2026)

Pre-edit HEAD: `947482c938ccd73e9ec2aec4c658af40474367f8` on
`feat/m4-wazuh-alert-contract`. Before editing, the index manifest check
passed **182/182** canonical Git checksums. The approved visual reference in
untracked `review/BlueGuard-F02-UI-Reference.webp` matched the owner-supplied
SHA-256 `75bfc8f180d9a5019117ee6c7991e8ba652bcc1cbee1d495dbc36e1e20e25f7b`.
The source manifest describes the unchanged index, not the uncommitted F-02
work. The owner authorized pinned development dependency installation only
into `applications/blueguard-api/.venv`; no dependency manifests changed.

| Environment | Command | Result |
| --- | --- | --- |
| WSL Python 3.12.3, app-local `.venv` | `.venv/bin/python -m pip check` | No broken requirements |
| WSL Python 3.12.3, app-local `.venv`, `applications/blueguard-api/` | `.venv/bin/python -B -m pytest -q` | 143 passed, 87 subtests, one existing Starlette/TestClient deprecation warning; includes F-02 route and isolated offline-preview integration tests |
| WSL system Python, repository root | `python3 -B -m unittest discover -s tests/host_pipeline -p test_*.py -q` | 99 passed |

The F-02 checks exercise the default unconfigured response and security
headers, plus the isolated preview's source state, list, detail, severity
filter, opaque-token pagination and remote-client rejection. A loopback-only
`uvicorn app.offline_preview:app` process started successfully and shut down
cleanly. Browser inventory returned no browser surfaces, and the Windows
computer-use helper could not connect; JavaScript interaction, responsive
rendering and screenshot capture were therefore unavailable. These checks do
not prove visual quality, live Wazuh acquisition or deployment.

## WP-2A scoped acceptance and local consolidation (3 December 2026)

At baseline `57ac755de6d10583f590c259c4792380962b74e8`, local SHA-256
verification matched the approved final-remediation archive
`review/BlueGuard-WP-2A-final-remediation-20261203-57ac755.zip` to
`62f592bd8133dfb9a1c6494da9ffb9acb9a7654439a736aa21de00fe028ac611`.
All 13 reviewed candidate files and three unchanged committed review
dependencies matched the archive manifest; the index was empty before
closeout. The owner-supplied independent review reported F01-F04 PASS,
central 26/26, WP-1A 32/32, **58/58** focused tests total and **22,242**
additional coordinate checks passed, with a GO verdict limited to offline
synthetic T2. The separate SF-03B-R2 independent offline review reported
95/95; its files are excluded from this commit.

Fresh local WSL Python runs on the accepted WP-2A candidate passed the
central focused suite **26/26**, WP-1A focused suite **32/32**, full host
pipeline suite **99/99**, and unchanged M4 imported-alert/generation suite
**61/61**. The commands are in the table below. `git diff --check` passed.
Schema v1 remains unchanged. This verification does not establish operational
source admission, live transport, host-crash durability, publication, N-08 or
M5 closure. Source manifest verification is part of local Git consolidation;
CI remains pending publication.

## WP-2A final F02/F04 remediation (3 December 2026)

The owner reported integrity verification of the 2 December replacement
archive and independent reproduction of F02 and F04; F01 and F03 passed
focused independent checks. On the unstaged local candidate at baseline
`57ac755`, WSL Python and native Linux temporary SQLite storage passed the
expanded central suite **26/26**. The added cases cover both impossible
delivery orders, multiple omitted ordinals, valid non-adjacent and adjacent
delivery, persisted inconsistency at startup, and SQLite connect, begin,
commit and rollback-failure classification. The unchanged WP-1A focused
suite passed **32/32**, the full host pipeline suite **99/99**, and the unchanged M4
imported-alert/generation suite **61/61**. `git diff --check` passed (with
working-copy line-ending warnings from Git). Exact commands, from the
repository root except the M4 command from `applications/blueguard-api`:

| Check | Command | Result |
| --- | --- | --- |
| Central focused | `python3 -B -m unittest discover -s tests/host_pipeline -p test_central_ingestion.py -q` | 26/26 passed |
| WP-1A focused | `python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -q` | 32/32 passed |
| Full host | `python3 -B -m unittest discover -s tests/host_pipeline -q` | 99/99 passed |
| M4 imported-alert/generation | `python3 -B -m unittest tests.test_imported_alerts tests.test_imported_generation -q` | 61/61 passed |

No schema, manifest, CI, image or live operation was run.

## WP-2A offline synthetic T2 (2 December 2026)

Focused WP2A-F01 through F04 remediation was run on the same unstaged branch
and baseline HEAD `57ac755` using WSL Python and native Linux temporary
storage. The expanded central suite passed 22/22, unchanged WP-1A focused
suite 32/32, full host suite 95/95, and unchanged M4 identity/generation
suites 61/61. Exact commands (from the repository root except the last):

| Check | Command | Result |
| --- | --- | --- |
| Central focused | `python3 -B -m unittest discover -s tests/host_pipeline -p test_central_ingestion.py -q` | 22/22 passed |
| WP-1A focused | `python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -q` | 32/32 passed |
| Full host | `python3 -B -m unittest discover -s tests/host_pipeline -q` | 95/95 passed |
| M4 identity/generation, from `applications/blueguard-api` | `python3 -B -m unittest tests.test_imported_alerts tests.test_imported_generation -q` | 61/61 passed |

The first post-edit 13-test run failed one old expectation: the strengthened
codec now rejects an impossible coverage/ordinal pair as `invalid_context`
before the later duplicate-coverage check. The expectation was updated and
the expanded suite passed. These checks are process-level synthetic evidence,
not an independent security review, filesystem-full test or N-08 host-crash
validation. No CI, manifest, image or live operation was run.

The owner approved an early dependency exception limited to WP-2A. On
baseline 57ac755, fresh local WSL Python 3.12.3 runs used native Linux
temporary SQLite storage. Exact commands and results:

| Working directory | Command | Result |
| --- | --- | --- |
| Repository root | python3 -B -m unittest discover -s tests/host_pipeline -p test_central_ingestion.py -q | 13/13 passed |
| Repository root | python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -q | 32/32 passed, unchanged WP-1A |
| Repository root | python3 -B -m unittest discover -s tests/host_pipeline -q | 86/86 passed |
| applications/blueguard-api | python3 -B -m unittest tests.test_imported_alerts tests.test_imported_generation -q | 61/61 passed, unchanged M4 suites |

The first focused run failed one test because its purported conflicting
payload equaled the committed payload; the fixture was corrected and the
expanded suite passed. Tests include a test-only adapter reading committed
T1 rows, injected rollback between central envelope and receipt writes,
startup refusal of missing or corrupt evidence, and harness-owned child
termination before and after central commit. They do not establish host
power-loss durability, real authentication, Manager continuity, restore
reconciliation, production capacity, source admission or N-08. CI #14
SUCCESS is owner-supplied baseline information for 57ac755 and does not
validate these unstaged WP-2A edits. No images, manifest or live resources
were checked in this offline slice.

## WP-1A.2 focused security review remediation (2 December 2026)

The independent reviewer reported archive integrity and 29/29 focused tests
passing on Linux Python 3.13.5, then identified WP1A2-F01 through F03. Those
results are reviewer-provided evidence, separate from the local runs below.
The unstaged remediation retains schema version 2. Fresh local WSL Python
3.12.3 runs used native Linux temporary SQLite storage and only harness-owned
child processes. From the repository root:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -q
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -q
```

The focused suite passed **32/32** and the full host suite **73/73**. From
`applications/blueguard-api/`, the unchanged M4 suites passed **33/33** and
**28/28** with the two commands in the prior WP-1A.2 section. `git diff
--check` passed. The focused tests now cover 10,000 synthetic ranges, oversized
construction and stored-witness refusal, one witness parse per startup audit,
bounded T1 query behavior, embedded-LF archived raw refusal, identical-content
distinct-position IDs and exact persisted-ID replay after post-commit process
termination. These checks do not measure peak RSS, maximum-capacity throughput,
host-power-loss durability or a live source.

## WP-1A.2 offline synthetic T1 (2 December 2026)

At clean pre-edit HEAD `0b9b133f72dc02304cacd3b384c660ce8a1d2e1e`,
the owner authorized local synthetic implementation only. Fresh WSL Python
3.12.3 runs from the repository root used native Linux temporary SQLite files:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -q
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -q
```

The focused suite passed **29/29** (20 existing plus 9 new) and full host
suite **70/70**. From `applications/blueguard-api/`, the unchanged M4 suites
passed **33/33** and **28/28**:

```bash
python3 -B -m unittest discover -s tests -p test_imported_alerts.py -q
python3 -B -m unittest discover -s tests -p test_imported_generation.py -q
```

The first focused run failed two old schema-version assertions, corrected
before the passing run. The first M4 identity invocation from the repository
root failed to import `app`; the application-directory rerun passed. Tests
exercise rollback after each required T1 write, process exits before/after
commit, replay, capacity and startup refusal. They do not prove host-power-loss
durability, real Manager continuity, delivery or N-08. CI #13 is the
owner-reported pre-edit baseline, not validation of these local changes.

## WP-1A.1 offline local foundation (2 December 2026)

At pre-edit HEAD `241ade041495ce391aca1abe5337f74dfde1618d`, the owner
authorized a narrow synthetic host-side implementation. Fresh WSL Python
3.12.3 runs from the repository root used native Linux temporary SQLite files:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p test_source_connector_local.py -v
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -v
```

The focused suite passed **13/13**; the final full host suite passed **54/54**.
From `applications/blueguard-api/`, unchanged
M4 identity and generation suites passed **61/61** using standard-library
`unittest` loading of `test_imported_alerts` and `test_imported_generation`.
The new tests cover synthetic T0a/T0b process-termination boundaries, not
host power loss, real stream continuity, T1 delivery or N-08. CI #12 is an
owner-supplied baseline result and does not validate these uncommitted edits.

Focused review remediation of WP1A1-F01 through F04 was rerun on 2 December
2026 with WSL Python 3.12.3 and native Linux temporary SQLite storage. From
the repository root:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_source_connector_local.py' -v
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -v
```

The final runs passed **20/20** focused and **61/61** full host tests. From
`applications/blueguard-api/`, the unchanged M4 suites passed **33/33** and
**28/28**:

```bash
python3 -B -m unittest discover -s tests -p 'test_imported_alerts.py' -v
python3 -B -m unittest discover -s tests -p 'test_imported_generation.py' -v
```

An exploratory `test_imported_*.py` collection failed because it included the
pytest-only `test_imported_api.py` and system Python lacks pytest. That file
was not part of the requested two-suite M4 check. The new tests cover missing
state, interrupted initialization, replacement guards, exact synthetic C and
composite membership. They do not prove host-power-loss behavior or source
admission. CI #12 predates remediation.

## Observed validation

| Layer | Test | Result | Evidence |
|---|---|---|---|
| Mirror/Zeek | HTTP smoke test | 3/3 HTTP 200 + Zeek records | `evidence/2026-11-16/` |
| Mirror/Zeek | LIVE-AD-03 and -04 | CloudWatch skips and Zeek gaps quantified | `evidence/2026-11-18/result.json` |
| Mirror/Zeek | LIVE-AD-05 | UID identified; `missed_bytes=0` on connection | `evidence/2026-11-19/result.json` |
| Ingestion | Repeated event | 1 new, then 1 duplicate, 1 total | `evidence/2026-11-19/result.json` |
| Collector | Python tests | 8/8 pass | Test output recorded; source not bundled |
| Collector | SSH retry | Checkpoint unchanged on failure, successful recovery | Recorded host test output |
| Collector | Rotation | Incomplete line and gzip rotation scenario passed | Mock test; not equivalent to in-service rotation |
| Publisher | Scheduled run and file permissions | Successful timer run, mode 0440, API access | Host test output |
| Kubernetes | Deployment rollout | `1/1 Running`, 0 restarts, v0.4.2-lab | `evidence/2026-11-19/result.json` |
| Dashboard | Synthetic fixture update | 3 API/UI records in preview | Screenshot/API observation |
| Historical v0.2.0 source snapshot | Local API regression suite: **7/7 passed** (earlier archive verification) | Historical report only; not a rerun of the consolidated rc4 tree |
| rc4 application QA | 37 existing + 14 backend + 3 UI smoke tests | **54/54 pass**, 1 warning; final version test 1.14 s | `evidence/2026-11-24/result.json` |
| rc4 image | Source checksums, runtime identity, OpenAPI | 24/24 SHA-256; UID 10001; 6 required GET routes | Same evidence |
| rc4 Canary | Separate selector, rollout, seven HTTP endpoints | Pass; Service retained rc3 endpoint only | Same evidence |
| rc4 main | Rolling update, seven HTTP endpoints, release assertion | Pass; version rc4; 1/1 Ready, zero restarts after cleanup | Same evidence |
| rc4 quality policy | Stored snapshot and component health | `degraded`, `gaps_observed`; stale snapshot/ingestion, healthy publisher | Same evidence |
| rc4 browser | Visual check reported; manual refresh/network request not independently confirmed | Partial functional coverage | Conversation report; no browser automation results bundled |
| Fresh end-to-end event | New mirrored UID → browser with measured latency | No complete timed rc4 trace retained | Stored batch and API observations only |
| Wazuh integration | End-to-end Wazuh → BlueGuard | **Not implemented** | No evidence |

## Consolidated repository CI

The project owner reports that **BlueGuard CI run #3** succeeded on commit
`caa8ce1` (`chore/consolidate-blueguard-rc4`) in **36 seconds**. This record is
based on the supplied run results; the GitHub Actions run was not queried or
rerun for this documentation update.

| Check | Reported result | Scope |
|---|---|---|
| Regression suite | **54 passed, 1 warning in 0.54 seconds** | Consolidated application source at `caa8ce1`; the warning is a `StarletteDeprecationWarning` concerning `httpx` and `TestClient`. |
| Source integrity manifest | **143 canonical Git checksums verified** | Indexed source at `caa8ce1`. |
| QA container build | Successful | Repository CI build, not a deployment. |
| Application container build | Successful | Repository CI build, not a published image or a reproducibility test. |
| Kustomize | Rendering and configured baseline checks successful | Control-plane lab overlay; no apply or fresh deployment test. |

CI run #2 failed because tests were excluded from the Docker build context.
`applications/blueguard-api/Dockerfile.test.dockerignore` resolved that issue,
according to the project owner. The deprecation warning remains technical
debt. Run #3 validates the application baseline at `caa8ce1`; it does not
validate later documentation changes, the recovered host pipeline or Zeek
policies, reproducible provisioning, bit-for-bit image reproducibility, or a
fresh end-to-end AWS trace.

The project owner subsequently reports GitHub Actions run `45812342775`
completed successfully in **30 seconds** on commit
`906a8653b4bf6a03cf13660517c8e915f2b1b467`, the committed M3.3 host
pipeline and CI revision. Detailed per-step host/application test counts and
logs remain unverified in this offline documentation task. The run does not
cover the later M3.4 Zeek policy changes; the Zeek regression suite is
not yet integrated into CI.

## M3.3 host pipeline source verification (26 November 2026)

The project owner reports that prior BlueGuard CI run #5 succeeded (36-second
workflow, 32-second job) on the previously published baseline. Its logs were
not independently inspected here, and it did not run the new host suite.
The committed workflow adds that suite on `ubuntu-24.04` after the manifest
check, with path filters for host sources and tests. Run `45812342775` is
reported successful on this revision; its detailed test output was not
independently inspected here.

From the repository root, the local standard-library suite ran with:

```text
wsl --exec python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -v
```

The fresh M3.3f WSL Python 3.12.3 run recorded **41 tests passed** in
**0.405 seconds**, zero failures and zero expected failures; the earlier
M3.3e run passed in 0.383 seconds. Tests use synthetic JSONL, temporary
directories and mocked transport; they do not verify live SSH, root-owned
service paths, systemd operation, Zeek policy loading, or an end-to-end trace.
The project owner separately reports independent collector testing of
**21/21 passed** on Linux Python 3.13.5 and five additional passing boundary
experiments. Those checks overlap the local suite and are not an additive
test count. Local YAML parsing and Bash syntax checks passed; independent
synthetic checks of the CI step's success, failure and zero-test behavior were
reported by the project owner.

The tests reproduce and guard against BG-BUG-001 (truncation/refill skips),
BG-BUG-002 (masked `FileNotFoundError`), BG-BUG-001a (buffered continuity
reads), and BG-BUG-001b (lost continuity evidence during multi-batch ACKs).
The collector uses a persisted 4096-byte SHA-256 anchor and checks all bytes
read for the pending batch before delivery and after ACK. A failed post-ACK
check leaves the last persisted checkpoint in place; the receiver may have
accepted the batch, so recovery replays it and depends on deduplication.
These source-level checks do not establish exactly-once delivery or complete
capture. See [architecture](architecture.md) and [limitations](limitations.md).

## M3.4 offline Zeek policy verification (26 November 2026)

The local runtime is `/opt/zeek/bin/zeek` **9.0.1** in Ubuntu 24.04.1 WSL2
(amd64), with Python 3.12.3 as a non-root user. The persistent suite is under
`tests/zeek_policy/`; it uses isolated temporary directories, controlled
synthetic timestamps, direct event injection and generated offline PCAPs. It
does not capture live traffic, contact a sensor or use operational logs.

Before the BG-BUG-003 correction, the normal suite passed **39/39** tests, but
two separate host/destination acceptance tests failed: after 80 synthetic
minutes, a new identity still received `capacity_exceeded`. The corrected
policy and suite now include those cases in normal discovery. The M3.4f local
run executed:

```bash
python3 -B -m unittest discover -s tests/zeek_policy -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -v
```

The Zeek suite passed **59/59** and host suite **41/41**, each with zero
failures, skips and expected failures. The added regression confirms that an
identity with one confirmed sample expires with an audit reporting that
history, then returns with zero prior samples and learns again on its next
callback. That focused fixture uses a **120-second TTL** and immediate
learning only to expose the history transition; the policy default remains
60 minutes with delayed learning enabled. The suite also covers eligibility,
thresholds, callback ordering, pending discard, independent scopes, capacity
recovery, source-wide holds, invalid TTL, six representative native JSON log
schemas and the synthetic packet-to-policy path. See the
[test README](../tests/zeek_policy/README.md) for fixture provenance and exact
scope.

The `data_exfil_baseline` native JSON key set is unchanged. For a commit,
`ts` is the confirmation tick, `original_sample_ts` is its sample-window
time, and count/bytes describe that sample. For the existing aggregate
discard event, `ts` and `original_sample_ts` are both discard time; count and
bytes describe pending samples discarded. For
`exfil_baseline_profile_expired`, `ts` is the expiration tick,
`original_sample_ts` is the last observed active-window time, and count/bytes
describe confirmed history retired. Pending samples produce a separate
discard record before the expiration record and are never confirmed by
expiration.

These are local synthetic and offline packet tests, not CI results or proof of
real-world detection efficacy. Capture completeness, default-limit memory and
performance, live service behavior and a timed end-to-end AWS trace remain
unverified.

## M3 final evidence and offline M4 disposition (26 November 2026)

The **last verified implementation baseline** is
`a2fee23329776d735060473d59d681ef2de07ea5` on
`chore/consolidate-blueguard-rc4`. Local Git and the previous M3.4h read-only
remote check agreed on that SHA; the tree and index were clean. The committed
manifest and the index at this review passed **161/161** canonical checksums.

| M3 area | Attributable result | Boundary |
| --- | --- | --- |
| M3.1 source integrity and CI | 161/161 local manifest; GitHub Actions [run #7](https://github.com/bluenetita/aws-security-lab/actions/runs/45845763503) completed successfully in 27 seconds on `a2fee23`. | Prior M3.4h public API inspection verified push event, SHA and successful manifest, host, application, QA build, image build and Kustomize steps. Job logs returned HTTP 403, so actual CI test counts and skip/failure details remain unverified. |
| M3.2 local validation environment | Ubuntu 24.04.1 WSL2, Python 3.12.3 and Zeek 9.0.1, non-root. | Local offline environment, not the deployed sensor. |
| M3.3 host pipeline | 41/41 local tests passed; BG-BUG-001, BG-BUG-001a, BG-BUG-001b and BG-BUG-002 are covered within synthetic regression scope. | The CI host step succeeded, but its actual test count is unavailable; live service and exactly-once behavior remain unverified. |
| M3.4 Zeek policy | 59/59 local offline tests passed; BG-BUG-003 host/destination capacity recovery and baseline lifecycle are covered. | The Zeek suite is versioned but absent from CI; synthetic results do not establish live detection efficacy. |

The historical rc4 application count of 54, the 41 host tests and the 59
Zeek tests are separate evidence sets, not one verified 154-test execution.
No corrected collector or Adaptive policy deployment to AWS has been verified.
The M3 readiness decision is **CONDITIONAL GO for offline M4 contract and
fixture development**. There is no live dependency for that design work;
live integration and production release have separate gates in
[limitations](limitations.md) and the [product roadmap](product/PRODUCT_ROADMAP.md).
The documentation closeout still requires an authorized commit and
publication. At that 26 November M3 closeout point, no M4 implementation had started.

## M4.6a offline acceptance (30 November 2026)

The local branch `feat/m4-wazuh-alert-contract` remained at HEAD `906f04c`
during the unstaged M4 work. The official Python source-manifest checker
verified the original 161 indexed entries before edits; this did not cover
the then unstaged M4 source. The existing WSL QA Python 3.12.3 environment
reported `pip check` clean. Its pre-edit full application suite passed
**132 tests, 87 subtests**, with one Starlette/HTTPX warning in 5.83 seconds.

Four malformed query regressions failed before the strict-decoding fix:
`%FF`, `%C0%AF`, `%ZZ`, and `%` each returned 200 instead of the required
422. After correction, the focused imported-alert API suite passed
**26 tests** in 1.48 seconds. The complete application suite, run from
`applications/blueguard-api/` using `PYTHONDONTWRITEBYTECODE=1`,
`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, and
`/home/william/.venvs/blueguard-qa/bin/python -m pytest -q -p no:cacheprovider tests`,
passed **141 tests and 87 subtests** in 5.78 seconds, with the same single
warning and no failures, skips or expected failures. At the repository root,
`python3 -B -m unittest discover -s tests/host_pipeline -p 'test_*.py' -v`
passed **41 tests** in 0.478 seconds; the equivalent `tests/zeek_policy`
discovery passed **59 tests** in 40.840 seconds on Zeek 9.0.1, non-root,
with 46 policy assertions. Neither unittest suite reported failures, errors,
skips or expected failures. All inputs were synthetic/offline.

An independent review reconstructed the package on Python 3.13.5 and passed
77 selected tests, with one test deselected and 87 subtests in 3.61 seconds.
That archive omitted legacy modules, so it does not replace the local full
application regression. At the time of this local M4.6a run, local tests and
indexed-manifest checks did not prove live Wazuh completeness, crash durability,
container builds, CI success on M4, or deployment. Subsequent implementation
CI is recorded separately below.

## M4 implementation publication and CI (30 November 2026)

The local clean branch `feat/m4-wazuh-alert-contract` is at implementation
commit `4da1fef5e63b0c4b099ac0db81576b7b0d43d7da`, parent `906f04c`.
The project owner supplied Git output reporting remote publication and exact
local/remote SHA equality. The official Python checker reportedly verified
**176/176** indexed checksums; a subsequent Codex read-only PowerShell check
independently matched all 176 indexed Git blob SHA-256 values and path order.
Neither indexed check covers these later unstaged documentation edits.

Owner-provided BlueGuard CI #9 logs for run `46447790163` report a successful
34-second workflow checking out `4da1fef`: **176/176** manifest checks,
**41/41** host pipeline tests in 0.102 seconds, **141** application tests and
**87** subtests in 6.44 seconds, one existing Starlette/HTTPX warning, successful
QA and application image builds, and passing Kustomize render/baseline checks.
The run was not independently queried in the read-only closeout review. The
**59/59** Zeek offline tests above are separate local evidence; Zeek policy
tests are absent from the current CI workflow. CI success does not prove live
Wazuh completeness, durable crash recovery, deployment or production readiness.

The M4.6c.1 read-only technical/security review inspected the committed diff
and found no confirmed unremediated application defect within the offline
scope; it did not rerun tests or grant organizational security signoff. The
scoped M4/M5 disposition is in [decisions](decisions.md). The M4 documentation
closeout was committed at `174e345`; a subsequent read-only GitHub Actions
API check verified successful CI #10 run and step conclusions on that SHA.
Detailed counts remain owner-reported because job logs returned HTTP 403.
The owner formally closed M4 on 30 November 2026. M5 implementation and live
operation remain separately unauthorized.

## M5.1 Source Connector evidence and pending gates (2 December 2026)

The owner-reported EV-01A–D, EV-01E/EV-02, EV-03A, EV-03B R2, EV-03C and
EV-03E observations are itemized with counts and limits in [project
state](PROJECT_STATE.md). They concern Indexer metadata/PIT enumeration,
offline models, projection and architecture assessment; they were not rerun
for this documentation rebaseline. EV-03B did not exercise populated optional
network fields. EV-01D reconciled exact PIT-visible counts for 134 documents
across two indices with successful cleanup; it did not enumerate all individual
physical documents. EV-02 physically enumerated 198/198 documents, and EV-03B
validated 198/198 projected documents. These results do not prove manager
stream continuity, operational source admission, least
privilege, full resource enforcement or N-08. Historical M4 CI #9/#10 and
M4 closure remain attributable to their recorded SHAs.

Before Source Connector implementation, obtain focused evidence for the
actual Manager stream schema, rotation, durable segment identity/continuity,
retention and read-only least-privilege access. Verify a repeated read of one
proven record retains its durable assignment, while a newly emitted identical
record receives a distinct assignment. Test incomplete trailing records,
invalid complete data, uncertain continuity and established gaps separately.
Review restore/rollback with local-only unacknowledged records. Test a
recoverable atomic local commit of provenance, immutable assignment, integrity
evidence, pending spool entry and acquisition checkpoint before advancement;
delivery must reuse the ID. Test central durable commit before acknowledgment
and spool retirement only after verified, recoverably recorded acknowledgment.
Verify idempotent delivery, semantic conflicts, bounded replay from persisted
state, authorization/transport failures, missing/stale publication and visible
retention/capacity exhaustion. M5.6 must execute N-08 process and host crash
tests around assignment, checkpoint, commit, acknowledgment and publication
before separately authorized live integration. This is a gate plan, not a
test result or a live validation claim.

## Kubernetes checks (Control Plane)

Read-only commands to execute on the **Control Plane EC2**, after confirming the VM is running:

```bash
sudo systemctl is-active k3s
sudo k3s kubectl get nodes -o wide
sudo k3s kubectl -n blueguard get deployments,pods,services -o wide
sudo k3s kubectl -n blueguard rollout status deployment/blueguard-api --timeout=120s
sudo k3s kubectl -n blueguard logs deployment/blueguard-api --tail=30
```

API health via the running container, without opening an external port:

```bash
sudo k3s kubectl -n blueguard exec deployment/blueguard-api -- \
  python -B -c 'import json,urllib.request; b="http://127.0.0.1:8080"; print(json.load(urllib.request.urlopen(b+"/api/v1/status",timeout=5))); print(json.load(urllib.request.urlopen(b+"/api/v1/zeek/connections",timeout=5))["total"])'
```

## Collector and publisher checks

**Zeek sensor:**

```bash
sudo /opt/zeek/bin/zeekctl status
systemctl is-active blueguard-zeek-collector.timer
systemctl list-timers --all blueguard-zeek-collector.timer
sudo journalctl -u blueguard-zeek-collector.service -n 25 --no-pager
```

**Control Plane:**

```bash
systemctl is-active blueguard-zeek-publisher.timer
systemctl list-timers --all blueguard-zeek-publisher.timer
sudo journalctl -u blueguard-zeek-publisher.service -n 25 --no-pager
sudo stat -c '%a %U:%G %s %n' /var/lib/blueguard/zeek/conn-ingested.jsonl
```

A successful `oneshot` service may appear `inactive (dead)` between scheduled runs. Inspect its exit status and journal rather than treating that state alone as a failure.

**No commands in this document modify runtime resources.** To start/stop EC2 or create mirroring, follow change-control procedures and [operations](operations.md).

## rc4 Service and Quality Gate checks

On the Control Plane, retrieve the Service IP and query the deployed API without opening a public port:

```bash
SERVICE_IP=$(sudo -n k3s kubectl -n blueguard get svc blueguard-api -o jsonpath='{.spec.clusterIP}')
curl -fsS --max-time 10 "http://$SERVICE_IP/api/v1/status" | jq -e '.version == "0.5.0-rc4"'
curl -fsS --max-time 10 "http://$SERVICE_IP/api/v1/telemetry/quality" | jq .
sudo -n k3s kubectl -n blueguard get pods -o wide
sudo -n k3s crictl images | grep -E 'blueguard-api.*0\.5\.0-rc[34]'
```

A non-healthy quality state is not automatically a failed deployment. Verify that reasons and component values match the policy, and keep unknown connectivity distinct from health/readiness. The commands above are read-only. The earlier rc4 application QA row refers to the EC2 development tree; the separate consolidated repository CI result above refers to `caa8ce1`. This M3.4 documentation update ran the Zeek and host suites, not the application QA suite.
