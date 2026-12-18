# BlueGuard project state

NTC-03B4-MEM03D documentation consolidation, 18 December 2026: branch
`feat/m4-wazuh-alert-contract` and committed HEAD
`273d5a7ef856a5658957558b57a1e2da70aef528` matched the recorded
baseline. The private MEM03C review report matched its supplied SHA-256.
The central offline review verified the outer manifest and all 94 preserved
payload hashes, three inner manifests and original probe hashes; these are
local consistency checks, not authenticated origin. R2 failed at unsupported
`DelegateControllers` creation. R2.1 created a service and completed its
child but rejected a dotted CPU key, then timed out; both verdicts remain
unverified. R2.2 records one internally consistent successful Ubuntu
controlled-lifetime lifecycle with a composite launcher/helper/true peak of
311296 bytes and CPU usage of 626 microseconds. Its reported 230 ms event
interval is neither collector duration nor a deadline guarantee. The shared
controller snapshots match; no residual units or cgroups is an
operator-reported observation, while the transferred manager query supports
only unit absence at its observation point. See the [sanitized validation
record](ntc-03b4-mem03b-validation.md). Raw leaf-state snapshots, provenance,
repeatability and other distributions remain unverified. Calibration,
independent timing and raw cgroup capture require separate authorization.
This documentation-only consolidation preserves pre-existing working-tree
work. `native.sh` remains disabled; Gate D, Gate E, direct RHEL qualification,
M5 and integrated M7 remain open. No staging, manifest regeneration, commit,
push or live operation occurred. Scoped link, whitespace, factual-consistency
and sensitive-identifier checks passed; no runtime tests were run for this
documentation-only change.

NTC-03B4-02 R2 independent review and consolidation approval, 15 December
2026: the owner identifies review archive
`BlueGuard-NTC03B4-02R2-Review-20261215-7a737da.zip`, SHA-256
`c26f44c19cf01d0ee5540e9a01695c53b1a66dd5e1910e6108e5d0f1841b43a8`,
93,058 bytes. Fresh local read-only verification matched that size and digest,
all 13 internal SHA-256 entries, all 11 reviewed source files against the
working tree, and the complete tracked diff against baseline
`7a737daca8bb8ac58446ce82003ee146ac39774a`. The owner reports an
independent **APPROVED for offline harness consolidation** decision: 23/23
focused tests on Linux Python 3.13.5 as UID 1000 with zero effective and
permitted capabilities, shell syntax, 44 additional invocation cases, eight
JSON integer boundary cases, four CLI rejection checks, 6,144 synthetic
outcome combinations, and exact Ubuntu/Rocky fixture accounting passed. The
reviewer reports F07–F09 resolved and R1 protections preserved; it did not
rerun the complete 76-test native endpoint suite. These independent test and
approval results are owner-reported, distinct from local validation below.
Approval is limited to this fixture-only offline harness. It does not close
Gate D, Gate E, formal distribution qualification, direct RHEL validation,
M5 or integrated M7. Git and CI outcomes are not part of this pre-consolidation
source snapshot.

NTC-03B4-02R2 targeted offline remediation, 15 December 2026: baseline remains
`feat/m4-wazuh-alert-contract` at
`7a737daca8bb8ac58446ce82003ee146ac39774a`; the R1 candidate and
pre-existing untracked private material remain in place. The owner reports an
independent R1 re-review of ZIP SHA-256
`f145232b4371ff7249d96daa05b9c888c988a4d005878b1986075326a8d5e32b`:
21/21 internal manifest checks, 18/18 focused tests on Linux Python 3.13.5
under UID 1000 with no effective or permitted capabilities, matching NTC-01/02
source hashes, shell syntax and four tracked diff target blobs, and successful
Ubuntu/Rocky synthetic fixtures. The reviewer found F07 medium and F08/F09
low; the full prior 71-test suite was not independently rerun. These are
owner-provided independent review results, not a local rerun of that archive.

R2 accepts every nonzero 32-character lowercase hexadecimal invocation token,
including leading-zero identifiers; bounds JSON integer conversion without
changing Python's global safety limit; and validates normal exit, signal and
core-dump code/status combinations for the synthetic single-main-process
model, including Linux signal numbers 1–64. Tests cover both fixture variants,
integer boundaries, controlled CLI errors and evidence creation, and signal
outcomes. The fixture-only architecture, prior F01–F06 protections, and absence
of a real systemd backend remain. Local WSL Python validation passed 23/23
focused NTC-03B4 tests in 0.930 seconds and 76/76 complete native endpoint
tests in 36.036 seconds, with no failures, errors or skips. POSIX shell syntax,
`git diff --check`, and the 207-entry indexed source manifest check passed.
The indexed manifest covers committed baseline blobs, not unstaged R2 files.
The workflow file has LF index and working-tree bytes; `.gitattributes` sets
`text=auto` but no explicit YAML `.yml` ending, explaining Git's CRLF warning
without an R2 workflow formatting change. These checks are offline repository
validation, not distribution or live collection qualification. Gate D, Gate E,
formal distribution qualification, direct RHEL validation, M5 and integrated
M7 remain open; charged cgroup memory cannot replace the proposed aggregate
process-tree RSS target without owner approval. No staging, live collection,
unit creation, deployment or Git publication occurred.

NTC-03B4-02R1 offline review remediation, 15 December 2026: baseline remains
`feat/m4-wazuh-alert-contract` at
`7a737daca8bb8ac58446ce82003ee146ac39774a` with the original NTC-03B4
working-tree changes and pre-existing untracked `experiments/` and `review/`
preserved. The prior review ZIP SHA-256 matched the owner-specified
`a1c49904eb13826e010f2e74f2148af2df44b0d4658150a5040d5f9fdc853833`.
The owner reports an independent review with F01 high, F02–F04 medium and
F05–F06 low findings; its 10 focused tests, 12 additional output-boundary
checks and 16 sentinel checks are reviewer-reported, not locally reproduced
from that review environment. R1 now models synthetic running identity
separately from the operator-observed empty final `ControlGroup`, retains the
reported Ubuntu/Rocky accounting integers, bounds reads of fixtures and all
evidence files, checks manifest file type/permissions, validates exact metadata
types and lifecycle consistency, and scopes CI triggers/module inclusion to
NTC-03B4. No real systemd adapter or unit was added.

Local WSL UID 1000 validation: 18/18 focused NTC-03B4 tests passed in 0.527
seconds, then the full native endpoint suite passed 71/71 in 35.522 seconds,
with zero failures, errors or skips and no warnings observed in output. The
full suite uses the existing NTC-01 fixture tests; it did not access native
endpoint telemetry. A preceding 17-test focused run had one test-instrumentation
failure, corrected before the final passes. The 207-entry indexed source
manifest remains the baseline check and does not cover unstaged R1 changes.
Gate D, Gate E, formal distribution qualification, direct RHEL validation,
M5 and integrated M7 remain open. Charged cgroup memory still cannot replace
the proposed aggregate process-tree RSS target without owner approval. No
staging, deployment or live calibration occurred.

NTC-03B4 offline measurement harness implementation, 15 December 2026:
preflight branch `feat/m4-wazuh-alert-contract` matched
`7a737daca8bb8ac58446ce82003ee146ac39774a`; the tracked tree and index
were clean, pre-existing untracked `experiments/` and `review/` were preserved,
and the 207-entry indexed source manifest passed its check. The new
[fixture-only harness](../tools/ntc03b4/README.md) parses final systemd
accounting properties, stores separately bounded private artifacts, validates
evidence centrally, and summarizes successful available metrics while retaining
failure and unavailability counts. Its Ubuntu and Rocky synthetic fixtures
encode operator-reported transient sleep-unit capability observations, not
NTC-01 performance benchmarks or independent native reproduction. A real
systemd backend is absent. NTC-01, NTC-02 and NTC-03B1 are unchanged. This
local implementation is a review candidate; no staging, deployment, live
collection or systemd unit creation occurred. NTC-03A Gate E and Gate D,
RHEL direct validation, M5 and integrated M7 remain open. Charged cgroup
memory is not the proposed aggregate process-tree RSS acceptance metric. The
new offline tests passed 10/10 under WSL Python 3.12.3, and the full native
endpoint regression passed 63/63 (the prior 53 plus 10) in 35.235 seconds,
with zero failures, errors or skips. This is repository-local offline
validation, not a VM execution or gate decision.

NTC-03B3 Rocky Linux functional smoke documentation preparation, 15 December
2026: baseline `feat/m4-wazuh-alert-contract` at
`e5f6b3cc441fb0df0fb48d3734dc1075251aa120` had a clean tracked tree and
index, with pre-existing untracked `experiments/` and `review/` preserved.
The 206-entry source manifest passed its index-blob check. The original
private central validation report matched its recorded SHA-256
`1037745a98ec35181ec82e0e1448b3e46418b6e53b91c16d417821e8b53cf1ae`.
The [Rocky Linux validation record](ntc-03b3-rocky-linux-validation.md)
documents four operator-run NTC-01 samples from Rocky Linux 9.9 Minimal,
x86_64, kernel `5.14.0-741.22.1.el9_9.x86_64`, with 48/48 valid counters,
empty stderr and metadata reporting ordinary UID 1000, zero effective
capabilities and exit zero. The environment and native execution were
operator-reported; central validation did not rerun collection. All 12
original file hashes matched before and after central validation. This
consolidation rechecked the report, original hashes, all four boot-ID digests
against an independently supplied preflight digest, and exact endpoint-label
agreement with the separately supplied authorized laboratory label. Raw
identifiers and samples remain outside Git. The observed Windows ACL included
`CodexSandboxUsers` ReadAndExecute access; authorization for that access was
not independently verified and permissions were not changed.

The combined original pair passed NTC-02 with `pair_eligibility=eligible`,
`status=complete`, 16/16 qualified decimal deltas (four positive, twelve
zero), unknown continuity and null rates. The prior non-root WSL native suite
passed 53/53 tests with no failures, errors or skips; this documentation
session did not rerun it. The owner reports a document-based independent
central-report review of **APPROVED WITH MINOR FINDINGS**, limited to the
functional smoke and NTC-02 pair. F01's boot-digest comparison was completed
in the supplementary local verification; F02's initial `$$` wrapper
attribution limit, F03's unverified ACL authorization, F04's corrected
one-off wrapper error and F05's incomplete qualification gates remain
recorded. The review did not inspect originals or rerun tests and is not the
formal Gate G maintainer/security review. NTC-03A gates A, C and F pass only
within their stated offline or functional scopes; B, D, E and G remain
unverified. Formal Rocky Linux distribution qualification, RHEL validation,
NTC-03B4 operational impact, M5 and integrated M7 remain open. No source,
roadmap, deployment, live source or milestone gate changed in this
documentation preparation; Git consolidation requires separate authorization.

NTC-WAZUH-FEASIBILITY-03 documentation consolidation, 14 December 2026:
at preflight, `feat/m4-wazuh-alert-contract` was at
`1b1eb6dbddbc0d87d2678e0f6b4ffb00345e40f1`, with no tracked changes,
205 source-manifest entries and the pre-existing untracked `experiments/` and
`review/` directories. The private transport evidence, central validation
report and exact one-off observer source matched their owner-specified
SHA-256 digests. The [sanitized experimental report](ntc-wazuh-feasibility-03.md)
records the evidence provenance and limits without admitting private records.
The observed disposition is `PASS_OBSERVED_WINDOW` for two approved synthetic
NTC-01/v1 records through the existing Wazuh Agent/Manager laboratory path:
two exact 694-byte received payloads, expected Agent attribution, zero
duplicates and zero dedicated alerts observed in 60.054 seconds. Offline
NTC-02 evaluation returned an eligible pair, `complete` status, eight
qualified decimal-string deltas, unknown continuity and null rates. The prior
local non-root native endpoint suite passed 53/53 tests in 33.237 seconds;
this documentation session did not rerun it.

The exact observer source was locally inspected and its intentional one-byte
baseline boundary probe was reproduced twice with temporary files. Archive
and alert `bytes_read` each equal window bytes plus that probe; F01 has zero
residual accounting discrepancy. Separately, the operator reports a Wazuh
4.14.4 `wazuh-logtest` sandbox display of the `interfaces` array as
Python-like text, plus an existing level-zero `Json alerts` rule under the
`zeek` group that indicated no generated alert for either record. The
underlying rule definition, native decoded array type and downstream
classification were not independently verified. The operator reports that
the original Agent configuration was restored, connectivity recovered and
no new dependencies were installed; these are not fresh local operational
checks. The smoke used existing laboratory resources and a temporary source
before NTC-04 logging and fully qualified isolated infrastructure; laboratory
isolation and retention authorization remain unverified. Transport
attribution does not authenticate collector execution or formally bind
endpoint identity. No general delivery/exactly-once, capture completeness,
rate, full transport/acquisition or production claim follows. Source
admission remains unauthorized; NTC-03B3/B4, NTC-04 through NTC-08, M5, M6
and integrated M7 remain open. The next proposed experimental activity is
NTC-03B3 Enterprise Linux qualification, subject to authorization. The owner
directs `local-btrfs` storage and RAW disk format for any new laboratory VMs;
no VM or infrastructure change was made here.

PRODUCT-UX documentation consolidation, 11 December 2026: at preflight,
`feat/m4-wazuh-alert-contract` was at
`5a40fee23b218a4524cb95b2ad257a919b95dc1c`, with no tracked changes
and pre-existing untracked `experiments/` and `review/` directories. The
reviewed [Endpoint Assurance UX specification](product/ENDPOINT_ASSURANCE_UX.md)
matched the owner-provided 30,885-byte, 390-line SHA-256
`a9894cbdf40393611b80c21678c3c7e8fbf465f53b1ee8f6f406f4598bfea213`
before the review-status disposition. The owner reports an independent **GO
for documentation consolidation**: F06–F08 and O01–O05 are addressed,
EA-01–EA-12 traceability is present, the four visual digests match, and no
blocking finding remains within that review scope. This is approval of a
design reference, not implementation, experimental qualification or source
admission. PRODUCT-BENCHMARK-01 and PRODUCT-UX-01 through PRODUCT-UX-04
design preparation are reported complete; the original PRODUCT-UX-01 report
was not locally inspected. F01–F05 came from the PRODUCT-UX-04 visual design
review. The specification's final status wording was added after the
independent review without changing its functional requirements.

The four original PRODUCT-UX-03 concepts remain private visual references,
not tracked assets or implemented capabilities: `BlueGuard-Assurance-Overview.png`
SHA-256 `bfeed5fc025a1be3783f1268fa320606ef253b8d0014cc4b19a4ae416a2ec2af`;
`BlueGuard-Endpoint-Inventory.png`
`d68146484204fe2bfdf28e53177bbb65e2366e00053909ff65382fe354349f20`;
`BlueGuard-Endpoint-Detail.png`
`29149ceeb0bb1d1ae944581e15c36fcd4190aaa9f5c5544a055df1c0ee2c4774`;
and `BlueGuard-Evidence-Explorer.png`
`e7629a6b8c6a09d2203406288227bfce939a8797a61ecb480b81b0426303b24a`.
The minimal future NTC-07 candidate is a private read-only Assurance Overview,
Endpoint Inventory, Endpoint Detail and Evidence Explorer with scoped counts,
bounded evidence drill-down, distinct assessment/data states, explicit Unknown,
an attributable bounded timeline and a qualified read-only Connector Health
breakdown. Expected-source history and administrative Collector Management
remain later product work with separate authorization and security gates.

The owner-approved offline synthetic Wazuh preparation package
`BlueGuard-NTC-WAZUH-FEASIBILITY-03-PREP-20261211-5a40fee-v2-F01-remediated.zip`
remains private and untracked; its locally calculated SHA-256 is
`fc0376f081080e2bb42ec5e747ea67892b2aba91f1b1d278c94148533f502b3f`.
Its embedded report records an independently reported archive CRC PASS,
22/22 original manifest entries, 15/15 record integrity/framing checks,
11/11 NTC-02 cases and 62/62 qualified deltas; the F01 payload-hash
clarification is recorded as a later local remediation. These are
package/owner-reported offline synthetic results, not a local rerun or Wazuh
transport, decoder or acquisition qualification. The owner-reported Proxmox
storage constraint and operational authorization blocker remain unresolved;
storage recovery has not been verified. At that preparation point, the next
proposed experimental activity was NTC-WAZUH-FEASIBILITY-03, subject to
infrastructure revalidation
and explicit authorization. NTC-03B3, NTC-03B4, NTC-04 through NTC-06,
NTC-08, M5, M6, integrated M7, N-08 crash recovery, security/customer
access and source-admission gates remain open. No Proxmox, Wazuh, AWS,
endpoint or deployment operation, or CI result for this consolidation, is
established by this documentation record.

Native Endpoint Telemetry architecture documentation consolidation, 11 December
2026: before edits, branch `feat/m4-wazuh-alert-contract` was at
`8e8251f9dda14215372d514953de9b16149b1cfa`, with no tracked changes
and pre-existing untracked `experiments/` and `review/` directories. The
owner reports CI run `48365552170` successful on the prior baseline; this
session has not verified its run output or treated it as validation of these
edits. The [architecture decision](decisions.md) records independent POSIX
Shell collection, proposed dedicated non-root systemd execution, private
bounded NDJSON evidence, preferred Wazuh Agent Logcollector transport on enabled endpoints,
unresolved Wazuh 4.14.4 central acquisition, and two customer-selectable
deployment methods. The [roadmap](product/PRODUCT_ROADMAP.md) proposes
NTC-03B3 Enterprise Linux compatibility, NTC-03B4 resource/operational
assessment, NTC-04 systemd execution and bounded local logging, NTC-05 Wazuh
transport, NTC-06 central acquisition/validation/persistence, NTC-07 Endpoint
Assurance WebApp, and NTC-08 enterprise packaging/lifecycle responsibilities;
exact package definitions and milestone allocation remain separate. [Product
requirements](product/PRODUCT_REQUIREMENTS.md)
record full collector lifecycle, common verified artifacts and controls for
manual WebApp-guided installation and authorized enterprise connectors. Future
central acquisition must bind the collector endpoint label to the named Wazuh
Manager, Agent identity and authorized tenant/inventory; a self-declared
`endpoint_id` and transport attribution alone do not prove source execution
or counter correctness. The owner reports a temporary Proxmox storage
constraint on new Rocky Linux provisioning; it was not independently
checked here. NTC-03B3 and NTC-03B4 qualification remain required, and no
Ubuntu Server, RHEL or Rocky Linux support claim follows from this direction.
NTC-01/v1 and NTC-02/v1, the NTC-03B2 historical pilot, M5 and integrated M7
status, and the absence of live source admission remain unchanged. No native
run, Wazuh or infrastructure change, package installation, CI change or
deployment was performed in the initial documentation session. Before this
remediation, the current four-file diff matched
`review/BlueGuard-NTC-architecture-review.diff` byte for byte: 17974 bytes,
SHA-256 `886e636e412219b6b19d6d837b6abb8f958462eac70fbe1e39ed91f532856d56`.
The owner-supplied independent review accepted the architecture and security
direction for documentation refinement and identified F01 and O01–O03.
The subsequent four-file remediation diff matched the independently reviewed
`review/BlueGuard-NTC-architecture-final-review.diff` byte for byte before
the owner-disposition edits: 22203 bytes, SHA-256
`3c542af191d8dd1ba47c2ef55a5dc0180c5c56ba95622e0b76f402a24aac3b8a`.
The owner reports a final independent **GO for documentation consolidation**
with F01 and O01–O03 resolved, no functional changes and no premature
qualification or integration claims. On 11 December the owner approved the
proposed NTC-03B3 through NTC-08 responsibilities and authorized this scoped
documentation consolidation. Exact milestone allocation, implementation
sequence and operational execution still require separate approval. This
review does not cover the later owner-disposition wording or establish a
native run, deployment or any M5/M7 gate closure. NTC-03B3 and NTC-03B4
remain open. The NTC-03B2 ordinary-UID pilot did not validate a dedicated
service account or systemd unit.

NTC-03B2 native functional smoke pilot, 9 December 2026: at documentation
review, HEAD was `37e50ab0e6d0aa41ccfd3f6e4d1b57a3673418b0` on
`feat/m4-wazuh-alert-contract`; the tracked tree was clean before these edits.
The owner reports independent **GO for documentation consolidation**, subject
to the three clarifications recorded here. The reviewed 27979-byte diff was
`review/BlueGuard-NTC03B2-documentation-review.diff`, SHA-256
`a76b644b6bd83a4317babfd33f396c837a9ae9da90624a94cdd6134f86aa687f`;
its five-file content matched the scoped working-tree diff byte for byte
before clarification. This independent review is owner-supplied, not a new
native run or a review of the subsequent clarification edits.

The operator reports **PASS within the tested laboratory configuration** on
Ubuntu 24.04.4 LTS, x86_64, Linux 6.9.9-060909-generic (unsigned Mainline
kernel), one vCPU and approximately 3.8 GiB RAM. Collection used UID 1000
with zero effective capabilities, AppArmor enabled with an unconfined
execution context, dash 0.5.12-6ubuntu5, Coreutils 9.4-3ubuntu6.3, and
GNU AWK 5.2.1; GNU Time 1.9 measured the runs. No additional packages were
installed, and the operator reports existing kernel and system configuration
preserved. Original VM image provenance was not independently verified.

The operator reports four successful invocations across **separate execution
windows**: two individual observations and one bounded two-observation
campaign, not one five-minute campaign. Loopback and Ethernet individually
returned 8/8 valid counters in 40 ms wall time each (40/30 ms reported CPU,
690/701-byte JSON). Two combined-interface calls each returned 16/16 valid
counters in 70 ms wall time (60/70 ms reported CPU, 1181-byte JSON).
All four reported 3840 KiB maximum RSS, exit zero, empty stderr and no
timeout. Totals were 4/4 successful observations and 48/48 valid counter
observations. The operator reports 16/16 evidence checksums verified
centrally and 33980 bytes retained in the private VM pilot directory;
checksums do not establish execution authenticity.
Operator-supplied postflight observations report unchanged kernel, UID/GID,
observed capabilities and AppArmor execution context; the same observed
interfaces; available sysfs and procfs; and no recorded monitor PID/PGID
groups observed. The private evidence directory had mode 700 and retained
33980 bytes. This is not a complete system-state attestation or complete
process-tree cleanup proof; deletion of retained evidence was not reported.

Exactly one temporal native pair, T03–T04, was evaluated across the two
interfaces. NTC-02 returned `status=complete`, `pair_eligibility=eligible`
and `delta_counts` of 16 qualified, zero unknown and zero unavailable.
The central validation wrapper independently checked the same boot identity
and arithmetic correctness of all 16 qualified deltas. Ethernet had
eight qualified deltas (four positive, four zero); loopback had eight (all
zero). Identity consistency was `observed_match`, continuity remained
`unknown`, and average rate was `null` for both. This is operator-supplied
native laboratory evidence, separate from the earlier synthetic regressions;
Codex did not reproduce the VM execution. The [NTC-03A gate map](ntc-03a-enterprise-linux-validation.md)
records partial evidence for B, C, E and F. A has prior offline evidence,
while D and G remain unverified; no full native qualification gate closes.
There is no approved statistical performance acceptance, calibrated aggregate
process-tree memory, runtime syscall trace or complete no-network/no-write
proof, packet capture completeness, packet loss measurement, or Zeek
reconciliation. The custom Mainline kernel is not standard Ubuntu GA
qualification; RHEL and Rocky Linux remain unverified. M5 and integrated M7
remain open. Documentation consolidation adds no new native execution,
deployment or milestone closure.

NTC-03B1 offline consolidation, 9 December 2026: before staging, HEAD was
`0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract`, and all eight approved review-archive source
files matched the working tree byte for byte. The owner reports an independent
**GO for offline consolidation** of
`review/BlueGuard-NTC-03B1-scenario-abort-20261209-0fc3732.zip`, SHA-256
`d59c7705cdf9ec90d2ce5a725c1c36aa2d1095e7217e603717b71e96e7d00c61`.
The reviewer verified ZIP CRC, all ten internal hashes, the earlier NTC-01
15/15 and NTC-02 12/12 manifests, both archived reports and independently
recalculated benchmark quantiles. A reconstructed temporary Debian 13.3,
Python 3.13.5, UID 1000, zero-capability suite passed 53/53 tests without
skips (17 NTC-01, 13 NTC-02, 23 NTC-03B1) in 31.904 seconds; it used a
synthetic local Git commit because the original checkout was unavailable.
Three extra synthetic faults stopped at calls 7, 15 and 20 as expected.
F03-R2 and all earlier NTC-03B1 findings are resolved within this reviewed
offline scope, with no new blocking finding. These are owner-supplied
independent results, distinct from local validation and native VM evidence.

Fresh local ordinary-UID WSL Python 3.12.3 checks passed the full 53/53
native endpoint suite, the exact existing native CI Python block with 53/53
and no skips, 99/99 host pipeline tests, and 143 application tests plus 87
subtests (one existing Starlette/TestClient deprecation warning). The exact
CI block discovered `test_ntc03b1.py`. New standalone synthetic smoke and
pilot campaigns under `review/` have 21/21 and 46/46 completed calls,
15/15 comparisons each, and zero failed, timed-out or excluded calls.
Successful review packaging uses the same strict evidence validator;
source-manifest and remote CI results are separate consolidation checks, not
inferred from these local campaigns. The reviewed implementation remains
synthetic development tooling: process-tree CPU and memory attribution are
Unavailable. Execution authenticity is not established by JSON or hashes,
and the trusted local fixture/utility assumption leaves filesystem races and
uninterruptible kernel I/O limitations. Ubuntu Server, RHEL and Rocky Linux native
compatibility and operational impact are Unverified; performance thresholds
are unapproved, NTC-03A native gates B-G remain Unverified, and M5 and
integrated M7 remain open. No NTC-03B2, native collection, VM access, merge
or deployment is included in this consolidation.

NTC-03B1 scenario-abort remediation candidate, 9 December 2026: HEAD remains
`0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract`; changes remain unstaged. The owner reports
independent verification of the prior `BlueGuard-NTC-03B1-final-20261209-0fc3732.zip`,
SHA-256 `9f108b9f3325ca56ad097e38c8e5f4f335a6b65eabf7cce8a47749543cca01a3`:
archive and ten manifest entries valid, 50/50 native tests without skips,
ten additional packager mutations rejected, and valid smoke/pilot accepted.
F02-R1 and the prior F03-R1 benchmark and cleanup reproductions were resolved
within that reviewed scope. The reviewer reproduced F03-R2: an unexpected
partial baseline scenario continued through all 21 smoke calls, then produced
no valid diagnostic report. These are owner-supplied independent findings.

The local candidate now checks the shared expected classification immediately
after every interoperability collector return. Ordinary scenarios require
`ok`; `missing_counter` and `invalid_counter` require `partial`; the
`error_envelope` case still requires its specific error reason. Unexpected
completed classifications stop before the next collector call and retain the
actual scenario record, abort reason, call counts and cleanup result. The
diagnostic validator accepts the last unexpected completed observation only
in an aborted report; successful review packaging still rejects all aborted
reports. A real synthetic baseline missing-counter fault stopped after six
smoke calls, wrote a valid aborted report and exited nonzero. A synthetic
unexpected error envelope also stopped after six calls. Fresh ordinary-UID
WSL Python 3.12.3 checks passed 53/53 native endpoint tests (17 NTC-01,
13 NTC-02, 23 NTC-03B1), 99/99 host pipeline tests, and 143 application
tests plus 87 subtests (one existing Starlette/TestClient deprecation
warning). Fresh standalone synthetic smoke and pilot reports under `review/`
have 21/21 and 46/46 completed calls, 15/15 comparisons each, and zero
failed, timed-out or excluded calls. These offline checks do not prove
execution authenticity, native distribution compatibility or performance
acceptance. Process-tree CPU/RSS attribution remains Unavailable; native
NTC-03A gates, M5 and integrated M7 remain Unverified/open. Independent
review of this replacement candidate is pending; no staging, commit, CI
change, native collection, VM access or deployment occurred.

NTC-03B1 final focused remediation candidate, 9 December 2026: HEAD remains
`0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract`; changes remain unstaged. The owner reports
independent integrity verification of the preceding remediation ZIP, SHA-256
`7210a6f734ea1c9d2a7ee3faee7e6f1097f0d94d348a27781b5d68847910d361`,
all ten entries, 45/45 reconstructed native tests on Debian 13.3/Python
3.13.5/UID 1000/zero effective capabilities, 165 evaluator mutations, and
both archived reports. Git HEAD retrieval alone was simulated in that
reconstruction. The owner identified two residual consistency findings,
NTC03B1-F02-R1 and NTC03B1-F03-R1; these results are owner-supplied review
evidence, not a local rerun or native distribution validation.

The local candidate now enforces exact completed-output limits, strict integer
and type-sensitive evaluator checks, bounded calibration, and independently
reconstructed hashes for fixed synthetic fixture trees. It distinguishes
execution completion from qualification so unexpected partial/error samples
remain completed but excluded observations in an aborted report. Preparation,
calibration and provenance preserve known cleanup failures. The harness
validates report semantics before declaring completion; the packager still
rejects aborted evidence. Regression tests exercise the actual packager with
contradictory complete reports and genuine aborted evidence. Fresh ordinary
UID WSL Python 3.12.3 checks passed 50/50 native endpoint tests (17 NTC-01,
13 NTC-02, 20 NTC-03B1), 99/99 host pipeline tests, and 143 application tests
plus 87 subtests (one existing Starlette/TestClient deprecation warning).
Fresh synthetic smoke and pilot reports under `review/` have 21/21 and 46/46
completed calls, 15/15 evaluator comparisons each, and no failed, timed-out
or excluded calls. These reports do not prove execution authenticity, native
endpoint compatibility, operational impact or performance acceptance.
Process-tree CPU/RSS attribution remains Unavailable; NTC-03A native gates,
M5 and integrated M7 remain Unverified/open. Offline independent review of
this replacement candidate is pending; no staging, commit, CI change, native
collection, VM access or deployment occurred.

NTC-03B1 independent-review remediation candidate, 9 December 2026:
HEAD remained `0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract`, with the prior NTC-03B1 candidate unstaged.
The owner supplied an independent review of
`review/BlueGuard-NTC-03B1-offline-20261209-0fc3732.zip`, SHA-256
`0d23e3ec470ac9dba24cea708374cc201189fe277c6fe9d9870f0b47ebd39b95`.
The reviewer reports archive CRC and ten manifest entries verified, earlier
NTC-01/NTC-02 manifests reverified, source hashes and archived quantiles
matched, and 39/39 reconstructed native endpoint tests passed on Debian
13.3/Python 3.13.5/UID 1000 with zero effective capabilities and no skips.
Only Git HEAD retrieval was mocked with a reconstruction marker. This is
owner-supplied independent evidence, not a local rerun or native distribution
validation. Findings NTC03B1-F01, F02 and F03 blocked consolidation: the
oracle did not qualify null and other result fields, the packager accepted
incomplete reports, and execution failures lacked structured evidence and
complete campaign bounds. Parent traversal and symlink ancestor checks also
needed hardening.

The unstaged local remediation compares complete NTC-02 result objects against
fixed expected outcomes, validates actual NTC-01/v1 collector samples and
specific error envelopes, uses one bounded evidence validator in harness
tests and packaging, records abort reports with nonzero CLI exit, bounds Git
retrieval and calibration by the remaining campaign time, and rejects
canonical fixture-root escapes. Fresh local unprivileged WSL Python 3.12.3
checks passed 45/45 native endpoint tests (30 existing plus 15 harness),
99/99 host pipeline tests, and 143 application tests plus 87 subtests (one
existing Starlette/TestClient deprecation warning). The 15-test harness suite
includes evaluator-result mutation, incomplete/contradictory/oversized report
rejection, successful and failed packaging, timeout and cleanup-failure
evidence, source provenance and deadline checks. These results remain local
synthetic evidence. Fresh standalone smoke and pilot reports under `review/`
record 21/21 and 46/46 completed collector calls respectively, 15/15 full
interoperability comparisons each, and zero failed, timed-out or excluded
calls; the strict packager accepted them for the replacement review ZIP.
Independent review of the replacement candidate is
pending; no native VM collection, staging, commit, CI change or deployment
occurred. Process-tree CPU/RSS attribution, runtime syscall tracing,
distribution compatibility, operational impact, performance acceptance,
NTC-03A gates B-G, M5 and integrated M7 remain Unverified/open.

NTC-03B1 offline harness review candidate, 9 December 2026: pre-edit HEAD
`0fc3732185377b90b2bb78b9945968675a0042c1` on
`feat/m4-wazuh-alert-contract` matched the owner-specified baseline. The
tracked tree and index were clean; existing untracked `review/` and
`experiments/` were preserved. The owner reports successful GitHub Actions
run `47903612387`, including the native endpoint step, for that baseline;
its remote logs were not checked here and it does not cover these local
changes. A separate Python standard-library laboratory
harness now exercises the unchanged NTC-01 collector on private synthetic
roots and the unchanged NTC-02 evaluator on actual collector JSON. Its fixed
five-call smoke and 30-call pilot profiles, 16 interoperability calls,
privilege gate, bounded supervision, evidence-v1 report and limitations are
documented in [the harness contract](../tools/ntc03b1/README.md). This is a
local candidate for independent maintainer and focused security review; no
staging, commit, native VM operation, CI workflow change or deployment has
occurred.

Fresh local WSL Python 3.12.3 validation under the ordinary account passed
the new harness suite 9/9, full native endpoint discovery 39/39, host pipeline
99/99, and application pytest 143 tests plus 87 subtests (one existing
Starlette/TestClient deprecation warning). The smoke and pilot campaigns
passed within the new suite. O01 is implemented as bounded profiles and abort
conditions; O04 is addressed within synthetic collector/evaluator comparison.
O02 explicitly leaves reliable process-tree CPU and memory measurement
Unavailable, and O03 has supervision and descriptive statistics but no
approved performance thresholds or runtime syscall trace. These observations
remain prerequisites for native execution; they are not closed as native
gates. Ubuntu Server, RHEL and Rocky Linux support, operational impact,
performance acceptance, NTC-03A gates B-G, M5 and integrated M7 remain
Unverified/open. A separately authorized NTC-03B2 Ubuntu Server pilot must
approve the exact VM, account, utility/resource method, interface, limits,
private evidence handling and cleanup before native collection.

NTC-03A documentation-only consolidation, 7 December 2026: local pre-edit
inspection confirmed HEAD `8d33b599a3259cf8b30ec55d50f981666196ad5e`
on `feat/m4-wazuh-alert-contract`, an empty index, and only the five intended
documentation files changed. The approved proposal archive at
`review/BlueGuard-NTC-03A-proposal-20261207-8d33b59.zip` matched SHA-256
`1da3ba2343ebe5036619763807f88e32c9169b3450e8e5e21572a6c6b81b808e`.
All six internal hashes and the five reviewed repository file bytes matched
locally before this review-record update; existing untracked `review/` and
`experiments/` were preserved. The owner reports an independent **GO for
documentation-only proposal consolidation**: archive SHA-256 and CRC, all
six internal entries, five files, NTC-01/NTC-02 contract consistency, prior
NTC-01 15/15 and NTC-02 12/12 archive manifests, historical-document
preservation, and scope and gate design passed review with no blocking
architectural finding. These are owner-supplied independent review results,
not new runtime or distribution validation.

NTC03A-O01 through O04 are prerequisites for any future NTC-03B execution:
start with smoke tests and a small pilot, then approve campaign invocation,
runtime and storage budgets with abort conditions; calibrate and distinguish
maximum RSS, aggregate process-tree RSS and cgroup memory; specify acceptance
statistics, failed-run treatment, observer overhead, per-run deadlines and
campaign stop conditions while separating tracing from benchmarks; and use
ordered NTC-02 sample pairs distinct from rapid benchmark calls, accounting
for second-resolution timestamps and duplicate/conflicting observations.
The next proposed activity is NTC-03B1 isolated offline harness design,
implementation and review under a separate scope. No performance threshold
or distribution compatibility is approved. Native VM work requires separate
authorization. M5 and integrated M7 gates remain open.

NTC-03A proposal review candidate, 7 December 2026: pre-edit HEAD
`8d33b599a3259cf8b30ec55d50f981666196ad5e` on
`feat/m4-wazuh-alert-contract` matched the owner-specified baseline. The
tracked tree and index were clean; existing untracked `review/` and
`experiments/` were preserved. The owner reports successful GitHub Actions
run `47888885205` for that baseline; remote logs returned HTTP 403, so exact
remote native-test counts are unverified. The owner-supplied local baseline is
30 native endpoint, 99 host pipeline, 143 application tests plus 87 subtests,
and 199 source-manifest entries; these counts were not freshly rerun for this
documentation-only proposal. [NTC-03A](ntc-03a-enterprise-linux-validation.md)
specifies planned Ubuntu Server 24.04 LTS, RHEL 9 and Rocky Linux 9 native VM
checks, synthetic and kernel-interface scenarios, dependency and privilege
evidence, resource measurements, acceptance gates, and separate laboratory
authorizations. It adds no compatibility result, support claim, collector or
evaluator change, harness, live endpoint run, CI change or deployment. The
proposed resource thresholds are unapproved hypotheses. NTC-03 execution and
independent maintainer/focused security review remain pending; M5 and
integrated M7 gates remain open.

NTC-CI-01 final offline consolidation, 7 December 2026: before this
documentation closeout, local inspection confirmed HEAD
`809a5e4d07898ad2d9ed52d263c8f2ad0e59e6aa` on
`feat/m4-wazuh-alert-contract`, an empty index, and only the three intended
NTC-CI-01 files changed. The approved remediation archive at
`review/BlueGuard-NTC-CI-01-remediation-20261207-809a5e4.zip` matched
SHA-256 `559e6de2b5a360bffd43648f29f376b35a3171acecbfa5694a0f57c536153102`.
Its CRC, five manifest hashes, three reviewed repository files and complete
patch matched the working tree before this evidence-only documentation
update. Existing untracked `review/` and `experiments/` were preserved.

The owner reports an independent **GO for offline consolidation**. The
reviewer verified archive integrity, all five manifest entries, normalized
Git blob identities, workflow structure, preserved documentation, YAML and
Bash syntax. On Debian 13.3/Python 3.13.5 under UID 65534, the exact step
passed 30/30 native tests without skips (17 NTC-01, 13 NTC-02). Seventeen
additional synthetic workflow scenarios had the expected exit codes, and
a separate simulated UID 0 run was rejected. The combined suite was
reconstructed from previously approved NTC archives whose manifests were
reverified. NTC-CI01-F01 and NTC-CI01-O01 are resolved within that reviewed
offline scope, with no additional blocking finding. These are owner-supplied
independent results, distinct from fresh local validation and remote CI.

Fresh WSL Python 3.12.3 validation on the full checkout under UID 1000
passed 30/30 native endpoint tests, 99/99 host pipeline tests and 143
application tests plus 87 subtests (one existing Starlette/TestClient
deprecation warning). The exact extracted workflow step passed all 30
without skips. Local YAML parsing, Bash syntax, trigger-path checks and
`git diff --check` passed. No dependencies were installed. Remote GitHub
Actions validation for the forthcoming consolidation commit must be checked
separately; the earlier reported run does not cover this change.

The CI gate uses synthetic fixtures and does not establish Ubuntu, RHEL or
Rocky Linux enterprise endpoint compatibility, operational impact, absolute
interface or network namespace identity, counter continuity, complete
capture, packet-loss bounds or production readiness. F-02, WP-2A, M4 and
Telemetry Quality Gate v1 are unchanged; M5 and integrated M7 gates remain
open. No NTC-03, live endpoint, AWS, Wazuh or deployment work was performed.

NTC-CI-01 independent-review remediation candidate, 7 December 2026:
HEAD remains `809a5e4d07898ad2d9ed52d263c8f2ad0e59e6aa` on
`feat/m4-wazuh-alert-contract`; the reviewed initial archive matched the
owner-specified SHA-256
`5851f7df5af479e99a4134f5d3db1929f9af9b379ee6512674c3b24689ae45ae`.
The owner reports independent archive and five-entry manifest integrity,
patch consistency, YAML/Bash checks, and 30/30 NTC tests without skips on
Debian 13/Python 3.13.5/UID 1000. That combined review suite was
reconstructed from previously approved NTC-01/NTC-02 archives, not this
full checkout. Independent finding NTC-CI01-F01 reproduced successful CI
exit despite skipped or expected-failure tests. Observation NTC-CI01-O01
identified missing native endpoint path triggers.

The local remediation retains the existing job and five-minute step but
uses standard-library unittest discovery and `TestResult` checks. It
requires tests in both NTC modules, nonzero execution, no failures, errors,
skips, expected failures or unexpected successes, and an unprivileged UID.
Verbose diagnostics remain. The only trigger additions, in both push and
pull_request filters, are `blue-team/native-endpoint/**` and
`tests/native_endpoint/**`. No separate runner script or dependency was
introduced.

Fresh local WSL Python 3.12.3 validation under UID 1000 passed 30/30 native
endpoint tests (17 NTC-01, 13 NTC-02), 99/99 host pipeline tests, and 143
application tests plus 87 subtests (one existing Starlette/TestClient
deprecation warning). The actual workflow step passed all 30 without skips.
Existing PyYAML parsed the workflow; `bash -n` and trigger-path checks
passed. Of 12 temporary synthetic suite scenarios, only full success
returned zero; failures, import errors, empty/missing discovery, skipped
tests, expected failures and unexpected successes returned nonzero. A
separate temporary `sitecustomize` shim simulated UID 0 and confirmed the
unprivileged guard returned nonzero; no privileged test execution occurred.
`git diff --check` passed. These are local offline checks, and remote CI
validation is still pending after independent review and separately
authorized consolidation.

CI fixtures do not establish Ubuntu, RHEL or Rocky Linux enterprise
compatibility, operational impact, capture coverage or production readiness.
F-02, WP-2A, M4 and Telemetry Quality Gate v1 are unchanged; M5 and
integrated M7 gates remain open. No AWS, Wazuh, customer endpoint,
deployment or NTC-03 work was performed.

NTC-CI-01 offline review candidate, 7 December 2026: pre-edit HEAD
`809a5e4d07898ad2d9ed52d263c8f2ad0e59e6aa` on
`feat/m4-wazuh-alert-contract` matched the requested baseline. The tracked
tree and index were clean; existing untracked `review/` and `experiments/`
were preserved. The owner reports successful GitHub Actions run
`47873423494` for that baseline; it was not queried here. Before this edit,
CI did not execute NTC-01 or NTC-02 tests. The candidate adds a bounded
`Native Endpoint Regression Tests` step to the existing Ubuntu 24.04 job,
using the runner's Python and synthetic fixtures. It requires a nonzero
test count and discovery output from both modules, and lets test failures
fail the job. Triggers, permissions, dependencies and other checks are
unchanged.

Fresh local WSL Python 3.12.3 checks passed 30/30 native endpoint tests
(17 NTC-01 and 13 NTC-02), 99/99 host pipeline tests, and 143 application
tests plus 87 subtests (one existing Starlette/TestClient deprecation
warning). PyYAML 6.0.1 parsed the workflow and `bash -n` accepted the new
step. Executing that step locally passed the 30-test suite; temporary
synthetic fixtures confirmed that a failing test, empty discovery and
missing NTC-02 module each produce a nonzero step exit. `git diff --check`
passed. This is local offline validation of an unstaged candidate, not a
remote CI result. A new pushed commit and successful run are pending after
independent review and separately authorized consolidation.

CI fixture coverage does not establish Ubuntu, RHEL or Rocky Linux endpoint
compatibility, operational impact, capture coverage, or production
readiness. F-02, WP-2A, M4 and Telemetry Quality Gate v1 are unchanged;
M5 and integrated M7 gates remain open. No live endpoint collection,
AWS/Wazuh access, deployment or NTC-03 work was performed.

NTC-02 final offline consolidation, 7 December 2026: before documentation
closeout, local inspection confirmed HEAD
`0b57d28054501fdb79367ca6b2e07431fe5b87df` on
`feat/m4-wazuh-alert-contract`, an empty index, and only the 12 intended
NTC-02 files changed, with existing untracked `review/` and `experiments/`
preserved. The approved remediation archive at
`review/BlueGuard-NTC02-remediation-20261207-0b57d28.zip` matched SHA-256
`118069fb802b15b156dd15afc2972fc77afb141f33e829075b6054e41d88f8b9`;
all 12 archived file hashes matched the working tree before this
consolidation-only documentation update. The owner reports an independent
**GO for offline consolidation**: CRC and manifest integrity passed;
NTC02-F01/F02 were remediated with no further blocking finding. The reviewer
ran 13/13 focused tests, 30/30 combined NTC tests under UID 65534 on Debian
13/Python 3.13.5, and 11,120 additional scenarios including aggregate,
collision, presence, uint64, malformed-input and synthetic integration
checks. The combined suite used previously reviewed NTC-01 files rather
than a full repository checkout. These are owner-supplied independent
results, separate from local validation and CI.

Fresh local WSL Python 3.12.3 validation on the complete checkout passed
30/30 native endpoint, 99/99 host pipeline, and 143 application tests plus
87 subtests (one existing Starlette/TestClient deprecation warning).
`git diff --check` passed. No package installation, image build, live
operation or deployment was performed. These local runs do not inherit
the independent Debian review's UID 65534 or parameterized coverage.

NTC-02 remains a central, pure, offline evaluator with no endpoint install,
transport, API integration, policy change or deployment. Aggregate
`complete` means all named deltas are arithmetically available under the
pair checks; it does not prove counter continuity or telemetry completeness.
Absolute interface identity, network namespace identity, atomic sampling,
reliable elapsed time, distribution compatibility, resource impact, capture
coverage and packet loss remain unverified. M5 and integrated M7 gates stay
open. NTC-specific CI coverage is the next separate proposed activity.

NTC-02 independent-review remediation candidate: 7 December 2026, still at
HEAD `0b57d28054501fdb79367ca6b2e07431fe5b87df` on
`feat/m4-wazuh-alert-contract`. Fresh local SHA-256 inspection matched the
original 12-file review archive at
`35e994f0cc620ce4cfda4c23e3daed97000ec846fd54aa68bda1a08b69fe226c`;
its 12 manifest entries matched the current candidate before remediation.
The owner reports independent 10/10 NTC-02, 27/27 combined native endpoint
under UID 65534 on Debian 13, 4,968 additional checks, and a synthetic
original-collector/evaluator integration pass. The reviewer used recovered
NTC-01 files rather than a full checkout and reproduced NTC02-F01
(misleading aggregate qualification) and NTC02-F02 (cross-name stable
`ifindex` collision). These are owner-supplied review findings and
validation, distinct from fresh local runs. The unstaged remediation adds
pair eligibility, deterministic complete/partial/unknown/unavailable delta
availability, and collision-scoped interface ambiguity; it preserves
individual counter outcomes and unknown continuity. Fresh WSL runs passed
13/13 focused NTC-02, 30/30 combined native endpoint, 99/99 host pipeline,
and 143 application tests plus 87 subtests (one existing Starlette/TestClient
warning). F-02, WP-2A, M4 and Telemetry Quality Gate v1 are unchanged.
No live integration, M5/M7 gate closure, CI coverage or deployment follows.
The replacement ZIP and SHA-256 manifest are under
`review/BlueGuard-NTC02-remediation-20261207-0b57d28` with `.zip` and
`.sha256` suffixes. The candidate stops at independent maintainer and
focused security review without staging, commit or deployment.

NTC-02 local offline review candidate: 7 December 2026. Pre-edit HEAD
`0b57d28054501fdb79367ca6b2e07431fe5b87df` on
`feat/m4-wazuh-alert-contract` matched the owner-specified baseline.
The tracked tree and index were clean; existing untracked `review/` and
`experiments/` were preserved. The owner reports GitHub Actions run
47854238627 successful for the baseline, but it was not queried locally and
the current CI workflow does not execute NTC tests. NTC-02 adds a pure
offline central Python evaluator for two NTC-01/v1 samples, a bounded JSON
loader, exact decimal deltas, explicit unknown/unavailable reason codes,
synthetic fixtures and regressions. It does not change the endpoint collector,
schema, API, UI, host pipeline, policy v1, or deployment. Counter continuity,
reliable elapsed time, namespace identity, ABA recreation, capture fidelity
and coverage remain unproven. Fresh WSL runs passed 27/27 native endpoint
tests, 99/99 host tests, and 143 application tests plus 87 subtests (one
existing Starlette/TestClient warning). These are local synthetic results,
not independent review or live assurance. M5 gates and the integrated M7
gate remain open. The candidate is unstaged and stops at independent
maintainer and focused security review; NTC-specific CI coverage is a
separate follow-up. The scoped ZIP and SHA-256 manifest are under
`review/BlueGuard-NTC02-offline-review-20261207-0b57d28` with `.zip`
and `.sha256` suffixes.

NTC-01 final consolidation evidence: 7 December 2026, prepared from
pre-consolidation HEAD `e036fd6e4036250186b7add08958a5c141443905` on
`feat/m4-wazuh-alert-contract`. Fresh local inspection verified the reviewed
archive `review/BlueGuard-NTC01-remediation-20261207-e036fd6.zip` at SHA-256
`4af404551195f861f681a5540e25aabfc774a5399176ff001ab678b6502ea28b`
and all 15 manifest entries against the current candidate before this
evidence update. Only the reviewed NTC-01 files were changed; untracked
`review/` and `experiments/` artifacts were preserved. The owner reports a
final independent offline review on Debian 13: 17/17 tests under UID 65534,
169 additional checks, normal samples on dash, Bash POSIX mode and BusyBox
ash, and F01–F04 all remediated within the reviewed scope. This is
owner-supplied review evidence, separate from fresh local verification.

Fresh WSL offline validation on this candidate passed NTC-01 17/17 under
UID 1000, `sh -n`, the unchanged host pipeline 99/99, and the unchanged
application suite 143 tests plus 87 subtests (one existing
Starlette/TestClient deprecation warning). `git diff --check` passed. The
existing BlueGuard CI workflow checks the index manifest and runs host and
application regressions, image builds and the Kustomize overlay; it does not
run `tests/native_endpoint`, so a successful CI result cannot establish
NTC-specific behavior. NTC-01 remains an offline M7 proof of concept without
endpoint installation, transport, backend integration or deployment. M5
gates and Telemetry Quality Gate v1 are unchanged. Distribution support,
resource impact, capture coverage and network system calls remain unverified.

NTC-01 independent-review remediation candidate: 7 December 2026. The owner
reports that the original 15-entry archive at SHA-256
`652ecdcaa033c90175fb1f5c973775c705584c09b658370a911594e7339fab8e`
passed independent integrity verification and that the original 9/9 tests
passed on Debian 13 dash, including UID 65534, with normal samples also on
Bash POSIX mode and BusyBox ash. The reviewer reproduced F01–F04: incomplete
newline validation, `od` repeated-block suppression corrupting endpoint
identity, masked partial read failures, and FIFO blocking. The local
remediation changes only the NTC-01 collector, its tests and documentation.
The replacement uses complete-byte validation, `od -v`, direct read-status
handling, regular-file preflight, and explicit `missing`/`invalid`/`failed`
observation states. It retains bounded local output and no transport. Fresh
test results and residual limits are in `docs/verification.md` and
`docs/limitations.md`. At that checkpoint it was an unstaged candidate
pending independent review; M5/M7 closure and deployment were not established.

NTC-01 offline candidate checkpoint: 7 December 2026. Pre-edit HEAD
`e036fd6e4036250186b7add08958a5c141443905` on
`feat/m4-wazuh-alert-contract` matched the owner-specified baseline. The
tracked working tree and index were clean; existing untracked `review/` and
`experiments/` were preserved. The owner reported GitHub Actions run
47329793293 successful for the F-02 baseline; it was not independently
queried and does not validate NTC-01. The isolated native endpoint collector
reads selected sysfs interface statistics and procfs boot identity as a
bounded, local JSON observation. It has no transport, backend or Wazuh
integration, installation or deployment. The central Python backend, F-02,
WP-2A, M4 API and Telemetry Quality Gate v1 contracts remain unchanged.
NTC-01 belongs to future M7 Assurance Evolution and does not waive or reorder
M5 gates. Synthetic WSL test results and residual limits are recorded in
`docs/verification.md` and `docs/limitations.md`. Ubuntu Server, RHEL and
Rocky Linux compatibility remains a target, not a verified claim. The
candidate awaits independent maintainer and focused security review; no
staging, commit, push, merge, CI or live operation is part of this checkpoint.

F-02 consolidation checkpoint: 4 December 2026. At pre-consolidation HEAD
`947482c938ccd73e9ec2aec4c658af40474367f8` on
`feat/m4-wazuh-alert-contract`, the 17 intended F-02 implementation, test and
documentation files matched the reviewed archive byte for byte. The archive
`review/BlueGuard-F02-refinement-remediation-20261203-947482c.zip` matched
owner-supplied SHA-256
`4832da4e64c1efeddc384217b1841b029675ce98273af4539a35559b25d3d710`;
all 57 included repository files matched the local working tree. The owner
reviewed archive included two extra terminal blank lines in
`app/offline_preview.py`; these were removed after the archive comparison to
make the staged whitespace check pass, without changing executable statements.
The staged index manifest verified 190 canonical Git checksums. The owner
reports that independent offline review succeeded and separately verified
F02-F01 (mode provenance fail-open) and F02-F02 (stale assurance indicators)
as remediated. The owner also reports completing manual browser acceptance
and accepting the refined desktop design. The agent did not independently
receive browser run artifacts or reproduce the visual checks.

Fresh WSL Python 3.12.3 validation on this candidate passed the full
application suite (143 tests and 87 subtests), focused UI/API provenance and
security-header tests (9 tests), the full host pipeline suite (99 tests),
and `.venv/bin/python -m pip check`. Both pytest runs reported the existing
Starlette/TestClient deprecation warning. The shipped JavaScript and test
harness parsed in V8; the executable simulated-DOM state-transition harness
passed. `git diff --check` and the final staged `git diff --cached --check`
passed. These are local offline checks, distinct
from the owner-reported independent review and browser acceptance. The F-02
implementation provides only a read-only imported-alert UI and isolated
fixture preview; it does not admit a Wazuh source, close M5 integration,
change WP-2A or the Telemetry Quality Gate v1, or establish production or
deployment assurance. The same-origin mode marker is UI context, not source
attestation or authentication. NTC-01 is the next separately scoped offline
activity after this consolidation checkpoint; no NTC implementation is part
of F-02.

F-02 refinement checkpoint: 3 December 2026. The owner supplied
`review/BlueGuard-F02-Current-UI.png` as a screenshot of the first preview and
confirmed that the approved `review/BlueGuard-F02-UI-Reference.webp` remains
the visual target. Both are untracked review artifacts. The unstaged candidate
now has a denser toolbar, layered local SVG mesh, refined sidebar and
severity-based icons, and a wider grouped investigation panel with a
responsive drawer. It still uses only M4 alert fields and preserves the
normal unconfigured runtime. F02-F01 adds a positive same-origin UI mode marker
for both normal and fixture entrypoints; missing, failed, malformed or timed-out
identification shows no alert rows. F02-F02 clears current assurance,
generation, count, selection and pagination on failed refreshes. The marker is
UI provenance context, not source attestation or authentication. The M4 alert
contract, host pipeline and deployment configuration are unchanged.

Fresh WSL application regression passed **143 tests and 87 subtests** with one
existing Starlette/TestClient deprecation warning; the full host suite passed
**99/99**, and `.venv/bin/python -m pip check` found no broken requirements.
The shipped JavaScript parsed in V8 and executable simulated-DOM transition
checks passed for normal/fixture modes, marker failures and timeout, stale
responses, failed refresh and recovery, empty/unconfigured states, filtering,
pagination and detail selection. Local SVG assets parsed as XML. Browser
inventory remained empty, so the refined layout and JavaScript behavior have
not been validated in a real browser by the agent. The owner-supplied first
preview screenshot is before this refinement. The candidate remains unstaged
and requires owner visual acceptance and focused maintainer/security review;
no CI, live Wazuh, AWS or deployment evidence is claimed.

F-02 local candidate update: 3 December 2026. At pre-edit HEAD
`947482c938ccd73e9ec2aec4c658af40474367f8` on
`feat/m4-wazuh-alert-contract`, the working tree contained only unrelated
untracked `review/` and `experiments/` artifacts. The owner supplied BlueGuard
CI #15 success for that HEAD; this run was not independently queried here.
Fresh read-only `scripts/source_manifest.py --check` verified 182 indexed
checksums before F-02 edits. The owner supplied the approved
`review/BlueGuard-F02-UI-Reference.webp`; its local SHA-256 matched
`75bfc8f180d9a5019117ee6c7991e8ba652bcc1cbee1d495dbc36e1e20e25f7b`.
The scoped, uncommitted F-02 candidate adds a read-only imported-alert UI over
the unchanged M4 list, detail and source-state routes, keeps the normal runtime
unconfigured, and provides an explicit isolated loopback-only offline fixture
preview. It preserves the legacy synthetic and Zeek views. The UI displays
acquisition outcome, publication freshness and independently observed source
health separately; a successful empty page makes no health claim. The preview
labels samples as Offline Fixture and does not connect to Wazuh. No Git stage,
commit, CI, live operation or deployment is included in this candidate.
Fresh WSL Python 3.12.3 validation in the repository-local `.venv` passed
`pip check`, the full application suite (**143 passed, 87 subtests, one
Starlette/TestClient deprecation warning**), including new F-02 normal-runtime
and isolated-preview route tests, and the full host pipeline suite (**99/99**)
using system Python. The loopback-only preview server started and shut down
cleanly. Browser inventory contained no browser surface and the Windows
computer-use helper could not connect, so JavaScript interaction and visual
screenshots remain unverified. These are local offline checks; no CI or
deployment claim follows from them. Historical descriptions of "no imported-alert UI" in older
M4 baseline sections refer to their dated commits, not this F-02 candidate.

Update: 3 December 2026. The owner approved scoped technical acceptance and
local Git consolidation of the final WP-2A offline synthetic T2 candidate.
The supplied independent review reports F01-F04 PASS, 26/26 central and 32/32
WP-1A focused tests, and 22,242 additional coordinate checks. Local archive
and candidate integrity checks and fresh WSL regression results are recorded
in the WP-2A section below. Schema v1 is unchanged. CI for this change is
pending publication; no operational source or live transport was admitted.

State record: 2 December 2026. This file describes a versioned laboratory baseline, local source observations, and reported validation, not live infrastructure status. Read it with `AGENTS.md` at the start of a task. Read-only GitHub Actions API inspection on 30 November 2026 verified run metadata and job-step conclusions for M4 CI #9 and #10; detailed job logs returned HTTP 403. Test counts retain their stated owner-reported provenance. The M5.1 Source Connector rebaseline is documentation-only. Later owner-authorized WP-1A.1, WP-1A.2 and WP-2A offline slices are recorded below; none admits a source or closes M5.1/M5.2/M5.3.

The owner subsequently authorized a narrow WP-2A early offline synthetic
central-ingestion exception before full M5.2/M5.3 closure. It adds no live
source, transport, local acknowledgment or publication, and does not authorize
WP-2B or WP-2C. The WP-2A change does not inherit the baseline CI result.

## 1. Project identity and scope

BlueGuard is an experimental AWS network security monitoring laboratory. Its current design combines EC2 and k3s, Zeek traffic observation, restricted incremental ingestion, a published telemetry snapshot, and a FastAPI application with a static dashboard and Telemetry Quality Gate. It is not established as a production SIEM, intrusion detection service, managed SOC, or customer-ready application. The seven dashboard alert examples are synthetic and distinct from Zeek connection telemetry.

The project owner reports management approval to proceed with product development toward a **Security Monitoring, Detection & Telemetry Assurance** platform. That report supports planning, not approval of individual requirements, ADRs, commercial licensing, customer deployment, or a claim about current capabilities. Proposed maturity levels and requirements are in `docs/product/`.

## 2. Local source baseline and reported validation

| Item | Recorded state | Provenance |
| --- | --- | --- |
| WP-2A pre-edit checkout | 57ac755de6d10583f590c259c4792380962b74e8 on feat/m4-wazuh-alert-contract; clean tree and index | Fresh local Git inspection on 2 December 2026. Owner supplied CI #14 SUCCESS, workflow 46923014235 and 179 manifest entries for this baseline; no independent CI query or manifest check was made during WP-2A. |
| Source version | `v0.5.0-rc4` | Repository documentation and project-owner confirmation. |
| WP-1A.2 pre-edit checkout | `0b9b133f72dc02304cacd3b384c660ce8a1d2e1e` on `feat/m4-wazuh-alert-contract`; clean tree and index | Fresh local Git inspection on 2 December 2026. Owner reports WP-1A.1 closure and CI #13 SUCCESS on this baseline; not independently queried here. |
| Prior documentation rebaseline checkout | `63b6a62bfd508fe86c1cdda981261e90fd246b8e` on `feat/m4-wazuh-alert-contract` | Local Git inspection on 2 December 2026 found this HEAD and a clean tree before the present documentation edit. Earlier M4 documentation closeout `174e345` and its CI #10 remain distinct; neither CI run validates this unstaged rebaseline. |
| WP-1A.1 pre-edit checkout | `241ade041495ce391aca1abe5337f74dfde1618d` on `feat/m4-wazuh-alert-contract` | Fresh local Git inspection on 2 December 2026 found a clean tree and matching requested HEAD before the uncommitted WP-1A.1 edits. CI #12 SUCCESS is owner-supplied baseline information, not independently queried here. |
| M4 implementation source baseline | `4da1fef5e63b0c4b099ac0db81576b7b0d43d7da` on `feat/m4-wazuh-alert-contract` | Fresh local Git inspection on 30 November 2026 found a clean checkout at this commit, parent `906f04c`. Owner-provided Git output reports remote publication and matching SHA; owner-provided CI #9 logs apply to this implementation commit. Later documentation revisions are outside that implementation manifest and CI. |
| Prior M3.4 implementation baseline | `a2fee23329776d735060473d59d681ef2de07ea5` | Local Git inspection on 26 November 2026; prior M3.4h read-only remote check confirmed the same SHA. Historical M3 baseline, not the current M4 implementation. |
| M4 design branch origin | `feat/m4-wazuh-alert-contract`, created from `906f04ca7c225df3b707d940903748e121808a9c` | Historical local Git inspection and branch creation on 26 November 2026, when M4 work was uncommitted. The parent baseline branch was `chore/consolidate-blueguard-rc4`. |
| M3 documentation closeout commit | `906f04ca7c225df3b707d940903748e121808a9c` | Fresh local Git inspection on 26 November 2026; documentation commit after the last implementation baseline, not new runtime validation. Remote publication was not independently rechecked in offline M4.2. |
| M3.3 parent commit | `906a8653b4bf6a03cf13660517c8e915f2b1b467` | Local Git parent of the M3.4 implementation commit; its earlier CI run remains separate evidence. |
| Earlier CI-reported commit | `caa8ce1` | Project-owner report of run #3; not the current local HEAD. |
| Integration status | No merge into `main` had been reported. | Project-owner report recorded 25 November 2026; not independently rechecked here. |

The run #3 result applies to its reported source revision only. Separate owner reports describe later CI runs #4 and #5 and earlier local checks; their logs were not independently inspected here. M2 product definition was completed and published, according to the project owner. The reported M3.3 CI success applies to `906a865`; the later M3.4 CI success applies to `a2fee23` but does not run Zeek policy tests. The project owner also reports CI run #8 (`45850257323`) succeeded on the M3 documentation closeout; this offline M4.2 task did not query that run or its logs. None of these results establishes bit-for-bit image reproducibility, reproducible infrastructure provisioning, or a fresh end-to-end AWS deployment.

## 3. Implemented architecture and capabilities

The documented rc4 architecture has one FastAPI and static-UI container in a single k3s Pod, exposed through a private `ClusterIP` Service and operator-controlled SSH tunnel. Zeek runs on a separate EC2 sensor. A host collector transfers Zeek connection records to a restricted SSH receiver on the Control Plane; a host publisher creates a read-only snapshot and health files for the application. Collection and dashboard refresh are periodic, not continuous streaming. The Control Plane overlay uses a node-local image and a read-only `hostPath` mount.

The rc4 application includes connection, publisher, ingestion, and Telemetry Quality Gate assessments. Historical release evidence records the Quality Gate as deployed, while the repository CI result establishes source-level checks only. Wazuh integration and automated CloudWatch collection are not implemented. The application does not directly query AWS.

The committed M4 implementation at `4da1fef` adds a separate versioned offline
imported-alert contract, strict fixture normalization, abstract logical
generation/cursor and source-state models, and read-only list/detail/state
routes. The runtime provider has no configured imported source and returns 503
by default. There is no live Wazuh acquisition, filesystem publisher,
crash-durable cursor, or imported-alert UI. The scoped M4/M5 disposition
accepts this offline implementation and makes definitive source/API validation,
real completeness, durable publication/recovery and operational calibration
mandatory M5 gates. The UI remains a Technical Alpha requirement.

The committed M3.3 collector change fixes silent skips after active-log truncation/refill (BG-BUG-001), masked transport or checkpoint `FileNotFoundError` failures (BG-BUG-002), stale buffered continuity reads (BG-BUG-001a), and loss of prior continuity evidence across batches (BG-BUG-001b). Its active checkpoint retains a SHA-256 digest of up to 4096 bytes before the committed offset. It uses descriptor-based `os.pread`, checks the last persisted anchor and the full pending-batch digest before delivery and after ACK, then persists the checkpoint. See [architecture](architecture.md) and [decision record](decisions.md). No new deployment has been verified.

The recovered Zeek Data Exfiltration policy is locally testable with Zeek 9.0.1. Committed and published M3.4 source bounds adaptive host and destination profiles by a configurable 60-minute laboratory inactivity interval. Existing profiles renew activity only on a real completed-window callback with `flows > 0`. At `window_tick_complete` priority -10, network-time expiration runs after callbacks and before delayed confirmation. It discards pending samples, emits a structured expiration audit, preserves source-wide learning holds, and allows readmission with fresh history on a later callback. A nonpositive interval warns and disables expiration. These source and synthetic-test results do not establish live detection efficacy or deployment. See [architecture](architecture.md) and [verification](verification.md).

## 4. Validation status and evidence

| Check | Result | Evidence and scope |
| --- | --- | --- |
| GitHub Actions | BlueGuard CI run **#3**, successful in **36 seconds**. | Project-owner report for commit `caa8ce1`; the run was not queried during this offline update. |
| Regression suite | **54 passed, 1 warning**, in **0.54 seconds**. | Project-owner report of the CI result; not a fresh local test run. |
| Source integrity | **143 canonical Git checksums verified**. | Project-owner report of the CI manifest check for `caa8ce1` only; later documentation changes are outside that check. |
| QA container build | Successful. | Project-owner report of CI run #3. |
| Application container build | Successful. | Project-owner report of CI run #3; the image was not published by that workflow. |
| Kustomize | Rendering and configured baseline checks successful. | Project-owner report of CI run #3 for the control-plane lab overlay; no apply or deployment is implied. |

CI run #2 failed because tests were excluded from the Docker build context. The issue was resolved by creating `applications/blueguard-api/Dockerfile.test.dockerignore`, according to the project owner. The current workflow verifies the source manifest, runs the standard-library host suite on the Linux runner, runs the QA image in an isolated container, builds the application image, and checks the rendered Kustomize baseline. The project owner reports CI run `45812342775` succeeded on `906a865` in 30 seconds; detailed per-step test counts remain unverified. The later run `45845763503` succeeded on `a2fee23` with verified step conclusions, but its job logs returned HTTP 403. Zeek policy tests are local and are not integrated into CI.

Historical AWS release evidence is recorded in `README.md`, `docs/telemetry-quality.md`, `docs/verification.md`, and `evidence/2026-11-24/result.json`. The original rc4 container image and recovery archives are preserved outside Git, according to the recovery record and project-owner report; they are not reproducibility evidence for this checkout. All four AWS laboratory instances were confirmed stopped on **25 November 2026**, with no Traffic Mirroring sessions remaining at the time of inspection. This is historical evidence, not a current live-state assertion.

The repository documentation records run #3 separately from historical AWS release evidence. Its successful result applies to `caa8ce1`, based on the project-owner report, and must not be extended to later changes without a new validation record.

| Later record | Reported or observed fact | Provenance and limit |
| --- | --- | --- |
| CI run #4 | Reported successful in **31 seconds**. | Project-owner report; actual run and its commit, logs, and checks were not independently verified during M2. |
| Previous regression suite | Reported **54/54 passed**. | Project-owner report; not attributed to CI run #4 without a run record. No fresh tests ran during M2. |
| Local manifest verification | **145 checksums** reportedly verified locally. | Project-owner report; checker output was not inspected during M2. `MANIFEST.sha256` was neither checked nor regenerated in M2. |
| M2 local HEAD | `050823ef5dbe6880a164f9fc1cb429e4087fcba1`. | Historical local Git observation during M2; not the current local HEAD. |

The research repository was locally observed clean at `eb6d762c401fe26c7dd051a7f3a07fd39cbbd459` on `main` on 26 November 2026; it remains a separate reference, not a BlueGuard component. The actual CI run #4 and local manifest verification remain unverified during M2.

| M3.3 record | Result | Provenance and limit |
| --- | --- | --- |
| Previous CI run #5 | Successful; workflow 36 seconds, job 32 seconds. | Project-owner report for the earlier published baseline; logs and exact test output were not independently inspected. It predates the host-suite workflow change. |
| Existing indexed manifest | **150 canonical Git checksums verified**. | Fresh local `python3 scripts/source_manifest.py --check` in WSL on 26 November 2026, before M3.3 staging. |
| Host pipeline regression suite | **41/41 passed**, zero expected failures, in **0.405 seconds**. | Fresh local WSL Python 3.12.3 run from the repository root during M3.3f; synthetic fixtures, temporary files, mocked transport. An earlier M3.3e run passed in 0.383 seconds. |
| Independent collector review | **21/21 passed** on Linux Python 3.13.5; five additional boundary experiments passed. | Project-owner report of independent review; overlapping checks are not added to the 41-test count. |
| Workflow syntax | YAML parsing and Bash syntax passed locally; the new step passed independent synthetic success/failure/zero-test checks. | Local M3.3e inspection and project-owner report for the independent step checks; this was before the later CI run recorded below. |

| Later M3 record | Result | Provenance and limit |
| --- | --- | --- |
| M3.3 CI run `45812342775` | **Success**, 30-second workflow, on `906a865`. | Project-owner report; detailed CI host/application counts and step logs were not independently inspected during this offline task. It does not validate M3.4. |
| Committed manifest before M3.4 staging | **155/155 canonical Git checksums verified**. | Fresh local WSL `scripts/source_manifest.py --check` on 26 November 2026 at HEAD `906a865`; untracked tests and policy edits are outside that indexed baseline. |
| M3.4 committed manifest | **161/161 canonical Git checksums verified**. | Local WSL `scripts/source_manifest.py --check` after commit `a2fee23` on 26 November 2026; the same indexed count was verified again at the start of this readiness review. |
| M3.4 Zeek policy suite | **59/59 passed** on Zeek 9.0.1, Ubuntu 24.04.1 WSL2, Python 3.12.3, non-root. | Fresh local synthetic event and offline PCAP regression run on 26 November 2026; not a CI or live-sensor result. Both original BG-BUG-003 acceptance cases pass. |
| M3.4f host suite | **41/41 passed** on WSL Python 3.12.3. | Fresh local synthetic host-pipeline regression run on 26 November 2026; no live service validation. |
| M3.4 CI run #7, `45845763503` | **Success**, 27 seconds, on `a2fee23`. | Prior M3.4h GitHub public API inspection verified commit, push event, run and individual manifest, host, application, QA build, image build and Kustomize step conclusions. Job logs returned HTTP 403; CI test counts, failures, skips and expected failures are unverified. Zeek tests do not run in this workflow. |
| M4.2 starting indexed manifest | **161/161 canonical Git checksums verified** at `906f04c`. | Fresh local PowerShell SHA-256 computation over each indexed Git blob on 26 November 2026, compared with indexed `MANIFEST.sha256`. The official Python checker was unavailable in the Windows shell; WSL access was denied in the preceding M4.1 assessment. New unstaged M4.2 documentation is outside this indexed check. |
| M3 closeout CI run #8, `45850257323` | Reported success in **38 seconds** on the closeout baseline. | Project-owner report in the M4.1/M4.2 brief; no network query or detailed log inspection in this offline task. It does not validate the new M4.2 document. |
| M4.3 precondition manifest | **161/161 canonical Git checksums verified** at indexed HEAD `906f04c`. | Fresh official `python3 scripts/source_manifest.py --check` in existing WSL Python 3.12.3 on 26 November 2026, before M4.3 implementation. Unstaged M4.2/M4.3 files are outside this indexed check. |
| M4.3 focused offline regression | **29/29 passed**, zero failures, skips, or expected failures. | Fresh `python3 -m unittest discover -s tests -p test_imported_alerts.py -v` from `applications/blueguard-api/` in WSL Python 3.12.3 on 26 November 2026. Tests use independently authored synthetic fixtures, no live source or FastAPI registration. |
| M4.3 IPv6 portability review | **28/29** before and **29/29** after a temporary candidate fix on Python 3.13.5. | Project-owner report of independent review on 26 November 2026; the review did not modify the repository. At that M4.3 stage BG-BUG-004 was fixed in then-uncommitted source; a fresh Python 3.13.5 run on that source was pending. |
| M4.3 hardening focused regression | **33/33 passed**, zero failures, skips, or expected failures. | Fresh WSL Python 3.12.3 `python3 -m unittest discover -s tests -p test_imported_alerts.py -v` from `applications/blueguard-api/` on 26 November 2026, before proceeding to M4.4. Covers fixed mapped-IPv6 spelling, optional agent/data containers, and parser sequencing. |
| M4.4 combined focused regression | **49/49 passed**, zero failures, skips, or expected failures, in **3.211 seconds**. | Fresh WSL Python 3.12.3 `python3 -m unittest discover -s tests -p 'test_imported*.py' -q` from `applications/blueguard-api/` on 26 November 2026 after strict state validation. Covers the offline logical generation model, synthetic completeness, failure/pair preservation, actual 10,000-record and other limits, and state freshness. No live Wazuh or crash test. |
| M4.4a independent review | **49/49 passed** in **2.733 seconds** on Python 3.13.5; BG-BUG-004 portability verified. | Project-owner report of independent review of a temporary reconstruction, not a fresh local run or commit validation. Additional experiments raised M4-F11 through M4-F16; the first four included executable defect reproductions. |
| M4.4a red regressions | **21 tests: 3 failures, 2 errors** before source correction. | Fresh WSL Python 3.12.3 generation-suite run on 26 November 2026 after adding five focused tests. Reproduced reused generation ID, wrong-scope direct health state, success with rejected document, unhashable enum input, and raw iterator `OSError`. The first targeted invocation used an incorrect module path and collected no intended tests; the corrected discovery run is the attributable red evidence. |
| M4.4a final focused regression | **59/59 passed**, zero failures, skips, or expected failures, in **3.460 seconds**. | Fresh WSL Python 3.12.3 `python3 -B -m unittest discover -s tests -p 'test_imported*.py' -v` from `applications/blueguard-api/` on 26 November 2026. Covers M4-F11–F15 hardening, both iterator levels, abstract source-order/event-time separation, existing identity/fingerprint vectors and BG-BUG-004. No live source or crash test. |
| M4.4a QA environment inventory | No ready full-application runtime found. | Read-only inventory on 26 November 2026: no Windows `python`/`py`/`docker` command or repository `pyvenv.cfg`; WSL `/usr/bin/python3` 3.12.3 lacks pytest, FastAPI, Pydantic, HTTPX, pip and ensurepip; no WSL Docker command or standard-location venv. `Dockerfile.test` and pinned direct requirements were inspected. No image/container could be listed without a Docker client. No software installed. |
| M4.5 owner-prepared QA environment | Python 3.12.3; FastAPI 0.163.1, Uvicorn 0.54.0, Pydantic 2.14.4, Starlette 1.10.0, HTTPX 0.28.1, pytest 9.2.0. `pip check` clean; **113 passed, 85 subtests passed, 1 warning** in 5.11 seconds. | Project-owner report for a persistent Ubuntu WSL venv and evidence held outside the repository. No dependency installation occurred in this task; the owner-reported run is distinct from fresh local results below. |
| M4.5 pre-edit source gate | Indexed manifest **161/161**; QA `pip check` clean; **113 passed, 85 subtests passed, 1 warning** in 5.19 seconds. | Fresh official `scripts/source_manifest.py --check` in WSL and full `pytest -q -p no:cacheprovider tests` from `applications/blueguard-api/` with the owner-prepared QA Python, bytecode disabled and plugin autoload disabled, on 26 November 2026. The one warning is the existing Starlette/HTTPX deprecation. Index check excludes unstaged M4 work. |
| M4.5 M4-F14 red/green | New iterator TypeError/ValueError regression failed in two subcases before correction; imported domain suite **61/61 passed** after correction. | Fresh WSL QA interpreter runs on 26 November 2026. The red generation-suite run had 28 tests and two failing subtests; broad exception masking was then removed while structural input and expected transport failures retained bounded handling. |
| M4.5 focused API regression | **17/17 passed**, 1 existing warning, in 1.52 seconds. | Final fresh `pytest -q -p no:cacheprovider tests/test_imported_api.py` with the owner-prepared WSL QA Python on 26 November 2026, after stale-token precedence review. Tests inject isolated immutable imported publications through dependency overrides; no live source, storage, or server exposure. |
| M4.5 final full application regression | **132/132 passed**, **87 subtests passed**, **1 existing warning**, zero failures, skips, or expected failures, in 6.03 seconds. | Final fresh `pytest -q -p no:cacheprovider tests` from `applications/blueguard-api/` with bytecode and plugin autoload disabled in the owner-prepared WSL QA environment on 26 November 2026, after stale-token precedence review. Covers new routes plus unchanged rc4 behavior at source level. No container build or deployment. |
| M4.3 complete application regression | **Unavailable; no tests collected by the standard command.** | `python3 -m pytest -q` from `applications/blueguard-api/` failed immediately with `No module named pytest`; the same WSL interpreter also reported `No module named pydantic`. No dependencies were installed. Existing rc4 behavior is source-unchanged but was not runtime-regressed in this task. |

**Historical M4.4a QA proposal, not executed in that task:** The cached Ubuntu 24.04 package candidate was `python3.12-venv=3.12.3-1ubuntu0.17` from Ubuntu `noble-updates`/`noble-security` universe, with `python3-pip-whl=24.0+dfsg-1ubuntu1.3` and `python3-setuptools-whl=68.1.2-2ubuntu1.2` dependencies. That proposal used a temporary venv and a 500 MiB planning allowance; `/tmp` had 953 GiB available at inventory time. The owner subsequently prepared a persistent WSL QA venv outside the repository and reported the versions and results above. M4.5 used that existing environment without installing or changing dependencies. Direct requirements remain pinned but transitive versions and hashes are not locked.

### M4.6a local acceptance (30 November 2026)

At HEAD `906f04c` on `feat/m4-wazuh-alert-contract`, the index initially contained no M4 changes; the official checker verified the 161-entry committed manifest. The existing WSL QA venv reported `pip check` clean and pre-edit application QA **132 passed, 87 subtests passed, 1 warning** in 5.83 seconds. Four new malformed-query cases each returned HTTP 200 before source correction (4 failures, 18 deselected); after strict raw ASGI query decoding, the focused API suite passed **26/26** in 1.48 seconds. BG-BUG-006 names the permissive query-decoding defect; no prior use of that identifier was found. The fix enforces an 8192-byte raw query ceiling, strict percent/ASCII/UTF-8 parsing, seven-field maximum and safe 422 responses. It preserves no-publication error precedence. M4-F17 and M4-F19 are addressed within offline tests.

The final application suite passed **141/141**, **87 subtests**, one existing Starlette/HTTPX warning, zero failures/skips/expected failures, in **5.78 seconds** with the existing WSL Python 3.12.3 QA interpreter. The host pipeline suite passed **41/41** in **0.478 seconds**; the Zeek 9.0.1 non-root offline policy suite passed **59/59** in **40.840 seconds**, with 46 policy assertions. Both unittest suites had no failures, errors, skips or expected failures. All tests used synthetic/offline fixtures; no network, live Wazuh, container build, publication, or deployment was exercised. The earlier independent reconstruction on Python 3.13.5, FastAPI 0.128.2, Pydantic 2.13.5, Starlette 0.50.0, HTTPX 0.28.1 and pytest 9.0.2 passed **77 selected tests**, with one test deselected and **87 subtests** in 3.61 seconds; its archive omitted legacy modules and is not full rc4 regression evidence.

M4-F18 is a documented unsigned-token limitation: clients can reconstruct tokens for other valid filters, limits, and eligible boundaries within the current generation. Server constraints on source, current generation UUID and digest, eligibility, page size, span, and decoding remain enforced. The new regression records permitted reconstruction and rejected server-limit violations. The default provider still returns no configured source, and the private API remains unauthenticated. Live integration must review access-log handling of query values and tokens. M4-F14 and BG-BUG-004/005 remain covered by earlier source and regression evidence. At this **local pre-commit acceptance** stage, no CI run for the M4 source existed yet; subsequent publication and CI #9 are recorded below.

### M4 implementation publication, approval and formal closure (30 November 2026)

Owner-provided PowerShell Git output reports publication and local/remote SHA
equality at `4da1fef`. The official Python checker reportedly verified 176/176
canonical indexed checksums locally. A subsequent read-only Codex PowerShell
check independently matched all 176 indexed Git blob SHA-256 values and path
order. Owner-provided BlueGuard CI #9 logs, run `46447790163`, report exact
checkout SHA, a successful 34-second workflow, 176/176 manifest checks, 41/41
host tests in 0.102 seconds, 141 application tests and 87 subtests in 6.44
seconds with one existing Starlette/HTTPX warning, successful QA/application
image builds and Kustomize checks. A subsequent read-only GitHub Actions API
check verified that #9 was a successful push run on this branch at `4da1fef` and
that the manifest, host suite, isolated regression, both image-build and
Kustomize steps concluded successfully. The public job-log request returned
HTTP 403, so exact test counts and warning text remain owner-reported. The
59/59 Zeek result is separate local offline evidence and absent from CI.

Robin William Orbitello, Developer, confirmed approval authority and approved
M4-D01 through M4-D06, individual scoped P-01 through P-06 dispositions, and
offline technical/focused security acceptance of `4da1fef` on 30 November
2026 in the M4.6c.3 task conversation. The project owner had previously
reported an M4.1 assessment and independent M4.2 design/security review on
26 November; the repository did not establish an
attributable focused pre-implementation review, so that same authority
approved a one-time timing exception for this exact offline baseline; the
later M4.6c.1 review is not represented as retroactive compliance. Details,
limits and residual risks are in [decisions](decisions.md). P-07 through P-09
remain open. The owner subsequently confirmed formal M4 closure on 30 November
2026; this approval does not establish M5 readiness or extend the one-time M4
security-review timing exception.

CI #10 (`46458818139`) was independently verified through the read-only GitHub
Actions API as a completed successful push run on this branch at the M4
documentation closeout SHA `174e34505c609f20dfe57eae25bd81ab14421c5a`.
The public job record shows successful source-manifest, host-suite, isolated
application-regression, QA/application image-build and control-plane Kustomize
steps. Detailed job logs returned HTTP 403. The reported 176/176 manifest
checks, 41/41 host tests, 141 application tests with 87 subtests and existing
Starlette/HTTPX warning are owner-provided counts, not independently verified
from #10 logs. Neither CI run validates live Wazuh acquisition, AWS deployment
or crash recovery. CI #10 and its indexed source manifest apply to `174e345`;
later documentation revisions require their own manifest and attributable
validation. Related closure-status corrections cover the root/application
READMEs, changelog, verification guidance, limitations and product contracts.

### M5.1 architecture status (30 November 2026)

M5.1 is open. The owner conditionally accepted the F1/F2 design direction:
a versioned exclusive indexed-time checkpoint, separate historical
reconciliation, one committed revision, and distinct live v2 list/state,
read-view digest and tokens while preserving M4 offline v1. The v0.8 amendment
proposes a v2 detail route and live v1 detail incompatibility response,
an authoritative preflight/PIT/postflight scope guard, and finite
`BG-WAZUH-2.19.4-LAB-P1` test ceilings. These later choices are design
proposals pending owner disposition, not implemented or experimentally
validated contracts. F4 exact-leaf enumeration and F7 separate live state
dimensions are acceptable design directions, subject to target and security
validation. No final acquisition contract has been published in Git.

Before source admission, prove target-version index/cluster-state continuity,
PIT scope and authorized visibility (including DLS/FLS exclusions), schema and
native-ID lifecycle, exact-leaf behavior, resource enforcement, sustainable
replay/revisit and storage/retention headroom, and dedicated least-privilege
access. M5 must implement durable publication/recovery and pass N-08 process
and host crash tests before live integration; no acknowledged event may
silently disappear. M4-D05 prohibits automatic identity fallback. The M4
security-review timing exception does not apply to M5. No M5.2/M5.3 work or
live provider activation is authorized by this design review. This paragraph
records the 30 November candidate, superseded for the assured Alpha path by
the 2 December direction below.

### M5.1 Source Connector rebaseline (2 December 2026)

Owner-approved SC-D01–SC-D10 in [decisions](decisions.md) prioritize an
independent Source Connector for the candidate assured Alpha path. Initial
scope is one named Wazuh Manager and forward-only acquisition from an explicit
activation boundary, preserving Wazuh alert generation and Filebeat. The
prior indexed-time/PIT/Indexer M5.1 architecture is a **superseded candidate
for that assured path**, not deleted evidence; Indexer may later support
observation-only integration. M4's offline `wazuh_indexer` contract, canonical
identity algorithm and regression suite remain intact. There is no admitted
stream source type, implemented connector, checkpoint, central commit or live
feed. Python, SQLite, systemd, HTTPS and `wazuh_manager_alert_stream` remain
candidates pending detailed review.

The proposed stream design requires a recoverable atomic local commit binding
verified physical-record provenance, immutable record-to-ID assignment, record
integrity evidence, a durable pending spool entry and acquisition checkpoint
before that checkpoint advances. Rereading or retrying delivery of the same
proven emission retains its ID, while a new emission with identical content
receives a new ID.
Incident identity and logical event equivalence are separate. No path, inode,
offset, timestamp or content hash independently proves durable segment
identity. A temporarily incomplete trailing record, complete invalid data,
uncertain continuity and an established gap need distinct states. A new
versioned stream checkpoint must not reinterpret M4's implemented abstract
source-order cursor or the previous M5.1 candidate indexed event-time checkpoint.
Track local acquisition, acknowledged delivery and published revision
separately. Idempotent delivery must deduplicate identical record rereads and
detect semantic identity conflicts; bounded replay starts from persisted
state. Acknowledgment requires a durable, recoverable central commit; pending
entries remain until the corresponding acknowledgment is verified and
recoverably recorded. Authorization/transport failure, missing data and stale
publication remain distinct; retention/capacity exhaustion is operator-visible.
The exact transaction and protocol remain open. After restore or rollback,
central evidence cannot prove completeness of unacknowledged local-only
records. Unproved identity or continuity fails closed. M4-D05 and N-08 remain
mandatory, including process and host crash recovery before live integration.

The following experimental observations were **reported by the owner for the
M5.1 assessment**; their artifacts and logs were not introduced into this
checkout or independently rerun during the documentation rebaseline. They
describe their stated scopes, not Source Connector admission.

| Evidence ID | Owner-reported observation | Boundary |
| --- | --- | --- |
| EV-01A–D | Preliminary Indexer metadata, epoch and PIT observations; EV-01D reconciled exact PIT-visible counts for 134 documents across two indices with successful cleanup. It did not enumerate all individual physical documents. | Indexer probe only; no manager-stream continuity or complete authorized-source proof. |
| EV-01E / EV-02 offline model | 46 synthetic tests passed. | Model behavior only, not live source or durability evidence. |
| EV-02 live | 198/198 physical documents enumerated, one index split and one temporal split, with successful cleanup. | Scoped Indexer experiment; no stream continuity or source admission. |
| EV-03A | Existing M4 normalization contract assessed. | Contract assessment, not live schema admission. |
| EV-03B R2 | 48 offline tests passed; 198/198 projected live documents accepted without warnings, rejections or identity conflicts; indexed ID and timestamp consistency observed. | Optional network fields were not populated in this run; no proof of their mapping or stream identity. |
| EV-03C | Upstream Wazuh v4.14.4 commit `5933ec9ebee76fb2546e5f7fc9f3a27d0aeca605` assessed; native ID admission withheld. | Source assessment only; no approved native-ID lifecycle. |
| EV-03E | Architecture alternatives assessed. | Design comparison, not implementation or operational validation. |

None of these reports establishes stream continuity, operational source
admission, least privilege, full resource enforcement or N-08. M5.1 requires
focused feasibility evidence for actual manager stream schema, rotation,
segment continuity, retention and least-privilege readability. M5.2/M5.3
design approval, offline implementation, verification, operational admission
and separately authorized live integration are later distinct gates. M5.1
feasibility alone proves neither implemented durability nor admission. M5.1 remains open; the
eight-phase M5 sequence is in [product roadmap](product/PRODUCT_ROADMAP.md).

### WP-1A.1 early offline local foundation (2 December 2026)

The project owner authorized only WP-1A.1 at that earlier stage after reporting independent review of
the retained revised architecture candidate. The then-local source under
`infrastructure/blueguard-pipeline/source-connector/` implements a synthetic
SQLite schema, private Linux directory-inode owner lock, T0a intent and T0b
completion/initial checkpoint, startup integrity checks and a declared-restore
block. Focused review remediation on 2 December separated one-time creation
from existing-store open, added replacement guards and recursive triggers,
required the exact first eligible synthetic C on recovery, and bound epoch to
initial segment through composite foreign keys. The assignment table also has
cross-epoch source-ID and physical-position constraints. No assignment,
pending payload or acquisition checkpoint advancement is written by the public
API; those belong to WP-1A.2 T1. The source type is internal synthetic fixture
scope, not `wazuh_manager_alert_stream` registration.

Fresh offline WSL Python 3.12.3 focused tests on native Linux temporary
storage passed 13/13 on 2 December 2026, including harness-owned process
termination before and after T0a/T0b commit and competing-owner refusal. The
full host suite passed 54/54, and the unchanged M4 identity/generation suites
passed 61/61 in the same WSL environment. These are process-level synthetic
results only, not host-power-loss, source continuity, transport, central
commit or N-08 validation. The owner-reported CI #12 result predates these
then-uncommitted changes. M5.1, M5.2 and M5.3 remain open; that WP-1A.1 slice
did not authorize WP-1A.2, live access or deployment. The owner later reported
WP-1A.1 closure and CI #13 on committed baseline `0b9b133`.

After independent reviewer findings WP1A1-F01 through F04, fresh local WSL
Python 3.12.3 remediation tests on 2 December 2026 passed **20/20** focused
and **61/61** full host tests on native Linux temporary storage. The unchanged
M4 identity and generation suites passed **33/33** and **28/28**, respectively.
An initial broad `test_imported_*.py` collection failed because it also loaded
the pytest-only API test and the system Python lacks pytest; the two requested
M4 modules were subsequently run explicitly and passed. These uncommitted
source-level results do not replace the earlier 13/54 counts or CI #12 and do
not establish host-crash durability, adversarial tamper resistance or N-08.

### WP-1A.2 offline synthetic atomic acquisition (2 December 2026)

The owner authorized local WP-1A.2 implementation on clean branch
`feat/m4-wazuh-alert-contract` at `0b9b133f72dc02304cacd3b384c660ce8a1d2e1e`.
The owner reports CI #13 SUCCESS on that baseline; this task did not query
the run and CI #13 does not cover the new unstaged changes. Schema version 2
explicitly refuses version 1 without automatic migration. The existing
Linux directory owner and verified SQLite DELETE/EXTRA connection now commit
one synthetic physical-record assignment, raw/canonical archive, pending
membership and append-only acquisition coverage row in one T1 transaction.
The immutable T0b checkpoint anchors sequence zero; the coverage ledger
defines current contiguous byte and sequence. Equivalent physical replay
returns the original ID. Every acquired record stays pending; there is no
central ingestion, receipt, retirement or publisher. Only the internal
synthetic fixture type and synthetic-v1 profile are accepted.

Fresh WSL Python 3.12.3 tests on native Linux temporary SQLite storage passed
29/29 focused connector tests (20 prior plus 9 new), 70/70 full host tests,
and the unchanged M4 identity and generation suites passed 33/33 and 28/28.
An initial focused run failed two old version assertions before correction;
an initial M4 root-directory invocation failed import resolution before the
application-directory rerun passed. These tests cover harness-owned process
termination around T1 and rollback between writes, not host-power-loss
durability or N-08. Logical admission caps are 10,000 records and 10 MiB raw
plus canonical archive bytes, with 64 KiB per raw record/payload and 1 MiB
per synthetic segment witness. They do not reserve disk/journal space or
establish production retention. Independent review, M5.1/M5.2/M5.3, source
admission and live integration remain open. No staging, commit or deployment
is authorized by this slice.

Focused WP-1A.2 security review remediation on 2 December 2026 addresses
reviewer findings WP1A2-F01 through F03 in the same unstaged schema-v2 slice.
Synthetic construction and activation now enforce the 1 MiB segment and
10,000-complete-range limits; startup refuses oversized persisted byte counts
or range metadata (200,000 JSON characters) without repair. The range-JSON
limit is a synthetic bound covering 10,000 records in a 1 MiB segment, not a
Manager-source policy. Startup parses each witness once, streams assignment
validation without repeating its JSON in every row, and rejects archived raw
records with embedded LF. T1 retains transaction-local counts, byte-capacity,
tail coverage, replay and continuity checks without a complete assignment
audit on every acquire. Fresh local WSL Python 3.12.3 runs after remediation
passed **32/32** focused connector tests, **73/73** full host tests, and
unchanged M4 suites **33/33** and **28/28** on native Linux temporary storage.
`git diff --check` passed. The independent reviewer had reported 29/29 focused
tests on the preceding unstaged version using Linux Python 3.13.5; its archive
and measurements are reviewer-provided evidence, not fresh local results.
No maximum-capacity RSS or throughput measurement, host-crash validation,
source admission or N-08 proof follows from these tests. M5.1–M5.3 remain open.

### WP-2A offline synthetic central ingestion (2 December 2026)

The owner explicitly approved a dependency-gate exception limited to WP-2A
before full M5.2/M5.3 closure. Fresh local inspection found a clean
57ac755 checkout before edits. The retained revised Source Connector
candidate was found in the prior temporary location and matched the
owner-specified SHA-256
0e4d89d07c23a73e9407e057e0e641f098e182f39820cc1f41b450893257c681.
Its broader WP-2 design remains candidate material; the owner-approved
WP-2A decisions control this narrower implementation.

The isolated host-side central-ingestion module uses a separate SQLite
schema v1 with explicit initialization, private single-owner directory,
DELETE/EXTRA connection, a strict synthetic envelope v1, receiver-owned
principal-to-namespace binding and authorization history, and one T2
transaction for exact canonical payload, immutable envelope and receipt,
segment evidence and per-namespace commit sequence. Equivalent authorized
retry returns exact persisted receipt bytes. A test-only adapter derives an
envelope from committed WP-1A.2 rows without changing T1 pending membership.
Out-of-order source coverage is accepted without a completeness claim.
Default logical caps are 10,000 records and 33,554,432 bytes including
conservative metadata reserves. Startup audits committed evidence and
refuses missing/inconsistent rows; declared restore durably blocks reopening,
ingestion and replay. No production delivery worker, T3/T4, real
authentication/transport, Manager reader, publisher, operational restore
or deployment is implemented.

Fresh local WSL Python 3.12.3 runs on native Linux temporary SQLite storage
passed 13/13 focused WP-2A tests, 32/32 unchanged WP-1A focused tests,
86/86 full host tests, and 61/61 unchanged M4 identity/generation tests.
The first WP-2A focused run exposed a mistaken test payload that equaled
the committed payload; the fixture was corrected and the expanded suite
passed. The child-process tests cover termination before commit and after
commit/before response, not host power loss. CI #14 is owner-supplied
baseline information for 57ac755; it does not cover these unstaged edits.
No new manifest, CI, image, live source or deployment verification was run.
At that stage independent review remained pending. M5.1–M5.3, source admission and N-08
remain open.

Independent WP-2A review of a 13-file archive (owner-provided SHA-256
`3fc4d8b33ac3824ab1185c39bc3c0015aa5580bc067ca960a7bcf7d79de68a48`)
reported 13/13 WP-2A and 32/32 WP-1A tests on Linux Python 3.13.5 and
reproduced WP2A-F01 through F04. Local unstaged remediation on 2 December
2026 reserves revocation history and charged logical bytes for each enabled
principal; makes repeat revocation idempotent; enforces necessary synthetic
source-coordinate and single-initial-epoch invariants; checks exact receipt
numeric types; and preflights capacity before decoding persisted evidence.
Schema v1 remains unchanged. Fresh WSL Python focused runs passed **22/22**
central and **32/32** unchanged WP-1A tests; the full host suite passed
**95/95**, and unchanged M4 identity/generation passed **61/61**. The first
13-test post-edit run failed an old error-code expectation after earlier
coordinate rejection; it was corrected before the successful expanded run.
These are local synthetic results. External focused review of the replacement
candidate, physical ENOSPC, host-crash durability, source provenance and N-08
remain open. CI #14 applies only to baseline `57ac755`.

On 3 December 2026, the owner reported independent integrity verification of
`BlueGuard-WP-2A-review-remediation-20261202-57ac755.zip`. The reviewer
reproduced F02: non-adjacent ordinals could leave too few bytes for omitted
records; and F04: SQLite failures at connection and `BEGIN IMMEDIATE` could
escape unclassified. F01 and F03 passed focused independent checks. The
unstaged final candidate checks minimum byte space between non-adjacent
ordinals in both admission and startup audit, classifies supported SQLite
connection/transaction-start/commit storage failures, and preserves the
original error if rollback cleanup fails. Committed T1 permits one initial
activation with any positive epoch, so no epoch-1 restriction was added.
Schema v1 and the offline synthetic scope remain unchanged. The local focused
central run passed **26/26** on WSL Python with native Linux temporary SQLite
storage. The unchanged WP-1A focused suite passed **32/32**, the full host
suite **99/99**, and unchanged M4 imported-alert/generation suite **61/61**.
`git diff --check` passed. These are local synthetic results from the
pre-acceptance candidate, distinct from the final independent review below.

On 3 December 2026, the owner approved scoped WP-2A technical acceptance
based on the independent final-remediation review. The approved archive is
`review/BlueGuard-WP-2A-final-remediation-20261203-57ac755.zip`, SHA-256
`62f592bd8133dfb9a1c6494da9ffb9acb9a7654439a736aa21de00fe028ac611`.
Fresh local inspection confirmed that digest, all 13 reviewed candidate file
hashes, the three unchanged committed review dependencies, and the review
artifact against the archive manifest at baseline `57ac755de6d10583f590c259c4792380962b74e8`;
the index was empty. The owner-supplied independent verdict is **GO - scoped
acceptance**: F01-F04 PASS, central **26/26**, WP-1A **32/32**, total focused
**58/58**, plus **22,242** additional coordinate checks passed. The separate
SF-03B-R2 independent offline review reported **95/95**; its experiment and
review files are outside this WP-2A consolidation.

Fresh local WSL Python regression on the accepted candidate passed central
**26/26**, WP-1A **32/32**, full host pipeline **99/99**, and unchanged M4
imported-alert/generation **61/61**. `git diff --check` passed. Local source
manifest regeneration and Git consolidation belong to this closeout; CI awaits
publication. These checks cover only offline synthetic T2 behavior with
schema v1 unchanged. They do not prove real authentication or transport,
operational source admission, host-crash durability, publication, N-08, or M5
closure. The early WP-2A exception does not authorize WP-2B or WP-2C.

## 5. Security posture

Documented controls include source-bound Ed25519 SSH ingestion, a pinned server host key, a forced receiver command, separation of the private ingestion store from the published read-only snapshot, and a container configured for non-root execution with a read-only root filesystem, dropped capabilities, no privilege escalation, `RuntimeDefault` seccomp, disabled service-account token automount, and a read-only telemetry mount. The CI workflow grants read-only repository permissions and does not persist checkout credentials.

The API has no end-user authentication or authorization and must remain private. `ClusterIP` does not itself provide pod-level network isolation; no NetworkPolicies were present in the namespace at the rc4 review. The deployment depends on one Pod, node-local images, and host-local data. These controls and gaps are documented laboratory observations, not a fresh security assessment or production assurance. See `docs/security.md` and `docs/architecture.md` for the trust boundaries.

## 6. Known limitations and technical debt

- The `StarletteDeprecationWarning` concerning `httpx` and `TestClient` remains open technical debt; it did not fail the reported 54-test run.
- The recovered host pipeline has 41 local synthetic regression tests. The Zeek policy has 59 local offline tests; they are not in CI and do not establish live detection efficacy. Live service and full-path validation remain pending.
- Adaptive profile performance and memory use at the default host/destination capacity limits are unmeasured. The 60-minute inactivity interval is a laboratory setting; incomplete capture or missing finalized connections can make observed activity differ from actual traffic.
- Collector continuity evidence is bounded to 4096 bytes before the last persisted offset; concurrent rewrites outside the checked ranges or between checks can escape detection. Replay can produce duplicates and encounter the receiver's 10 MiB/10,000-record capacity ceiling. Rollback to the older collector requires operator-reviewed checkpoint handling.
- Reproducible provisioning, bit-for-bit image reproducibility, and fresh end-to-end AWS validation remain pending.
- The image base digest and transitive dependencies are not yet pinned for reproducible builds, according to `docs/source-availability.md` and `docs/limitations.md`.
- Ingestion capacity and retention are bounded; there is no high-availability data layer. Incomplete mirroring and Zeek gaps have been observed historically, so complete capture is not guaranteed.
- The current application lacks customer identity, authorization, tenant isolation, and validated detection or Wazuh ingestion. Automated CloudWatch collection is still planned work.
- The committed M4 reference model provides logical in-memory generation/cursor atomicity only. Read-only HTTP routes have no configured imported source by default. There is still no durable publisher, process/host crash recovery, live Wazuh query-completeness proof, calibrated retention/replay horizon, imported-alert UI or live API data path. The full rc4 application regression passed locally and in owner-reported CI #9 at `4da1fef`.
- M4.4a keeps a 10 MiB serialized-generation cap but materializes JSON before measuring it; process RSS amplification is unmeasured. The source-order field and real completeness proof remain M5 work. The M4.5 unsigned page token is navigation data, not an authorization control; the private unauthenticated lab posture remains mandatory.

- WP-1A.2 provides only offline synthetic T0/T1 local state. It has no central delivery, receipt, publisher or admitted Manager source. Declared restore blocks reopening; undetectable rollback of all local evidence, same-owner or privileged database/schema tampering, host-crash durability and filesystem-capacity qualification remain unresolved. Version 1 stores require a separately reviewed migration.

- WP-2A provides only offline synthetic central T2 persistence and receipt
  replay. No production transport or local T3/T4 acknowledgment/retirement
  exists. The logical cap is not a disk/journal quota; host-crash durability,
  peak resource use, real authentication, central restore reconciliation,
  full rollback detection and Manager-source admission remain unresolved.

## 7. Current development phase

The existing rc4 deployment remains a **Laboratory Baseline**, version `v0.5.0-rc4`; the M4 source has no verified deployment. M2 product definition is complete per the project owner. M3.1 source/CI evidence, M3.2 local environment, M3.3 host reliability and M3.4 Zeek policy verification are technically complete within their documented scopes. The final M3 assessment was **CONDITIONAL GO for offline M4 development only**; its documentation parent is `906f04c`. The M4 offline implementation at `4da1fef` and formal M4 closure were approved by the owner on 30 November 2026. GitHub Actions run and step conclusions were independently verified for #9 at `4da1fef` and #10 at documentation HEAD `174e345`; exact test counts remain owner-reported because job logs returned HTTP 403. P-01/P-02 and the initial offline portions of P-04/P-05/P-06 have scoped approval; P-03's Indexer interface remains a historical candidate, while SC-D01–SC-D10 prioritize a Source Connector candidate pending M5.1 feasibility and later operational admission. P-07–P-09 remain open. M5.1 is an open feasibility and architecture-direction gate. There is no filesystem publisher, live collector, live crash-durable cursor or live Wazuh path. The separately approved offline WP-1A.1, WP-1A.2 and WP-2A slices and the F-02 read-only UI are source-level implementations; further M5 implementation and live integration are not authorized. Zeek CI and default-limit detector measurements are due no later than M6 Detection Pack acceptance. The next maturity levels are **Technical Alpha**, **Product MVP**, and **Commercial Release**; none is implemented or approved for release.

F-02 adds a reviewed local imported-alert UI after the baseline summary in
section 7. Its independent offline review and owner browser acceptance are
reported above. It does not change the laboratory deployment or close the
integrated Technical Alpha gate, M5.1–M5.3 or N-08.

## 8. Next proposed milestones

The consistently numbered product roadmap is in `docs/product/PRODUCT_ROADMAP.md`: M0 Consolidated Baseline, M1 Technical Asset Assessment, M2 Product Definition, M3 Baseline Verification, M4 Wazuh Alert Contract, M5 Wazuh Integration, M6 First Detection Pack, M7 Assurance Evolution, M8 Secure Product MVP, and M9 Private Beta. The approved scope amendment keeps M4 offline and transfers definitive source selection, real completeness, operational bounds, durable publication/checkpoint persistence and crash recovery to mandatory M5 acceptance. The 2 December direction prioritizes Source Connector feasibility and separate M5.2/M5.3 review. N-08 requires process and host crash-recovery validation before live integration. The imported-alert UI is still required for Technical Alpha and before dependent M6/M7 experience claims. M5 must additionally review access/network controls, credential and log handling, physical-record identity, and boundary-load memory before real-source integration; automatic identity fallback is prohibited. Reproducible provisioning, dependency pinning, a controlled fresh AWS trace, and the `httpx`/`TestClient` warning remain open work. Later documentation revisions require their own manifest and attributable validation; M4 closure authorizes no live operation.

## 9. Open architectural and product decisions

- Validate the proposed product outcomes and approve a specific Technical Alpha and Product MVP scope; management approval to proceed is reported, not a release decision.
- Assess the one-Manager Source Connector's feasibility and design, including Manager version, read scope, provenance, assignment, checkpoint, replay and retention. Decide operational admission only after approved design, offline implementation and N-08 verification; authorize any live integration separately. Treat Indexer observation and Server API health as separate possible later decisions.
- Resolve licensing, code ownership, and third-party provenance before reference-code import or commercial distribution.
- Define identity, authorization, tenant isolation, auditing, and network segmentation requirements before any public application access.
- Decide how to replace node-local images and `hostPath` storage, including retention, recovery objectives, and high availability.
- Define the proposed separate read-only AWS collector, its data contract, IAM boundary, and missing-data/error states before implementation.
- Decide what telemetry quality or detection claims can be supported by controlled evidence, given observed mirror loss and snapshot-based assessments.

Significant architectural decisions should record the selected approach, alternatives, and tradeoffs in `docs/decisions.md` or a linked decision record.

## 10. State maintenance rules

- Read this file at task start. Update it when an approved change alters the source baseline, CI evidence, implementation, security posture, limitations, development phase, or pending work.
- Attach dates, commit or run identifiers, and evidence locations when available. Label project-owner reports, repository evidence, historical observations, fresh verification, and proposals distinctly; do not silently promote one category into another.
- Keep historical AWS shutdown and deployment observations dated. Recheck live resources only in a separately authorized operation; never infer present status from this file.
- Keep standing agent rules in `AGENTS.md` and changing technical status here. Reconcile affected `README.md` and `docs/` pages when authorized, without inventing implementation or validation results.
- Do not store secrets, raw captures, personal configuration, or external backup material in this document.
