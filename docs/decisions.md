# Architecture decisions

## NTC-03B4 MEM-03B controlled-lifetime evidence (18 December 2026)

**Status:** experimental single-target observation; no production architecture
decision. The [sanitized validation record](ntc-03b4-mem03b-validation.md)
documents an R2 creation failure, an R2.1 parser failure and one R2.2 Ubuntu
success. R2.2 supports the possibility of reading an empty delegated leaf's
accounting after child exit in one stored run. The observed 311296-byte memory
peak and 626-microsecond CPU usage charge the launcher, helper and true
together; the 230 ms reported event interval is not collector execution time
or a hard deadline. The shared-controller snapshots match at the recorded
observation points. No overhead subtraction is justified.

Keep the separately controlled workload leaf as a calibration candidate with
the supervisor outside it. Require repeated, independently timed trials and
raw cgroup-state capture, including failures and cleanup, before deciding on
a native executor. The operator reports no residual units or cgroups, while
the transferred manager record supports only a bounded unit-absence query.
The original probes and evidence remain outside Git. `native.sh` stays
disabled; Gate D, Gate E, direct RHEL qualification, M5 and integrated M7
remain open.

## NTC-03B4 R2 targeted parser and outcome remediation (15 December 2026)

**Status:** local offline review candidate. The owner reports an independent
R1 re-review of the archive with 21/21 internal manifest checks and 18/18
focused tests; the reviewer found three additional edge cases, F07–F09.
Accept any nonzero 128-bit lowercase hexadecimal invocation token, including
leading zero. Bound JSON integer conversion before Python's global decimal
limit can raise an uncaught error. For the current synthetic single-main-process
model, pair signal results with `ExecMainCode=2`, core-dump results with
`ExecMainCode=3`, and require Linux signal numbers 1–64 for both; preserve
distinct timeout and other failure results. These are consistency checks on
mock evidence, not authentication or a general systemd lifecycle model. The
fixture-only architecture and R1 security boundaries remain unchanged.

## NTC-03B4 R1 offline accounting remediation (15 December 2026)

**Status:** local review candidate following the owner-reported independent
F01–F06 review of the first fixture-only implementation. Preserve the separate
laboratory module and absent native backend. Split synthetic running identity
from retained final accounting: require an exact dedicated running cgroup and
the same synthetic invocation token in both phases, while permitting an empty
final `ControlGroup` only with a consistent terminal unit state. The original
Ubuntu and Rocky sleep probes reported empty final groups and retained CPU,
memory and timestamps; the fixtures' running cgroup, PID and invocation tokens
are modeling assumptions, not newly observed probe evidence.

Use a bounded regular-file reader for fixtures, manifest and artifacts, with
pre-read type/size checks and cap-plus-one detection. Validate exact metadata
types and lifecycle relationships. The CI path filter and native test-module
gate now cover this module. This strengthens offline evidence consistency but
does not authenticate execution, prove process-tree containment, enforce a
real deadline, or qualify NTC-01 performance. The alternative of assuming a
nonempty final group was rejected because it discarded both reported final
accounting sets. See the [R1 contract](../tools/ntc03b4/README.md).

## NTC-03B4 offline measurement architecture (15 December 2026)

**Status:** local offline implementation candidate at `7a737daca8bb8ac58446ce82003ee146ac39774a`.
Use a separate fixture-only laboratory harness and strict central validator.
For a future separately authorized pilot, the primary measurement candidate is
a transient non-root systemd user service with a dedicated cgroup v2 while the
supervisor remains outside that cgroup. The Ubuntu and Rocky capability probes
were operator-reported synthetic sleep runs, not NTC-01 benchmarks. No native
backend is enabled by this implementation.

The choice retains raw cgroup CPU nanoseconds, charged memory bytes and
monotonic main-process timestamps. Missing accounting stays unavailable.
Charged memory cannot replace the NTC-03A aggregate process-tree RSS proposal
without owner-approved metric and threshold revision. An alternative external
`time` wrapper may report a child's maximum RSS instead of concurrent tree
memory; process polling can miss short-lived children and add observer cost.
The cgroup candidate improves attribution but depends on per-distribution
systemd behavior, user-manager policy, accounting availability and cleanup
verification. See the [offline harness contract](../tools/ntc03b4/README.md).

## Native Endpoint Telemetry execution, transport and deployment direction (11 December 2026)

**Status:** owner-approved architecture and product direction for documentation
consolidation at `8e8251f9dda14215372d514953de9b16149b1cfa`. This records design
choices, not implemented services, Wazuh 4.14.4 compatibility, an admitted
source or permission for endpoint deployment. The existing [NTC-01/v1
schema](../blue-team/native-endpoint/schema-v1.md) and [NTC-02/v1 evaluation
contract](../blue-team/native-endpoint/ntc-02-contract.md) remain unchanged.

**Collection and execution.** Keep the one-shot POSIX Shell NTC-01 collector
independent of Wazuh and its Command Module. It reads native Linux kernel
interfaces. The operator-reported NTC-03B2 pilot recorded successful
execution by an ordinary UID 1000 account with zero effective capabilities;
it did not test a dedicated service account or systemd unit. Future
deployment will run collection as a dedicated non-root service account.
Ordinary collection must require no
additional endpoint language runtime such as Python, Node.js or Java; zero
additional collection packages remain the initial target. A future systemd
service and timer will own periodic invocation, isolation, least privilege,
resource limits, timeouts, operational logging and controlled start, stop and
upgrades. A timer does not make collection a
continuous stream, and a service timeout cannot guarantee interruption of
uninterruptible kernel I/O. Specific systemd hardening directives and their
interaction with sysfs, procfs, local writes and security policy require
separate Ubuntu Server, RHEL and Rocky Linux validation before adoption.

**Local evidence and transport.** Prefer structured newline-delimited JSON
for local observations without changing the collector's one-object
NTC-01/v1 output. A later wrapper or service design must define private file
ownership and permissions, bounded retention, rotation, atomic or recoverable
record writes, handling of partial writes, and explicit behavior on disk
exhaustion. This bounded local logging belongs with the proposed NTC-04
systemd execution work. No logging or forwarding implementation is selected
here. On Wazuh-enabled endpoints, prefer the existing Wazuh Agent
Logcollector to read the local evidence over a proprietary BlueGuard sender.
Collection must continue to have a separate lifecycle and failure boundary from the
agent. Other transport adapters remain possible. Wazuh remote command
execution and Active Response are not the default execution or deployment
mechanisms. The endpoint log, agent transport, Manager processing and
BlueGuard central acquisition are distinct trust boundaries.

**Central acquisition is unresolved.** A raw record read by Logcollector is
not proof that Wazuh decoded its JSON, generated an alert, archived it,
indexed it, or made it available to BlueGuard. In particular, do not assume
that every collected NTC event appears in `alerts.json` or enable global
`logall_json` as an automatic remedy. Before selecting a central route,
qualify Wazuh 4.14.4 JSON decoder behavior for NTC-01's array of interface
objects; exact original evidence and uint64 decimal-string preservation;
event size and transport limits; event identity and ordering; missing and
duplicate observations; agent buffering, delivery, rotation and restart
behavior; and acquisition without unnecessary security alerts. Measure
storage and indexing overhead and assess the shared Wazuh failure domain.
Define what each central progress measure proves and how NTC-02 receives
two valid, attributable samples. None of these properties is verified by
the existing NTC-03B2 pilot or synthetic tests.

**Endpoint identity binding is unresolved.** A future central receiver must
validate the relationship among the native collector's endpoint label, the
named Wazuh Manager instance, the Wazuh Agent identity, and the authorized
tenant and endpoint inventory. The payload's self-declared `endpoint_id` is
not sufficient source identity evidence. Define identity enrollment,
rotation, Wazuh Agent re-enrollment, reassignment, revocation and replay
handling before admission; preserve evidence for ambiguous or conflicting attribution.
Manager or agent transport attribution alone does not prove that the
collector executed, that a sample is authentic, or that its counters are
correct. The binding mechanism and trust assumptions require security review.

**Customer deployment.** Support two customer-selectable methods: manual
installation guided by the BlueGuard WebApp, and automatic deployment through
authorized enterprise deployment connectors. Both must deliver the same
versioned collector artifacts, integrity and security controls. Native
DEB/RPM packages with suitable signature and integrity verification are the
preferred packaging direction, subject to distribution and signing design.
The management plane must be separate from the telemetry plane. Automatic
deployment must not give the telemetry backend unrestricted SSH credentials
or arbitrary privileged remote-command ability. The later design must define
authentication, RBAC, tenant isolation, approvals, audit logs, scoped
credentials, controlled upgrades and rollback. Package or connector success
is deployment completion, not verified telemetry reception; reception needs
an independently observed, attributable result. Both paths must cover
installation, configuration, installed-version verification, controlled
upgrades, rollback and clean uninstallation under the same artifact
verification and security requirements.

| Alternative | Decision and tradeoff |
| --- | --- |
| Wazuh Command Module vs independent systemd execution | Choose systemd for Wazuh-independent collection, least-privilege service identity and portable host lifecycle. It needs separately validated units, hardening, scheduling and operations; Command Module could reuse an installed agent but couples execution and privilege to Wazuh and enlarges the agent failure and control boundary. |
| Proprietary sender vs Wazuh Agent Logcollector | Prefer Logcollector on Wazuh-enabled hosts to reuse an existing transport and avoid a second sender to secure, maintain and support. This shares Wazuh buffering and availability limits and leaves central decoding/acquisition unproved. An adapter interface preserves non-Wazuh portability and a later alternative if qualification fails. |
| Manual install vs enterprise deployment connector | Offer both using one signed, versioned package set. Manual installation reduces initial connector and credential complexity but needs customer operator effort and clear verification steps. Connectors can scale controlled rollout and commercial operations but add RBAC, approval, tenant, credential, audit and rollback obligations. Neither path bypasses endpoint qualification or telemetry reception checks. |

**Planning boundary.** The proposed mapping retains NTC-03B3 for Enterprise
Linux compatibility and NTC-03B4 for resource and operational assessment.
NTC-04 covers systemd execution, hardening and bounded local logging;
NTC-05 Wazuh transport; NTC-06 central acquisition, validation and
persistence; NTC-07 the Endpoint Assurance WebApp; and NTC-08 enterprise
packaging and collector lifecycle management. The owner approved these
responsibilities for the [roadmap](product/PRODUCT_ROADMAP.md) on 11 December
2026. Individual packages may be divided into atomic tasks; exact milestone
allocation, implementation sequence and operational execution require
separate approval. M5, integrated M7, NTC-03B3 and NTC-03B4 remain open,
and no live source is admitted. The owner reports that a
Proxmox storage limitation temporarily blocks new Rocky Linux provisioning;
this is a planning input, not a freshly verified infrastructure state.

## NTC-03B1 isolated synthetic harness decision (9 December 2026)

**Status:** local offline review candidate at baseline `0fc3732185377b90b2bb78b9945968675a0042c1`.
Keep the validation harness in development tooling, outside the endpoint and
central application runtime. Invoke the unchanged collector only with
harness-owned private fixture roots; compare its actual JSON through the
unchanged evaluator. Use fixed profiles and limits, an unprivileged process
session, bounded pipe reading and cleanup, and a versioned report. Synthetic
timestamp injection applies only to evaluator scenarios; benchmark timing
uses the installed date utility and an external monotonic clock.

Alternatives considered: putting Python in the endpoint would violate the
zero additional collection dependency target; testing native `/sys` or
`/proc` in this phase would cross the separately authorized VM boundary;
using cumulative child usage or one process's maximum RSS as an aggregate
process-tree metric would misstate resource use. This design reports those
metrics unavailable until a calibrated, separately approved method exists.
It does not close native NTC-03A gates or approve performance thresholds.
See [harness contract](../tools/ntc03b1/README.md).

Final focused remediation keeps execution completion distinct from campaign
qualification: a returned partial sample or error envelope can be a completed
collector observation while still aborting the profile. The evidence validator
reconstructs fixed synthetic fixture hashes, checks exact successful output
limits and type-sensitive evaluator results, and admits consistent aborted
reports only for diagnosis. The packager continues to require complete
reports. Hash agreement and report validation establish internal consistency,
not execution authenticity; independent review remains necessary.

## NTC-02 offline counter comparison decision (7 December 2026)

**Status:** owner-approved for offline M7 source consolidation after
independent review on 7 December 2026. The existing NTC-01/v1 endpoint
schema and collector are unchanged. The pure evaluator lives in the central
Python source tree without an API route or deployment integration.

The choice is to compare each named counter independently only after checking
sample identity, collection windows, and observed interface identity. Positive
and zero differences are exact decimal strings qualified by those checks;
decreases and unavailable counters have explicit reason codes. Observed
index equality is never upgraded to proven interface or counter continuity.
Wall-clock timestamps cannot support average rates. A fixed one-hour gap and
collection-window bound rejects long intervals without extrapolation.

Alternatives considered: adding an endpoint monotonic timestamp or durable
interface incarnation evidence would require a separately reviewed NTC-01
schema change; inferring wrap/reset from uint64 values would conflate
different causes; computing rates from the existing wall clock would imply
elapsed-time assurance the sample lacks. The chosen offline comparison is
limited but keeps endpoint collection dependency-free and preserves the F-02,
WP-2A, M4 and Telemetry Quality Gate v1 contracts. The
[evaluation contract](../blue-team/native-endpoint/ntc-02-contract.md)
defines the output, reason codes and unresolved namespace, clock and ABA
ambiguities. The offline review does not close M5 or the integrated M7 gate.

Independent review of the initial candidate reported NTC02-F01 (aggregate
`qualified` despite zero usable deltas) and NTC02-F02 (duplicate stable
`ifindex` across names). The remediation separates sample-pair eligibility
from aggregate delta availability and marks only collision-affected
interfaces ambiguous. It does not impose unique `iflink` values or claim
that non-atomic sampling proves interface continuity.

## NTC-01 native endpoint observation decision (7 December 2026)

**Status:** offline M7 Assurance Evolution proof of concept for independent
review; no endpoint admission or M7 gate closure. M5.1–M5.3 and N-08 remain
mandatory in their existing order.

NTC-01 uses a one-shot POSIX Shell reader of Linux sysfs interface statistics,
`operstate`, `ifindex` and `iflink`, plus a per-boot UUID from procfs. An
operator supplies an opaque endpoint label and explicit interface selection.
It reads only, requires no ordinary root privilege or added language runtime,
and produces bounded local JSON without transport. This is a separate endpoint
trust boundary from the Zeek sensor, host ingestion pipeline and FastAPI
backend. The endpoint can report its own counters but cannot attest that they
are untampered or that mirrored packets reached Zeek. Boot UUID and labels
are sensitive metadata; no stable machine ID or MAC is collected. Sharing
samples requires later access, retention and authorization design.

Alternatives considered: reuse of existing monitoring infrastructure may
avoid endpoint work but lacks independently controlled interface evidence and
has deployment-specific semantics; procfs `/proc/net/dev` is compact but has
less explicit per-field and interface identity handling; sysfs provides
individual named counters with simple read-only access but no atomic snapshot;
rtnetlink offers structured kernel reports and possible bulk retrieval but
requires a more complex parser/socket client; a standalone compiled collector
could support robust netlink parsing but introduces build, architecture and
distribution management. POSIX Shell is feasible for this narrow bounded
sysfs sample when counters remain decimal strings and input is constrained;
its many sequential reads and limited identity assurance make it unsuitable
as a capture-completeness oracle. Revisit compiled or netlink approaches if
field trials expose unacceptable overhead, race ambiguity or portability
issues. No outside code or assets were used.

**Semantics:** RX/TX packets, bytes, drops and errors are kernel interface
counters at that observation point. Drivers, virtual interfaces, resets,
wraps, offload and topology can affect meaning. A counter is not proof of
physical wire transmission. `ifindex`/`iflink` before and after sampling
identify detected changes but cannot rule out an ABA recreation. Read values
are not an atomic snapshot. Endpoint counters and Zeek `missed_bytes` are
different observation points and units; directly comparing them or inferring
packet capture completeness is invalid. No packet loss or coverage percentage
is calculated.

Future Telemetry Assurance must keep **Source Health** (whether a source
reports independently), **Capture Fidelity** (what observation was actually
captured), **Ingestion Integrity** (whether transfer and persistence preserved
records), **Data Freshness** (age of observation/publication), and **Coverage
Assurance** (bounded claim over an explicit expected population and window)
separate. NTC-01 supplies only qualified endpoint interface evidence. It
establishes none of the other four claims or a coverage denominator. M5 and
M6 acceptance remain prerequisites for integrated M7 claims.

| Decision | Rationale | Consequence / limit |
|---|---|---|
| k3s on EC2 | Study and operate Kubernetes components directly in a bounded lab | Kubernetes control plane remains self-managed |
| Zeek outside Kubernetes | Decouple packet observation from application scheduling | Dedicated EC2 sensor and network rules required |
| AWS Traffic Mirroring | Observe Worker traffic without installing Zeek on the Worker | Additional billing; incomplete mirrors possible |
| Restricted SSH ingestion | Authenticated encrypted transfer without a public ingestion API | Key management and host-specific SSH configuration required |
| Dedicated receiver and publisher | Keep a private write store out of the unprivileged Pod | Adds timer latency and an additional operating component |
| JSONL snapshots | Simple interoperable prototype for low-volume tests | Bounded storage; no indexing, retention or HA |
| One Pod for API + static UI | Minimal dependencies and resource use for the prototype | Frontend/backend cannot be scaled independently |
| Node-local OCI image + `hostPath` | Fast iteration with no registry or database | Single-node dependency; not portable/high availability |
| ClusterIP + SSH tunnel | Avoid public application exposure while auth is absent | Not a customer access solution |
| Composed quality policy v1 | Reuse existing health models and preserve gap evidence/reasons | Snapshot-wide assessment; no atomic joint read; no automatic alert suppression |
| Parallel Canary with separate selector | Validate release against shared read-only telemetry before promotion | No traffic splitting; no complete network isolation without NetworkPolicies |
| Incremental offline rc4 build | Freeze rc3 runtime dependencies during QA | Not a reproducible clean build; synchronize source and pin dependencies for stable release |
| Separate CloudWatch collector (planned) | Keep AWS credentials/permissions outside API and preserve on-prem portability | rc5 design only; IAM and data contract still require validation |

All decisions are scoped to the laboratory version; production design requires a separate architecture/security review.

## M3.3 collector checkpoint continuity decision

**Status:** committed at `906a865` after scoped independent review; no new
deployment verified. This laboratory decision does not approve any proposed
product ADR below.

The active-file checkpoint keeps its top-level state version and adds a
SHA-256 anchor for up to 4096 bytes before the exact byte offset. The
collector uses descriptor-based positional reads to bypass Python buffering,
checks the last persisted anchor and a full digest of each pending batch
before delivery and after ACK, and advances state only after successful
validation and atomic persistence. The restricted SSH path and archive
checkpoint behavior remain unchanged.

The alternatives considered were trusting device/inode/size alone (shown to
skip records after truncation/refill), trusting buffered seek/read (shown to
return stale bytes), and replaying the active file on every run (unnecessary
duplicate traffic and capacity pressure). The bounded anchor plus full
pending-batch checks reduce observable skips without adding a dependency or
changing transport. They add local reads and cannot detect every concurrent
rewrite. Legacy nonzero active checkpoints replay from zero; malformed state
fails explicitly. Replayed ACKed records rely on receiver deduplication and
may encounter its storage limit.

Rollback to the older collector would ignore continuity metadata and restore
the silent-skip risk. An operator must review the checkpoint and arrange a
safe active-file replay/reset and receiver capacity before any rollback;
neither state editing nor live rollback was performed during M3.3.

## M3.4 adaptive profile lifecycle decision

**Status:** reviewed, committed and published in the last verified
implementation baseline `a2fee23`; not deployed. This laboratory decision
does not approve any proposed product ADR below.

BG-BUG-003 showed that saturated Adaptive host and destination profile tables
could keep new identities at `capacity_exceeded` after long inactivity. The
policy now records the last real active-window callback for each existing
profile and expires host and destination entries independently when completed
window network time reaches a configurable inactivity interval (60 minutes by
default). The tick barrier runs after real callbacks and before delayed
baseline confirmation. Pending samples are discarded with structured audit;
the separate expiration record reports retired confirmed history. Source-wide
learning holds remain independent. Invalid nonpositive intervals warn and
disable expiry while preserving capacity limits.

Admission-time eviction was rejected because an existing identity might still
receive a callback later in that tick. LRU eviction could discard active
baselines, and persistent storage or a separate activity table would add
complexity and resource bounds to review. The barrier approach can leave a new
identity blocked until a later callback. The default TTL is not production
calibrated; shorter retention resets useful learning, while longer retention
prolongs saturation. Synthetic tests do not prove capture completeness or
real-world detection efficacy. See [verification](verification.md).

## M3 final development-readiness disposition

**Decision (26 November 2026): CONDITIONAL GO for offline M4 Wazuh Alert
Contract development only.** M3.1 source integrity/CI, M3.2 local validation
environment, M3.3 host pipeline regression and M3.4 Zeek policy regression
have attributable results at the last verified implementation baseline
`a2fee23`. The 161-entry manifest verifies locally; CI run #7 succeeded with
verified step conclusions, while job logs and actual CI test counts were
inaccessible. Local host and Zeek suites passed 41/41 and 59/59 separately.
BG-BUG-001, BG-BUG-001a, BG-BUG-001b, BG-BUG-002 and BG-BUG-003 are addressed
within their tested synthetic scopes. Zeek tests are not in CI.

Offline M4 can define versioned contracts, source identity, API selection,
cursor/replay, bounds, publication, error and provenance semantics using
synthetic fixtures without a live sensor or Wazuh connection. Blocking that
design work on a fresh AWS trace would not improve the validity of the offline
contract decision. The alternative of treating M3 CI success as live
integration proof is rejected because neither Zeek policy tests nor a fresh
end-to-end trace ran there. No live integration, deployment, production or
customer-access approval follows from this decision. Zeek CI and default-limit
measurements are due no later than M6 Detection Pack acceptance; M5 and M8
retain their separate live and security gates. See [limitations](limitations.md)
and [product roadmap](product/PRODUCT_ROADMAP.md). This disposition does not
approve proposed product ADRs P-01 through P-09. The M3 documentation closeout
is present in local commit `906f04c`; the project owner reports CI run #8 on
that baseline succeeded. Remote publication was not rechecked in the offline
M4.2 task.

## Original proposed product ADRs — historical status at 26 November 2026

The following were decision records to write and review before the corresponding implementation. They do not supersede the historical laboratory decisions above. Each ADR should record the selected option, alternatives, tradeoffs, security impact, evidence, owner, and reversal path. The later, limited M4 dispositions are recorded at the end of this document; the original proposals and dates remain here for traceability. The maturity gates are in [Product Roadmap](product/PRODUCT_ROADMAP.md).

| ID | Proposed decision | Alternatives and open tradeoff | Needed by |
| --- | --- | --- | --- |
| P-01 | Keep FastAPI as a modular monolith with external collectors and independent Zeek/Wazuh engines. | Separate product services or direct vendor polling from FastAPI; weigh operational complexity and credential isolation. | M4 |
| P-02 | Version imported-alert contracts and keep rc4 synthetic and replayed-fixture provenance distinct. | Extend existing synthetic routes or provide new routes; assess compatibility and risk of misleading data. | M4 |
| P-03 | Select Wazuh Indexer API for initial alert acquisition, if version/schema/permissions validate; assess Server API separately for agent/manager health. | Other export surfaces; compare stable IDs, pagination, authorization, and operational support. | M4 |
| P-04 | Define cursor persistence, bounded replay, deduplication, atomic publication, failure state, and retention for the Technical Alpha. | Existing bounded snapshot versus a new store; compare recovery and consistency. | M4 |
| P-05 | Version source-specific Assurance without changing Quality Gate policy v1 semantics. | Independent source assessments versus combined policy; assess false assurance and migration. | Initial source-state semantics by M4; expanded Assurance design by M7. |
| P-06 | Define source identity and correlation uncertainty across Zeek and Wazuh. | IP-only, agent ID, and time-window joins; account for NAT, reuse, clock skew, and missing identity. | Source identity by M4; correlation semantics by M6. |
| P-07 | Define Product MVP authentication, server-side RBAC, audit, customer access, and network controls. | Identity provider and deployment choices; `ClusterIP` alone is not isolation. | Preliminary threat model and access requirements before live M5; customer-facing controls by M8. |
| P-08 | Select persistent storage and retention/backup/recovery design. | PostgreSQL is a candidate, not an approved dependency; compare operational burden and recovery needs. | Initial retention and recovery requirements before live M5; persistent storage design by M8. |
| P-09 | Decide licensing, ownership, third-party provenance, attribution, and allowed reference-code reuse. | Independent implementation versus reviewed import; obtain legal/product decision before affected use. | Before reference-code reuse, affected Detection Pack implementation, or third-party deployment/distribution. |

## M4.2 scoped imported-alert contract proposals — not approved

**Status (26 November 2026): design for review only.** The complete normative
proposal and offline acceptance matrix are in [Canonical Imported Alert
Contract v1](product/IMPORTED_ALERT_CONTRACT.md). It is based on local HEAD
`906f04c` and independently authored test vectors. No application, collector,
API, or publication mechanism has been implemented by M4.2, and the proposals
below do not mark the product ADRs accepted.

| ADR | Scoped proposal | Alternative and tradeoff / reversal |
| --- | --- | --- |
| P-01 | Keep acquisition and private writes outside FastAPI; FastAPI reads one bounded, immutable published source generation. Start with one configured source instance. | Direct API polling would put Wazuh credentials and source failures in the application. If the publication contract fails, do not enable the new feed; rc4 routes remain available. |
| P-02 | Use separate `/api/v1/imported-alerts` list/detail routes and `/api/v1/imported-alert-sources/current/state`; preserve synthetic rc4 routes. Require trusted provenance and exclude fixtures from the normal imported feed. | Extending `/api/v1/alerts` would mix incompatible required fields and synthetic UI semantics. Remove/disable only the new routes if contract review fails. |
| P-04 | Derive identity with a domain-separated, length-prefixed SHA-256 algorithm independent of envelope version. Compare stable semantic fingerprints; preserve accepted events on conflicts. Define bounded replay, immutable generation publication, and cursor advancement only after a complete durable publication. | An event-time maximum, source-ID fallback, or partial snapshot risks silent gaps. Offline tests prove logical behavior only; filesystem crash durability and source cursor completeness need later evidence. |
| P-05 | Report acquisition outcome, publication freshness, and independently observed source health as separate dimensions. Leave Zeek Quality Gate policy v1 and reason codes unchanged. | A combined healthy flag would overstate assurance after an empty query or stale generation. Expanded time-windowed Assurance remains M7 work. |
| P-06 | Assign source type/instance from trusted acquisition context; preserve opaque source event identity without Unicode/case normalization. Keep agent and network context optional and do not infer cross-source joins. | Agent ID or IP alone can be ambiguous across managers, NAT, reuse, and time. Correlation semantics remain M6 work. |

P-03 remains a candidate Wazuh Indexer interface pending selected-version,
stable-ID, pagination, permission, and operational verification. P-07, P-08,
and P-09 remain open. The M4.2 proposal does not authorize live Wazuh access,
customer access, reference-code reuse, or deployment.

## M4.3 strict offline domain implementation — scoped, unapproved design

**Status (26 November 2026): local implementation and focused regression only.**
The M4.2 contract was clarified for reviewed findings M4-F01 through M4-F06
in [Imported Alert Contract v1](product/IMPORTED_ALERT_CONTRACT.md). The new
`applications/blueguard-api/app/imported_alerts/` package contains bounded
JSON parsing, strict immutable canonical models, a typed trusted acquisition
context, identity/fingerprint functions, and an independently authored
Wazuh-shaped fixture normalizer. It uses the Python standard library and is
not registered by `app/main.py`. No API, UI, generation publisher, cursor,
collector, or live Wazuh client was added.

The scoped choices are: reject source attempts to supply trusted identity or
provenance; allow only documented fixture-path conversions; use fixed UTC
microseconds and reject negative-zero offsets and IPv6 scope IDs; retain
exact original rule levels separately from BlueGuard severity bands; compare
accepted canonical semantic content rather than raw payload bytes; and give
blocking errors priority over duplicate/optional-warning publication in the
future generation model. The independent semantic-fingerprint vector is
recorded in the contract. A standard-library test suite passed locally on
WSL Python 3.12.3; the complete existing application suite could not start
because this runtime lacks pytest and Pydantic. These results do not approve
P-01 through P-09 or establish M4.4 publication durability.

For M4.4, review the generation/state model, aggregate attempt work caps,
the cursor completeness evidence contract, and the state/pointer failure
protocol. P-03 source/API selection remains a separate M5 verification gate,
and P-07 through P-09 remain open.

## M4.3 hardening and M4.4 offline logical generation — scoped, unapproved design

**Status (26 November 2026): local reference implementation for review.**
BG-BUG-004 fixes interpreter-dependent IPv4-mapped IPv6 display: the v1
canonical spelling is hexadecimal `::ffff:c000:20a` for `192.0.2.10`.
Independent Python 3.13.5 review reported 28/29 before and 29/29 with a
temporary candidate correction; the repository correction passed its expanded
33-test focused suite in local WSL Python 3.12.3. The separate M4.4 additions
bring the focused local count to 49/49. These are synthetic offline checks.

The M4.4 reference uses an immutable generation with an injected UUIDv4 and a
SHA-256 digest over canonical JSON excluding the digest field. An immutable
cursor carries a complete-through boundary and 900-second replay floor for
one trusted query scope. A complete synthetic query requires explicit scope,
boundary, page-count, stable-view, ordering, and no-gap evidence. Neither
event maxima nor successful reads establish source completeness. The
transition deduplicates by stable identity and semantic fingerprint, blocks
conflicts, enforces aggregate work and generation caps, and returns the
generation/cursor pair together at one logical commit point. A failure
preserves the previous pair. Empty incremental queries retain prior alerts.

Acquisition outcome and failure reason, publication freshness and reason,
and independently observed source health remain separate. Accepted records
count candidate new records even when downstream publication fails;
last-successful-query time advances after complete validated query evidence,
independently of publication. The alternative of advancing on max event time
or overwriting a generation on partial failure risks silent gaps. A real
filesystem publisher, crash recovery, source retention/late-arrival policy,
and verification of live Wazuh query completeness remain open. This local
model has no API registration, live client, or durable storage; no proposed
product ADR is accepted by this scoped implementation.

## M4.4a reference-model hardening — scoped, unapproved design

**Status (26 November 2026): local hardening for review.** Independent
Python 3.13.5 review reported 49/49 imported-alert tests passing and
verified BG-BUG-004 portability on the reconstructed package. Its additional
experiments exposed M4-F11 through M4-F16. New local regressions reproduced
generation-ID reuse, cross-scope direct health state, an inconsistent
successful attempt, unhashable state input, and an operational iterator
exception before the source corrections. BG-BUG-005 identifies the reused
current-generation UUID defect; it was unused in the scoped repository search.

Each new logical publication now requires a UUIDv4 different from the
current generation. M4.5 page-token design binds both that ID and the
generation content digest; either mismatch makes a syntactically valid token
stale. This avoids an unbounded historical UUID registry while preventing a
new current generation from masquerading as the old one. Direct state
construction enforces health-observation scope and successful-attempt
accounting. Expected page/document iterator `OSError` or `EOFError` maps to
bounded transport failure evidence; unrelated programming errors remain
visible to tests and developers.

The abstract complete boundary and query lower bound describe one as-yet
unselected source-order axis, not alert event time. An old or future alert
event time alone cannot prove a source-order gap; trusted completeness/gap
evidence is required. Attempt time must not regress, acquired time cannot
exceed the attempt, and publication time cannot precede the attempt or
current publication. A publication-time violation after a complete query
preserves the old pair while recording successful-query evidence. The
10 MiB serialized-generation cap does not bound process RSS because the
reference implementation materializes JSON before measuring it. M5 must
measure memory amplification and validate a real Wazuh ordering and
completeness mechanism. These scoped choices do not approve product ADRs,
live acquisition, API registration, or crash durability.

## M4.5 read-only imported-alert API — scoped, unapproved design

**Status (26 November 2026): local implementation for maintainer and focused
security review.** The application registers separate read-only list, detail,
and source-state routes. A FastAPI dependency returns no imported source by
default; isolated tests override it with an immutable `ReferenceState` and
trusted evaluation clock. This prevents fixture loading or acquisition from
an HTTP request. The alternative of using a module-level mutable generation
or extending the legacy synthetic alert routes was rejected because it would
mix provenance and make generation consistency harder to reason about.

M4-F14 hardening removed the broad `TypeError`/`ValueError` acquisition catch.
Non-iterable page structures remain typed malformed input; unexpected
programming exceptions propagate; expected `OSError`/`EOFError` interruptions
remain bounded transport failures. Pre-correction regressions demonstrated
the masking defect. The existing imported-alert suite passed 61/61 after
correction before API integration.

The API uses exact filters, canonical UTC windows, a 100-item page ceiling,
and descending event-time/canonical-ID order. Duplicate or unsupported query
parameters fail rather than silently choosing a value. An unsigned canonical
Base64URL token binds generation UUID **and content digest**, normalized
filters, limit, and an eligible last tuple. Both publication identifiers must
match before continuation; a mismatch returns 409. Token forgery can skip
eligible records within the same publication, so tokens are navigation data,
not access control. The private, unauthenticated laboratory network posture
remains mandatory. No signing key, persistent token service, filesystem
publisher, database, live source client, or frontend change is added.

The owner reports preparing an isolated WSL QA venv with the existing pinned
requirements and a 113-test pre-edit pass. Fresh local pre-edit validation
also passed 113 tests; the final full suite passed 132 tests with 87 subtests
and the pre-existing Starlette/HTTPX warning. This source-level evidence does
not establish live completeness, crash durability, end-user authorization,
or production readiness. P-01 through P-09 remain proposals.

## M4.6a strict query boundary and unsigned navigation — scoped decision

**Local status (30 November 2026): accepted for offline regression, pending
maintainer and focused security review.** BG-BUG-006 and M4-F17/F19 showed that
permissive framework query decoding accepted malformed percent escapes and
invalid UTF-8. The imported list route now inspects at most 8192 raw ASGI
query bytes and applies strict ASCII, percent and UTF-8 decoding with a
seven-field bound before field validation. Detail and source-state routes
reject any nonempty raw query string. The alternative of relying on decoded
framework parameters would preserve ambiguous input. Safe 422 responses
contain codes only; unavailable-publication errors retain precedence.

M4-F18 confirmed the page token is unsigned navigation data. Its filter hash
and limit prevent accidental mismatches, but a client can reconstruct it for
another valid filter, limit and eligible boundary in the current generation.
The server enforces source, generation UUID and digest, eligibility, span and
page-size constraints. Signing, key management and persistent token storage
were deferred; no authorization is inferred from token contents. The private
unauthenticated access posture remains a requirement, and any live integration
must review logging/redaction of query values and tokens. This decision does
not approve P-01 through P-09, a live Wazuh source, or durable publication.

## M4.6c.3 scoped offline acceptance and M4/M5 requirement disposition

**Approval (30 November 2026):** Robin William Orbitello, Developer, confirmed
authority to approve BlueGuard architectural and security decisions and
approved M4-D01 through M4-D06, the individual scoped P-01 through P-06
dispositions, and offline technical/focused security acceptance of implementation
commit `4da1fef5e63b0c4b099ac0db81576b7b0d43d7da`. The approval was supplied
in the M4.6c.3 task conversation. The parent M3 documentation baseline is
`906f04c`. Owner-provided BlueGuard CI #9 logs (run `46447790163`) apply to the
implementation commit; the 59/59 Zeek offline tests are separate local evidence.
The owner subsequently confirmed formal M4 closure on 30 November 2026 after
documentation closeout at `174e345`. This scoped approval does not authorize
M5 implementation, live Wazuh access, deployment, public exposure, or
production/customer security claims.

| ID | Approved scoped disposition | Mandatory remaining gate |
| --- | --- | --- |
| M4-D01 | M4 accepts an offline contract with the Indexer API as a candidate for alerts and the Server API as a separate candidate for health. | M5 must select a Wazuh version/API and validate schema, stable identity, ordering, pagination, completeness, retention, permissions and operational suitability before integration. |
| M4-D02 | M4 accepts logical generation/cursor consistency, deterministic identity/fingerprint, deduplication/conflict handling, failure preservation, abstract bounded replay and offline bounds. | M5 must implement durable cursor and generation publication, process/host crash recovery, real completeness and operational replay/retention calibration. Recovery must not advance past unpublished events or silently lose acknowledged events. N-08 remains mandatory. |
| M4-D05 | No automatic identity fallback is approved. | A fallback requires a separate approved architecture decision proving stability, deduplication, replay behavior and operational consequences. |
| M4-D06 | M4-R05/R06/R07 are accepted only for the private, default-unconfigured offline laboratory scope. | Before live M5, review threat/access and network boundaries, log handling/redaction, and representative plus boundary-load memory. No customer-facing risk acceptance follows. |

**Individual architectural decisions (M4-D03):**

| ADR | Approved disposition and limit |
| --- | --- |
| P-01 | Approve FastAPI as a modular monolith with independent Zeek/Wazuh engines and external acquisition. Vendor credentials and private writes remain outside FastAPI. No live collector/publisher is approved. |
| P-02 | Approve the versioned offline contract, separate read-only routes and trusted provenance while preserving rc4 synthetic alerts. The imported-alert UI remains a Technical Alpha requirement before dependent M6/M7 experience claims. |
| P-03 | Accept Indexer and Server APIs as candidates only. Definitive version/API selection and validation are mandatory M5 decisions before affected collector implementation; no vendor credential, permission or live access is approved. |
| P-04 | Approve offline identity/fingerprint, deduplication, logical generation/cursor consistency, failure preservation and bounds. Durable publication, persistence, crash recovery and operational retention/replay are mandatory M5 work. |
| P-05 | Approve initial separate acquisition outcome, publication freshness and independent source-health semantics. Preserve Zeek Quality Gate policy v1 and reason codes. Verify real source health in M5; expanded time-windowed Assurance remains M7. |
| P-06 | Approve abstract trusted source type/instance and opaque event identity. Verify actual Wazuh identity in M5; cross-source correlation and uncertainty remain M6. |

P-07, P-08 and P-09 remain open, including preliminary access/threat and
retention/recovery requirements before live M5, customer controls and persistent
storage by M8, and ownership/licensing/provenance before affected reference-code
reuse, M6 work or external distribution. These scoped dispositions are not
blanket approval of product-wide ADRs. The alternative of silently treating
offline fixture results as definitive source/API or crash-durability evidence
was rejected because no real acquisition or persistent publisher exists.

**M4-D04 — one-time security-review timing exception:** The 26 November M4.2
design/security review is reported in [project state](PROJECT_STATE.md), but
the repository has no attributable record establishing that the required
focused review occurred before implementation. The later M4.6c.1 read-only
technical/security assessment does not retroactively meet that timing rule.
Robin William Orbitello, Developer and approving authority, expressly approved
on 30 November 2026 a one-time exception for offline implementation `4da1fef`
only. Rationale: the later focused assessment found no confirmed unremediated
offline application defect; owner-provided CI #9 passed; the provider is
default-unconfigured; the lab API remains private; and mandatory pre-live M5
security gates remain. Residual risks are absent end-user authorization and
pod-level isolation, unsigned reconstructable tokens and possible query logging,
unmeasured RSS amplification, no validated real source completeness, and no
durable crash recovery. The exception does not cover later milestones, live
integration or production. If attributable earlier evidence is later found,
record it separately without rewriting this exception's provenance.

## M4 closure provenance and M5.1 design status (30 November 2026)

Robin William Orbitello, Developer and approving authority, confirmed formal
M4 closure on 30 November 2026. A read-only GitHub Actions API check verified
that [CI #9](https://github.com/bluenetita/aws-security-lab/actions/runs/46447790163)
completed successfully on branch `feat/m4-wazuh-alert-contract` at M4
implementation SHA `4da1fef5e63b0c4b099ac0db81576b7b0d43d7da`, and
that [CI #10](https://github.com/bluenetita/aws-security-lab/actions/runs/46458818139)
completed successfully on the same branch at M4 documentation closeout SHA
`174e34505c609f20dfe57eae25bd81ab14421c5a`. Both public job records show
successful manifest, host-suite, isolated application-regression, QA and
application image-build, and Kustomize steps. Detailed logs returned HTTP
403, so exact test counts and warnings remain owner-reported; CI does not
validate live acquisition, crash recovery or deployment. The 59/59 Zeek
offline result is separate from those CI runs. CI #10 and its indexed manifest
apply only to `174e345`; later revisions need their own validation.

M5.1 remains open. The owner conditionally accepted the F1/F2 **design**
direction after draft v0.4: preserve M4 offline v1, use a versioned exclusive
indexed-time checkpoint and separate historical reconciliation, bind data,
read publication, evidence, checkpoint and ledger in one committed v2
revision, and use distinct live v2 list/state routes, read-view digest and
page-token namespace with explicit live v1 incompatibility responses. This
does not validate a Wazuh source or authorize implementation. The v0.7
exact-leaf enumeration and independent F7 state dimensions are acceptable
design directions pending owner disposition and target validation.

The v0.8 amendment proposes, but the owner has not yet approved, these
additional decisions for a named single-node laboratory test profile:

| Proposed choice | Review disposition and remaining gate |
| --- | --- |
| Live v2 detail route and generation-bound navigation; all three v1 imported-alert routes return explicit incompatibility 409 responses only in live mode | Resolves the v1 detail/read-population conflict at design level. Preserve offline v1 unchanged. Freeze exact v2 wire and access semantics and obtain owner approval before implementation. |
| Authenticated authoritative preflight/PIT/postflight cluster-state and security guard for `BG-WAZUH-2.19.4-LAB-P1` | Testable fail-closed candidate, not proven scope attestation. Validate non-repeating state/epoch semantics, concrete UUID/PIT resolution, complete index inventory, effective authorization, absent DLS/FLS narrowing, and single-node topology on the selected build; reject admission if any assumption fails. |
| Finite P1 request, partition, byte, staging, memory, deadline and cleanup ceilings | Candidate test parameters, not measured capability or host allocation. Validate enforcement, postflight/cleanup reserves and ambiguous-commit recovery under worst admitted work before operational approval. |
| Bounded published view with separate retained archive and no automatic pilot deletion | Requires measured physical storage, identity/evidence growth, throughput, replay/revisit and recovery headroom plus a reviewed retention and privacy policy. A limited view must not imply archive completeness or erase acknowledged events. |

M5 source schema and native-ID lifecycle, PIT and exact-leaf target behavior,
dedicated least-privilege access, threat/network/log review and calibrated
capacity remain admission gates. M4-D05 still prohibits automatic identity
fallback. N-08 requires an implemented durable publication/recovery protocol
and **process and host** crash testing before live integration: no
acknowledged event may silently disappear. The M4-D04 timing exception applies
only to the specified offline M4 baseline and does not extend to M5. P-07,
P-08 and P-09 remain open. No live provider, M5.2/M5.3 work or final normative
source-acquisition contract is approved here.

## M5.1 Source Connector rebaseline — owner-approved design directions (2 December 2026)

The owner supplied the following directions for an **independent Source
Connector as the candidate assured Alpha acquisition path**. They supersede
the Indexer-specific M5.1 candidate for that path, not the historical M4
implementation, its `wazuh_indexer` offline v1 contract, or the Indexer
experiments above. The Indexer remains a historical alternative and possible
future observation-only integration. This is a documentation decision, not
source admission, an implemented connector, or approval for live operation.

| ID | Direction | Consequence and open proof |
| --- | --- | --- |
| SC-D01 | Prioritize a separate Source Connector. | Keep acquisition credentials, private writes and source failures outside FastAPI; establish its trust boundary in M5.2. |
| SC-D02 | Start with one named Wazuh Manager and a forward-only activation boundary. | Record the manager and activation point explicitly; make no retrospective completeness claim. A new manager or history import needs a separate admission decision. |
| SC-D03 | Preserve Wazuh alert generation and its Filebeat pipeline. | Connector access must be read-only and independently bounded; no change to vendor production or forwarding behavior follows from this direction. |
| SC-D04 | Require verified stream provenance and durable physical-record-to-ID assignment. | Re-reading a proven record recovers the same assignment; a newly emitted identical-content record gets a distinct assignment. Content equality is not record identity. |
| SC-D05 | Define a new versioned stream checkpoint. | Do not reinterpret the implemented M4 abstract source-order cursor or the previous M5.1 candidate indexed event-time checkpoint as a stream offset. Migration requires an explicit reviewed boundary and recovery plan. |
| SC-D06 | Track local acquisition, acknowledged delivery and published revision separately. | A local read is not an acknowledgment; a durable central commit precedes acknowledgment. Publication may lag either progress measure. |
| SC-D07 | Fail closed on unproved identity or continuity. | Pause advancement and expose a typed uncertainty or gap state; do not silently skip, reset or synthesize identity. |
| SC-D08 | Preserve M4 identity algorithm, offline contracts and regression tests. | The connector must supply a verified opaque source event ID to the existing canonical algorithm; live contract/version changes need separate review. |
| SC-D09 | Retain Indexer acquisition as historical alternative and possible observation-only integration. | EV-01/02/03 evidence remains scoped to Indexer enumeration and projection, not stream assurance or admission. |
| SC-D10 | Keep M4-D05 and N-08 mandatory. | No automatic identity fallback; process and host crash recovery must demonstrate that acknowledged records cannot silently disappear before live integration. |

**Identity and continuity.** A physical record is one emission in a verified
manager stream segment. Its durable assignment identifies that emission within
the named source scope. Incident identity or source-level logical event
equivalence may relate several emissions, but neither may collapse distinct
physical records in acquisition. A repeated read of the same proven record
retains its assigned ID. An equal timestamp, payload or hash on a new emission
does not justify deduplication. Path, inode, offset, timestamp and content hash
are useful observations but none independently proves durable segment identity;
rotation, replacement, truncation, restore and rollback must be examined with
independent continuity evidence. A temporarily incomplete trailing record can
wait without advancing its checkpoint; invalid complete data is a typed
rejection; uncertain continuity stops admission; an established gap is
recorded as a gap. These states must not be conflated.

**Commit and recovery direction.** Before the acquisition checkpoint advances,
a recoverable atomic local commit must bind verified physical-record
provenance, immutable record-to-ID assignment, record integrity evidence, a
durable pending spool entry and that checkpoint. Delivery reuses the assigned
identity. A durable, recoverable central commit of the accepted record and its
identity precedes acknowledgment. The pending entry cannot be retired until
the corresponding acknowledgment is verified and recoverably recorded.
Local acquisition progress, acknowledged delivery progress and the published
read revision are separate recoverable facts. Their exact storage and
transaction protocol are open M5.3 decisions.
After restore or rollback, compare local and central durable evidence and
fail closed where either cannot prove continuity. A central witness can prove
what it committed, but cannot prove completeness of unacknowledged records
that existed only locally. No checkpoint may advance past such uncertainty.
Retention and capacity exhaustion require operator-visible stop/gap evidence
rather than silent loss. N-08 must test process and host crashes around local
assignment/checkpoint commit, central commit, acknowledgment, spool retirement,
publication, restore and bounded replay.

The prior indexed-time/PIT/exact-leaf architecture and v0.8 P1 ceilings above
remain historical candidate work and experimental context; they are
**superseded as the assured Alpha acquisition proposal**. Their technical
claims are neither deleted nor promoted into Source Connector evidence.
Python, SQLite, systemd, HTTPS and `wazuh_manager_alert_stream` are only
implementation or contract candidates. Before implementation, M5.1 needs
focused feasibility evidence for actual manager stream schema, rotation,
segment continuity, retention and least-privilege readability, followed by
M5.2 security and M5.3 durability review. The M4 security-review timing
exception does not extend to M5.

## WP-1A.1 offline local foundation — narrow owner authorization (2 December 2026)

The owner reported independent review of the revised Source Connector candidate
(`0e4d89d07c23a73e9407e057e0e641f098e182f39820cc1f41b450893257c681`)
and authorized **WP-1A.1 only** as an early offline slice. This approval does
not close M5.1, M5.2 or M5.3, admit a Manager stream, or authorize WP-1A.2,
central delivery, live access or deployment. The local implementation is
uncommitted and has no CI or host-crash result at this review stage.

| ID | Approved narrow choice | Implemented WP-1A.1 boundary and tradeoff |
| --- | --- | --- |
| WP1A-D01 | SQLite is the candidate embedded local database. | Standard-library host module under `infrastructure/blueguard-pipeline/source-connector/`; no application, Zeek or receiver coupling. It is not a selected central store. |
| WP1A-D02 | Use `DELETE` journal mode and `synchronous=EXTRA`. | Each owner connection verifies effective settings. This does not establish host-power-loss durability; filesystem and runtime qualification remain M5.3/N-08 work. WAL remains deferred while the reported reset-patch status is unknown. |
| WP1A-D03 | One coordinated owner with exclusive local ownership. | Linux `flock` holds the private state-directory inode, with path identity checked before transactions. A disposable lock file cannot bypass it; replacement/tampering of the directory, database or process by the same privileged owner is outside this guarantee. |
| WP1A-D04 | Composite namespace constraints and immutable identity evidence. | Composite foreign keys bind epoch and initial segment through completion, checkpoint and assignment. Cross-epoch event-ID uniqueness, segment-position overlap rejection and insertion/update/delete guards reject accidental replacement, including `INSERT OR REPLACE` on a connection with recursive triggers disabled. Managed connections enable recursive triggers. SQLite constraints do not defend against privileged or same-owner database/schema tampering. |
| WP1A-D05 | Durable opaque source event ID assignment model. | The schema and opaque candidate ID generator exist. WP-1A.1 intentionally persists **no** assignment: the first assignment must be committed with payload, coverage and checkpoint in future WP-1A.2 T1. Standalone assignment persistence would violate the reviewed atomic boundary. |
| WP1A-D06 | Separate recoverable T0a and T0b. | T0a commits immutable synthetic witness, observed B and activation intent; T0b commits the first proven complete-record start C at or after B, activation completion and initial checkpoint atomically. Startup recomputes that exact C and rejects a later eligible boundary. A mid-record B excludes that record. No real Manager witness is claimed. |
| WP1A-D07 | Future atomic T1 acquisition boundary. | T1, pending payload, acknowledgment and delivery coverage are deliberately absent. The initial checkpoint has coverage sequence zero and cannot be advanced by this module. |
| WP1A-D08 | Versioned checkpoint and fail-closed recovery. | One-time creation is explicit and refuses any pre-existing directory or evidence. Existing-store open cannot recreate a missing database or directory. Schema/application versions are checked; startup checks integrity, foreign keys and exact activation/checkpoint invariants. Unsupported, incomplete or corrupt stores are refused without automatic repair. Declared restore persists a blocking gate; no automatic clearance or universal snapshot-rollback detection is offered. |

Alternatives considered for this slice were a removable lock-file inode, a
database-only owner flag and WAL. The directory-inode lock avoids the ordinary
unlink/recreate lock-file bypass and kernel-releases on process death; a database
flag alone would not exclude concurrent processes. DELETE/EXTRA follows the
approved candidate while crash behavior remains unproved. Full T1, source
continuity and rollback reconciliation still require separate review and tests.

## WP-1A.2 synthetic atomic acquisition (2 December 2026)

The owner authorized local synthetic T1 implementation on clean baseline
`0b9b133`; staging, deployment and live access were not authorized. Schema
version 2 is selected because the v1 assignment reservation has no payload,
pending or acquisition-coverage relations. Automatic v1 migration is deferred:
open refuses v1 explicitly. T1 uses the existing owner and DELETE/EXTRA
connection. It appends one coverage row per acquired physical record instead
of updating the immutable T0b checkpoint. This preserves the initial C and a
recoverable sequence history at the cost of a growing ledger; future retention
and migration need separate design. A single transaction binds ID, immutable
provenance and raw digest, canonical payload and digest metadata, recovery
archive, pending membership and contiguous coverage. Capacity is a logical
admission limit, not a filesystem reservation. Replay requires the original
assignment, archive, pending and coverage. Receipts, retirement, central
delivery and source-specific continuity are deferred.

Focused security review selected bounded synthetic witness metadata and a
complete streaming audit on open, followed by transaction-local count,
logical-byte and coverage-tail checks in T1. The alternative of repeating the
full archive audit in every acquire amplified one range JSON value across all
assignment rows and reparsed it per record. An unchecked cached counter was
also rejected: T1 continues to derive capacity from persisted rows. The
10,000-range and 200,000-character JSON caps cover the supported 10,000-record
synthetic case within 1 MiB; they do not define a Manager policy. Schema
version 2 is unchanged because no persisted field or constraint changed.

## WP-2A offline synthetic T2 central ingestion (2 December 2026)

The owner explicitly approved an early dependency-gate exception for WP-2A
before full M5.2/M5.3 closure. It authorizes only local synthetic T2
implementation, not WP-2B/2C, real transport, source admission, operational
restore, deployment or staging. The revised Source Connector candidate was
recovered from its retained temporary location and matched SHA-256
0e4d89d07c23a73e9407e057e0e641f098e182f39820cc1f41b450893257c681.
Its broader WP-2 proposal remains subject to M5.2/M5.3 gates; the explicit
WP-2A authorization defines this narrower implementation.

| ID | Narrow approved decision | Implemented consequence and deferred boundary |
| --- | --- | --- |
| WP2A-D01 | Separate central SQLite database. | Host-side central-ingestion module and schema v1; no selection of production or Technical Alpha central storage. PostgreSQL, OpenSearch and files remain later alternatives. |
| WP2A-D02 | Single coordinated owner, DELETE/EXTRA. | Private directory-inode lock, stable path checks, explicit create/open and verified SQLite settings; process tests do not prove host-power-loss behavior. |
| WP2A-D03 | Strict versioned immutable synthetic envelope. | Canonical JSON, exact payload bytes and compact witness reference; no Manager-source or M4 registry change. |
| WP2A-D04 | Receiver-owned synthetic principal binding. | Separate trusted context, persisted namespace/operation/version/generation binding and append-only history; no real authentication or distributed fence. |
| WP2A-D05 | Atomic envelope and receipt persistence. | One T2 transaction binds envelope, exact payload, evidence, receipt and per-namespace commit sequence; local T1 pending state remains unchanged. |
| WP2A-D06 | Exact-byte receipt replay and conflict refusal. | Current authorization is rechecked; equivalent retry returns persisted bytes, while changed identity/provenance/payload/position/coverage is refused. |
| WP2A-D07 | Bounded admission, startup audit and restore block. | Synthetic logical limits, complete recovery audit and durable declared-restore refusal; no automatic repair, restore reconciliation, retention or rollback detection guarantee. |
| WP2A-D08 | Early offline dependency exception. | Limited to WP-2A. M5.1, M5.2 and M5.3 remain open, and N-08 still requires process and host-crash evidence before live integration. |

SQLite suits the isolated offline synthetic transaction without a new service
or dependency. That is not an operational storage decision: concurrency,
backup/restore, capacity, recovery objectives and production scalability
must be reviewed separately. The complete byte contracts, resource bounds
and trust limits are in the central-ingestion README.

Focused WP2A-F01 through F04 remediation keeps schema v1. A fixed logical
history-row reservation per enabled principal was selected over deleting
immutable history or treating record capacity as sufficient; it protects
revocation under normal logical admission exhaustion, subject to physical
I/O and host failures. The current T1 synthetic contract supports one initial
activation epoch, so central ingestion refuses a second epoch instead of
inventing rotation semantics. Compact coordinate comparisons retain
out-of-order delivery but cannot reconstruct omitted source ranges. Startup
uses SQL count/length preflight before full semantic audit; those logical
checks do not prove disk headroom or bound peak SQLite memory.

Focused WP-2A final remediation on 3 December 2026 retains schema v1 and the
committed T1 initial-epoch rule (one activation with any positive epoch).
For ordered record ordinals i and j, central admission and startup audit now
require at least j - i - 1 bytes between their ranges. SQLite connection,
transaction-start and commit storage faults are classified as
`storage_io_failure`; rollback cleanup preserves the original error.

On 3 December 2026, the owner accepted WP-2A within its offline synthetic T2
scope after an independent final-remediation review reported F01-F04 PASS,
58/58 focused tests and 22,242 additional coordinate checks passed. The
approved archive and digest are recorded in [project state](PROJECT_STATE.md).
Schema v1 and the WP2A-D08 dependency-gate boundary are unchanged. This
acceptance does not approve WP-2B or WP-2C, source admission, live transport,
host-crash durability, publication, N-08 or M5 closure.
