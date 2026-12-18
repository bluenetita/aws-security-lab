# Known limitations and work remaining

**NTC-03B4 MEM-03B Ubuntu trial (18 December 2026):** The
[sanitized validation record](ntc-03b4-mem03b-validation.md) covers two
failed or incomplete experiments and one internally consistent R2.2 success.
Local hashes for 94 files and the three inner manifests match, but origin and
transfer provenance are unauthenticated. R2.2's 311296-byte peak and
626-microsecond CPU value include launcher/helper/true; its 230 ms event
interval is not collector duration or a deadline guarantee. Raw leaf inode,
process and event snapshots and independent timing were not transferred.
Matching shared-controller snapshots do not establish whole-host isolation.
The operator reports no residual units or cgroups; transferred manager
output supports unit absence only at one query point. Repeatability,
failure-path cleanup, RHEL and Rocky qualification and NTC-01 suitability
remain unverified. Calibration and raw capture require separate authorization;
`native.sh` remains disabled.

**NTC-03B2 native functional smoke pilot (9 December 2026):** The operator
reports 4/4 successful native calls on one Ubuntu 24.04.4 LTS VM with an
unsigned Mainline 6.9.9 kernel. NTC-02 produced 16 qualified deltas from
exactly one temporal pair, T03–T04, across two interfaces; the central
validation wrapper independently checked their arithmetic and same boot
identity. This establishes a narrow laboratory functional observation, not
Ubuntu distribution support. The original image provenance was not independently
verified. Four calls in separate windows do not provide statistical
performance acceptance; reported maximum RSS is not calibrated aggregate
process-tree memory. There is no execution authenticity guarantee, runtime
syscall trace or complete no-network/no-write proof, packet capture
completeness, loss measurement or Zeek reconciliation. Detailed postflight
inventory and cleanup proof do not follow from the operator-supplied postflight
observations: unchanged kernel, UID/GID, observed capabilities and AppArmor
context; same observed interfaces; available sysfs/procfs; and no recorded
monitor PID/PGID groups observed. The private evidence directory had mode 700
and retained 33980 bytes; deletion was not reported. RHEL and Rocky Linux
remain untested. See the [NTC-03A gate map](ntc-03a-enterprise-linux-validation.md).

**NTC-02 offline source implementation (7 December 2026):** Counter deltas are
conditional arithmetic observations, not proof of uninterrupted counter or
interface continuity. Same-name and same-index ABA recreation, network
namespace changes, source tampering, non-atomic sampling and undetected clock
steps remain unresolved. No average rates, packet-loss percentage, Zeek
comparison, freshness, capture fidelity or coverage assurance is produced.
The one-hour bound is an offline evaluation policy, not a sampling guarantee.
The newer NTC-CI-01 baseline includes native endpoint synthetic tests in CI;
those tests do not establish native distribution compatibility.
NTC02-F02 remediation rejects cross-name stable `ifindex` collisions for
delta evaluation within either sample; it cannot detect every interface
recreation or namespace switch. Aggregate complete/partial/unknown/unavailable
describes arithmetic availability only.

**NTC-01 offline candidate (7 December 2026):** Linux sysfs counters are
sequential, non-atomic observations with driver and virtual-interface
semantics; a stable pre/post index pair cannot exclude undetected ABA
recreation. There is no counter-delta continuity, physical-wire proof,
packet-loss estimate, capture-completeness or coverage percentage. The
collector has no ingestion, authentication, deployment or installation.
One operator-supplied Ubuntu Mainline-kernel pilot observed utility
availability and unprivileged access; standard Ubuntu GA, RHEL and Rocky
qualification and operational impact remain unverified. Endpoint evidence
can be spoofed on a compromised host. See the [schema](../blue-team/native-endpoint/schema-v1.md).

The NTC-01 remediation bounds reads to 65 bytes and rejects non-regular
attributes, including a FIFO fixture, before opening them. A file-type
check cannot eliminate symlink races or uninterruptible kernel I/O stalls;
no absolute wall-clock execution deadline is claimed. The five-second test
deadline is a harness control, not a collector runtime guarantee. Timestamp
order can reverse after a clock adjustment, with no duration inferred.
The test environment has no BusyBox or `strace`; shell portability outside
the tested dash and Bash POSIX mode and network system calls remain
unverified. Distribution support and resource impact remain open.

**F-02 reviewed implementation (4 December 2026):** The previously documented
absence of an imported-alert UI applies to the committed M4 baseline. This
source change provides the read-only UI and an isolated offline
fixture preview. It does not configure a real imported source, prove Wazuh
acquisition, add authentication, resolve unsigned page-token/log exposure,
or establish deployment. The older M4 limitation rows below retain their
dated baseline scope; these remaining integration and assurance risks persist.
The 3 December refinement fixes the reviewed F02-F01/F02-F02 presentation
failures in local source and executable simulated-DOM checks. The owner reports
completing manual browser acceptance and accepting the refined desktop design;
the agent's local automation did not independently exercise a real browser.
The mode marker is same-origin UI
context, not an authentication or source attestation mechanism.

| Priority | Area | Current limitation | Required work |
|---|---|---|---|
| High | Reproducibility | CI built the consolidated rc4 application image at `caa8ce1`; bit-for-bit image reproducibility, reproducible provisioning and fresh end-to-end AWS validation remain unverified | Pin dependencies and base digest; establish reproducible provisioning and test image reproducibility |
| High | Ingestion capacity | Receiver limited to 1 MiB per batch and 10 MiB/10,000 stored records | Durable storage, retention and saturation alerts |
| High | Collector continuity | M3.3 detects tested truncation/refill and multi-batch rewrites, but its persisted anchor covers only the preceding 4096 bytes; changes outside checked ranges or between checks can escape detection. ACKed batches can replay after a failed validation or save. CI run `45812342775` is reported successful on `906a865`, but detailed test counts remain unverified. | Review remaining races, bounded replay/capacity behavior and operator rollback procedure; validate in an authorized host environment |
| High | Detection | Seven demo alerts are synthetic; no Zeek/Wazuh detection pipeline integrated | Detection rules, enrichment and correlation with test evidence |
| High | App security | No end-user authentication, authorization, tenant isolation or namespace NetworkPolicies | Identity, RBAC, network segmentation, audit trail |
| High | M4 imported-alert API | Committed offline read-only routes at `4da1fef` have no configured source by default. Tokens are unsigned and reconstructable for valid filters, limits and eligible boundaries; query values and tokens could appear in access logs during future integration. The 10 MiB serialized-generation cap does not bound process RSS. No live Wazuh acquisition, durable publication/recovery, or imported-alert UI exists. | Scoped M4-R05/R06/R07 risk acceptance applies only to the private, default-unconfigured offline lab. Before real-source integration, review access/network controls and log redaction, measure representative and boundary-load memory, then validate source identity/completeness and implement durable publication, retention and recovery in M5. The UI remains required for Technical Alpha. |
| High | M5 Source Connector admission | WP-1A.2 adds only offline synthetic T1 atomic assignment, archive, pending membership and coverage. Version 1 stores are refused without migration. Synthetic witnesses are bounded to 1 MiB, 10,000 complete ranges and 200,000 range-JSON characters; this is not a real Manager retention rule. T1 still aggregates bounded stored payload bytes per transaction; peak RSS and maximum-capacity throughput are unmeasured. Logical record/byte caps do not reserve disk or journal space; the witness archives digest/ranges rather than all segment bytes. Full local rollback and same-owner tampering remain undetectable. Manager schema, rotation, provenance, retention and least-privilege readability are unproven. WP-1A.2 itself has no central delivery or receipt; the separate WP-2A slice adds only offline synthetic T2. Local-only unacknowledged records cannot be proved complete by a central witness after restore. | Complete independent review, M5.1 feasibility, M5.2 security and M5.3 durability review. Design migration and later central protocol separately; prove source continuity, capacity and N-08 process/host crash recovery before live integration. |
| High | Full E2E proof | Stored telemetry and recent accepted batch verified; no timed fresh UID trace to browser retained for rc4 | Controlled trace with cleanup of test session |
| Medium | Availability | One Pod, node-local images and `hostPath` on Control Plane | Registry, persistent storage, failover, recovery testing |
| Medium | Quality policy | Snapshot-wide gap aggregation; stale historical gaps; component reads not atomic; unknown sensor connectivity | Windowed/connection-level assessments, stronger consistency and independent sensor health |
| Medium | AWS observability | Manual CloudWatch measurements only; no automated AWS collector | rc5; explicit no-data, partial-data, no-session and error states |
| Medium | Packet observation | Missing mirrored packets and gaps have been observed; one zero-gap connection is not universal proof | Further controlled tests as needed, not an assumption of complete capture |
| Medium | UI QA | Three rc4 UI smoke tests serve assets and verify HTML/headers; no automated browser test suite; manual refresh not independently confirmed in retained outputs | Functional browser tests incl. refresh, error and timeout paths |
| Medium | Build/CI | Historical run #3 passed on `caa8ce1` per the project owner. Run #7 passed on `a2fee23` with verified step conclusions, but detailed logs returned HTTP 403 and actual CI test counts remain unverified. The original incremental image inherits rc3 dependencies; the `httpx`/`TestClient` `StarletteDeprecationWarning` remains. | Pin base digest and transitive dependencies, resolve the warning, and assess image scanning/provenance |
| Medium | Recovered host components | The M3.3 host pipeline has 41 passing local synthetic regression tests and owner-reported independent collector review; live service behavior and a fresh full-path trace remain unverified | Separately authorized host/full-path verification with recorded results |
| Medium | Zeek policy validation | The M3.4 Zeek 9.0.1 suite passes 59 local offline tests, including BG-BUG-003 recovery and native JSON schema checks, but is not in CI. Synthetic tests do not prove detection efficacy or complete capture. Default-limit profile memory and performance are unmeasured. | Integrate an approved CI runtime and measure resource behavior with controlled data no later than M6 Detection Pack acceptance |
| Medium | Adaptive baseline retention | A 60-minute laboratory inactivity interval can discard useful history or keep capacity blocked; a newly blocked identity can enter only on a later callback after the expiration barrier. Capture gaps or absent finalized connections can make observed inactivity misleading. | Calibrate TTL, limits and response under representative capture and load before operational claims |
| Medium | Operations | Running EC2 and mirror sessions can incur charges; shutdown verified on 25 November | Inventory, budget alerts and approved cleanup |

WP-2A adds a separate synthetic central SQLite T2 receiver with complete
envelope and receipt persistence. There is still no production delivery
worker, local T3 acknowledgment/retirement, publisher, real authentication
or transport, restore reconciliation, or admitted Manager source. Its
logical caps include fixed row-field charges and enabled-principal revocation
reserve but are not disk or journal quotas; peak RSS, throughput, host-crash
behavior and full rollback detection are unverified. A compact witness
reference cannot prove omitted source bytes or ranges or verify semantic
fingerprint correctness. Schema v1 supports one initial synthetic epoch per
namespace; rotation is deferred. Independent WP-2A review passed only the
offline synthetic T2 scope; M5.1–M5.3 and N-08 remain gates.

## M3 readiness disposition and release gates

The M3 decision is **CONDITIONAL GO for offline M4 Wazuh Alert Contract work**.
The table above retains technical debt; the gate map below states when each
remaining risk must be resolved or explicitly accepted. Offline contract
design uses local source, synthetic fixtures and no live service, so the
absence of a fresh AWS trace does not block that narrow work.

| Risk or missing capability and evidence | Blocks offline M4? | Proposed milestone or release gate |
| --- | --- | --- |
| Zeek tests passed 59/59 locally but are absent from CI; run #7 cannot validate detector behavior. CI logs returned HTTP 403, so actual CI test counts remain unverified. | No | Integrate reproducible Zeek policy regression execution and inspect attributable results no later than M6 Detection Pack acceptance. |
| Adaptive limits have focused saturation tests but no default-limit memory or performance measurements; the 60-minute TTL and detector thresholds are laboratory settings. | No | Measure and calibrate limits, TTL and thresholds under controlled representative load by M6 Detection Pack acceptance; retain candidate/uncertainty language until then. |
| Historical Traffic Mirroring gaps and missing packets show that capture completeness is unproven. Offline PCAP and event tests do not measure live coverage. | No | Quantify mirror scope and loss before live M5 acceptance; carry quality uncertainty into M6 detection claims. Never infer universal completeness from one trace. |
| No fresh timed rc4 event-to-browser or corrected collector/Adaptive live trace exists; M3 changes have not been deployed to AWS. | No | Require separately authorized controlled end-to-end evidence before claiming live M5 integration or M6 detector effectiveness. |
| Receiver storage and batches are bounded; collector ACK/replay can duplicate records and continuity evidence covers only a 4096-byte prior anchor. Local 41/41 tests do not establish exactly-once delivery. | No | Specify bounds, cursor, replay, retention and explicit failure states in M4; exercise live failure/recovery and saturation before M5 acceptance; durable retention by M8. |
| Reproducible provisioning, base digest, transitive dependency pinning and bit-for-bit image reproduction remain unverified despite successful CI builds; the `httpx`/`TestClient` deprecation warning remains. | No | Use a reviewed, approved environment for live M5; require reproducible installation, dependency provenance, warning resolution and rollback by M8 Product MVP gate. |
| API lacks end-user authentication, authorization and security-action auditing; historical `ClusterIP` access does not provide pod isolation. | No, for offline design with synthetic data | Define preliminary threat model and internal-access requirements before live M5; implement and test auth, server-side RBAC, audit and customer network controls by M8, before any pilot. |
| Ownership, licensing and third-party provenance for reference material remain undecided; no import is authorized by M3. | No, if M4 uses independently authored fixtures and contracts | Resolve before any reference-code reuse or affected M6 pack implementation, and before M9 third-party distribution. |
| P-01/P-02 and scoped offline portions of P-04/P-05/P-06 have individual M4 dispositions. P-03's Indexer interface is a historical candidate; SC-D01–SC-D10 prioritize a Source Connector candidate awaiting M5.1 feasibility and later operational admission. P-07 through P-09 remain open and product-wide approval is not implied. | No | M4 formal closure was approved on 30 November 2026; approve preliminary access/retention requirements before live M5 and settle remaining Product MVP decisions by M8. |
| Live Wazuh alert ingestion is not implemented; the seven rc4 demo alerts remain synthetic. Committed M4 read-only imported routes use injected synthetic test publications and return 503 by default. | No | Validate a least-privilege live feed and durable recovery in M5; complete the imported-alert UI within Technical Alpha and candidate detection context in M6. |
| One Pod and host-local images/storage provide no HA; Quality Gate observations are snapshot-wide and not atomic; independent AWS/source health collection is absent. | No | Define source-specific states in M4; validate independent source Assurance by M7; address storage, HA, recovery and application monitoring by M8. |
| UI checks are HTTP/static smoke tests, not full browser interaction; operational cost and cleanup evidence are historical. | No | Add internal workflow/browser evidence by M7; require approved inventory, budget and cleanup controls before live M5 operations. |

Live integration is **not ready** without the M4 contract, a selected Wazuh
version/API and least-privilege credentials, approved environment, threat and
retention requirements, and controlled failure and end-to-end evidence.
Production deployment is **not ready** without the M8 security, persistence,
reproducibility and customer-access gates, plus applicable legal approval.

No claim of production readiness, guaranteed delivery, zero packet loss, attack detection or customer isolation is justified by the recorded results.
