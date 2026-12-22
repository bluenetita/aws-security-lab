# BlueGuard — Engineering Lessons Learned

**Project status:** Discontinued experimental prototype

**Review date:** 22 December 2026

**Engineering context:** Kubernetes Security Monitoring on Amazon EKS

## 1. Purpose and scope

Active development of BlueGuard has ended.

BlueGuard was an experimental security monitoring laboratory built
around Amazon EC2, k3s, Zeek, restricted SSH ingestion, a FastAPI
application and a static web dashboard.

The project investigated network visibility, incremental telemetry
collection, controlled publication and the reliability of monitoring
data.

Its most important engineering result was the distinction between
application availability and trustworthy telemetry. The laboratory
observed successful application transfers with incomplete mirrored
traffic, and a healthy publication service serving stale monitoring
data.

This document preserves those findings for future engineering work,
particularly the design and evaluation of Kubernetes security
monitoring on Amazon EKS.

The historical results do not establish production readiness,
complete packet capture, validated detection efficacy or completed
AWS infrastructure decommissioning.

The previous product roadmap is discontinued.

## 2. Evidence and interpretation

This document uses two repository baselines.

| Reference | Commit | Scope |
|---|---|---|
| A | `5fbd8b65391c` | Original main branch documentation and November laboratory evidence |
| B | `195434d132ac` | Consolidated rc4 sources, later validation records and experimental development |

References marked A or B identify the commit containing the cited
material. File paths and line numbers refer to that revision.

At baseline A, the included application source was v0.2.0, while
the deployment documentation described v0.4.2-lab. Baseline B
contains subsequently recovered sources and additional experiments.

A source file at baseline B does not establish that the same file
was deployed during an earlier experiment.

The following evidence categories apply throughout this document.

- **Observed** means a result recorded in the historical laboratory
  evidence.
- **Derived** means a calculation based on recorded measurements.
- **Engineering inference** means an interpretation supported by the
  observations but not independently demonstrated.
- **Unresolved** means the available evidence is insufficient.
- **Proposed** means a recommendation for future work outside
  BlueGuard.

The retained evidence includes selected structured transcriptions,
example records, source code and validation reports. Complete packet
captures, original monitoring time series and full service journals
are unavailable in the reviewed repository.

No experiments were repeated during this documentation review.

Evidence:

- A — `README.md`, lines 66–70.
- A — `evidence/README.md`, lines 1–10.
- B — `docs/source-availability.md`, lines 9–45 and 91–101.
- B — `docs/experimental-results.md`, lines 27–36.

## 3. Historical architecture

The laboratory separated traffic observation, data acquisition,
storage, publication and presentation.

```text
EC2 workload
    |
    +-- Original application traffic --> HTTP destination
    |
    +-- Selected mirrored traffic
             |
             v
           Zeek
             |
       Connection logs
             |
     Incremental collector
             |
       Restricted SSH
             |
          Receiver
             |
        Private store
             |
          Publisher
             |
      Read-only snapshot
             |
       FastAPI and UI
```

Zeek observed selected traffic delivered through AWS Traffic
Mirroring using VXLAN.

The incremental Python collector processed connection logs and
rotated archives. It transferred batches through a restricted SSH
channel and advanced its checkpoint after a validated acknowledgement.

The receiver restricted permitted operations, validated incoming
JSONL records and deduplicated connections using their recorded
identity and timestamp.

A separate publisher validated the private store and atomically
replaced a bounded snapshot when its contents changed.

The application consumed that snapshot through a read-only
Kubernetes hostPath mount. FastAPI and the static interface shared
one container and one Pod.

Collection and publication were periodic. The browser also used
periodic polling.

The laboratory implementation had several important constraints.

- One application replica and node-local data.
- A receiver limit of 1 MiB per batch.
- A private store limited to 10 MiB and 10,000 records.
- No application-level end-user authentication or authorization.
- No demonstrated high-availability storage or recovery architecture.
- Seven synthetic dashboard alerts, separate from Zeek telemetry.

The restricted SSH channel and separation of writable and read-only
data were useful security controls. The number of independently
operated components increased the work required to diagnose
failures, maintain state and verify delivery.

Evidence:

- A — `docs/architecture.md`, lines 19–49 and 71–79.
- A — `docs/implementation.md`, lines 3–46.
- A — `docs/limitations.md`, lines 5–16.
- B — `docs/security.md`, lines 34–49.
- B — `blue-team/zeek/libexec/blueguard-zeek-collector`,
  lines 132–149 and 175–194.
- B — `infrastructure/blueguard-pipeline/control-plane/rootfs/usr/local/libexec/blueguard-zeek-publisher`,
  lines 85–116.

## 4. Traffic Mirroring and network visibility

### 4.1 Controlled HTTP transfers

The laboratory transferred a synthetic 5 MiB HTTP payload from an
EC2 worker to the control-plane host.

The original HTTP connection reached its destination directly.
Traffic Mirroring provided a selected copy to Zeek.

| Experiment | Date in 2026 | Rate limit | Worker outbound packets | Mirrored outbound packets | Outbound skipped | Inbound skipped | Zeek missed_bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| LIVE-AD-03 | 18 Nov | 256 KiB/s | 3,684 | 3,437 | 247 | 0 | 357,160 |
| LIVE-AD-04 | 18 Nov | 64 KiB/s | 3,685 | 3,682 | 3 | 1 | 4,344 |
| LIVE-AD-05 | 19 Nov | 32 KiB/s | Unknown | Unknown | Unknown | Unknown | 0 |

All three observed Zeek connections ended in state `SF`.

LIVE-AD-03 and LIVE-AD-04 recorded successful HTTP responses and
verified payload reception despite gaps in the monitoring path.

For LIVE-AD-05, the workload is described in the experiment
documentation. The retained Zeek result records zero missed bytes
for the observed connection. Corresponding AWS packet counters
are unavailable.

The 18 November record describes LIVE-AD-05 as planned.
The 19 November evidence records its subsequent execution.

Evidence:

- A — `docs/experimental-results.md`, lines 9–36.
- A — `evidence/2026-11-18/result.json`, lines 3–67.
- A — `evidence/2026-11-18/terminal-selected.txt`, lines 3–15.
- A — `evidence/2026-11-19/result.json`, lines 2–15.
- A — `scenarios/aws-http-mirroring/README.md`, lines 3–14.

### 4.2 Derived outbound skip fractions

The recorded outbound counters give the following ratios.

| Experiment | Calculation | Derived fraction |
|---|---|---:|
| LIVE-AD-03 | 247 / 3,684 | 6.705% |
| LIVE-AD-04 | 3 / 3,685 | 0.081% |
| LIVE-AD-05 | Insufficient counters | Unknown |

These percentages describe the recorded outbound counters only.
Inbound skips require their own denominator.

The retained evidence does not provide complete raw time series
for independently verifying measurement-window alignment or
isolating all traffic contributing to each counter.

### 4.3 TCP stream reconstruction

AWS mirror counters and Zeek stream reconstruction describe
different stages of the observation process.

| Experiment | AWS outbound skipped bytes | Zeek missed_bytes |
|---|---:|---:|
| LIVE-AD-03 | 373,462 | 357,160 |
| LIVE-AD-04 | 4,542 | 4,344 |

The values cannot be substituted for each other.

Zeek `missed_bytes` describes gaps reported during connection
analysis. It does not provide a complete packet-loss measurement
for the monitored environment.

A connection ending in state `SF` can still contain reconstruction
gaps.

The result `missed_bytes=0` in LIVE-AD-05 establishes that Zeek
reported no missing bytes for that connection. It does not establish
complete packet capture, independent payload integrity, or a
generally safe transfer rate.

**Engineering inference.** Detection logic that depends on
reconstructed application content may have incomplete evidence
when the monitoring path loses traffic.

### 4.4 MTU and capture diagnostics

A separate inspection on 24 November recorded an MTU of 9,001
bytes on the worker, control-plane host and Zeek sensor.

The inspection also recorded zero interface receive drops on
the sensor and zero drops on the inspected UDP socket.

Selected CloudWatch observations reported zero skipped mirror
bytes during the documented intervals.

These observations belong to a later diagnostic inspection.
They cannot establish the conditions of the earlier transfers.

VXLAN encapsulation overhead and jumbo-frame handling remain
relevant diagnostic hypotheses. The project did not complete a
controlled MTU comparison capable of establishing causation.

The lower transfer rates coincided with fewer observed gaps.
Three transfers under different conditions do not establish a
causal relationship or a reliable operating threshold.

Evidence:

- B — `docs/experimental-results.md`, lines 61–72.
- B — `evidence/2026-11-24/result.json`, lines 4–55.

### 4.5 Engineering lesson

A monitoring architecture needs independent evidence for the
following stages.

1. Traffic generated by the source.
2. Successful delivery to the application destination.
3. Traffic selected and copied by the observation mechanism.
4. Traffic received by the sensor.
5. Traffic successfully reconstructed and analyzed.
6. Events delivered to the monitoring platform.

Future experiments should use controlled workloads, synchronized
observation windows and independent receiver confirmation.
Missing measurements should remain explicitly unknown.

## 5. Telemetry quality and service availability

### 5.1 Historical observation

The rc4 release assessment on 24 November 2026 demonstrated
that publication health and data freshness can diverge.

| Indicator | Recorded observation |
|---|---|
| Final application readiness | 1/1 replica Ready |
| Publisher status | `healthy` |
| Age of last successful publisher execution | 37 seconds |
| Snapshot age | 2,319 seconds |
| Latest event age | 2,459 seconds |
| Age of last accepted batch | 2,374 seconds |
| Snapshot record count | 11 |
| Aggregate missed_bytes | 9,136,929 |
| Overall telemetry quality | `degraded` |
| Capture fidelity | `gaps_observed` |
| Sensor connectivity | `unknown` |

The quality response and final Kubernetes readiness observation
were recorded approximately one minute apart.

The publisher could successfully validate unchanged data without
replacing the snapshot. Its heartbeat therefore provided evidence
of publisher execution independently of data acquisition.

The aggregate missed bytes belonged to the available snapshot.
The evidence does not associate those gaps with a specific recent
interval or attribute them to the individual HTTP experiments.

Evidence:

- B — `evidence/2026-11-24/result.json`, lines 83–147.
- B — `docs/experimental-results.md`, lines 74–82.
- B — `docs/implementation.md`, lines 71–75.
- B — `docs/telemetry-quality.md`, lines 3–25 and 39–51.

### 5.2 Quality Gate design

The rc4 Telemetry Quality Gate combined three independent inputs.

| Input | Historical laboratory threshold |
|---|---|
| Snapshot and latest-event freshness | 900 seconds |
| Publisher success | 300 seconds |
| Last accepted ingestion batch | 900 seconds |

The evaluation also considered record availability, completeness
of the missed-byte fields and their aggregate value.

The policy applied the following precedence.

| State | Interpretation |
|---|---|
| `critical` | Fresh snapshot with complete gap evidence and positive missed bytes |
| `degraded` | At least one stale component, unless critical takes precedence |
| `unknown` | Insufficient evidence without a higher-priority condition |
| `healthy` | Fresh, nonempty data with complete gap evidence, no observed gaps, a healthy publisher and recent ingestion |

Capture fidelity remained a separate result.

The component reads were not one atomic transaction. Historical
gaps could remain visible in an otherwise stale snapshot, and
inactivity could produce stale data even when a host was functioning.

The Quality Gate did not directly verify sensor connectivity.

Evidence:

- B — `applications/blueguard-api/app/telemetry_quality.py`,
  lines 52–159.
- B — `applications/blueguard-api/tests/test_telemetry_quality.py`,
  lines 78–114.
- B — `docs/telemetry-quality.md`, lines 7–25.

### 5.3 Engineering lesson

Future monitoring systems should expose separate indicators for:

- Source availability and authorization.
- Collection success.
- Transport and ingestion progress.
- Publication success.
- Latest event time.
- Observed gaps and incomplete evidence.
- Retention and capacity exhaustion.

An empty observation interval requires sufficient evidence to
distinguish inactivity from missing telemetry.

A successful publication should update the publisher's own
health indicator without implying that new events were collected.

Freshness thresholds should follow the workload, collection
schedule and expected event frequency.

## 6. Functional overlap with Wazuh

### 6.1 Evaluation approach

BlueGuard implemented several functions commonly considered
when designing a centralized security monitoring architecture.

The following matrix identifies Wazuh components to evaluate
before developing additional custom services.

All external product capabilities and replacement guarantees in
the candidate column remain **UNVERIFIED** for the target
environment unless explicitly supported by the laboratory
observations below.

| BlueGuard function | Historical implementation | Wazuh capability to evaluate | Required validation |
|---|---|---|---|
| Network observation | Zeek connection and protocol analysis | Collection of Zeek-generated logs | Preserve required fields, timestamps and gap indicators. Determine where packet analysis remains necessary. |
| Incremental collection | Python collector with rotation handling, SSH and acknowledgements | Agent Logcollector and forwarding | Exercise rotation, interrupted delivery, restart, duplicate records and delayed delivery. |
| Receiver | Restricted commands, validation, deduplication and private persistence | Manager ingestion and event processing | Establish source identity, malformed-input handling, replay semantics and persistence guarantees. |
| Publisher | Validated atomic snapshot replacement | Event forwarding and indexing pipeline | Measure visibility delay, recovery after interruption and consistency of published data. |
| Read-only snapshot | Bounded local dataset | Indexer queries and access controls | Verify retention, least privilege, raw-event availability and query completeness. |
| FastAPI | Read-only queries and telemetry quality evaluation | Indexer or management APIs and derived indicators | Verify data availability, freshness, authorization errors and contradictory observations. |
| Web interface | Local monitoring views and an offline imported-alert workspace | Wazuh Dashboard investigation workflows | Confirm event provenance, investigation context and distinction between stale data and an empty result. |
| Endpoint counters | NTC-01 local Linux interface statistics | Existing endpoint telemetry and agent transport | Determine which counters are available, their semantics and the remaining collection requirements. |

A functional overlap identifies an opportunity for evaluation.
It does not establish equivalent behavior or justify removing
an independent source of network evidence.

Evidence for the BlueGuard implementation and design alternatives:

- B — `docs/architecture.md`, lines 46–82 and 130–151.
- B — `docs/decisions.md`, lines 112–130, 165–166 and 693–714.
- B — `tests/host_pipeline/test_receiver.py`, lines 20–25.
- B — `tests/host_pipeline/test_ingester.py`, lines 38–88.
- B — `tests/host_pipeline/test_publication.py`, lines 51–80.
- B — `README.md`, lines 16–33.
- B — `applications/blueguard-api/app/imported_alerts/provider.py`,
  lines 1–10.

### 6.2 Historical Wazuh experiments

The project investigated imported-alert contracts, Indexer
observations and a separate Source Connector design.

The historical Indexer assessment reported the enumeration of
198 documents and successful projection of 198 documents within
its defined scope.

These results did not establish complete Manager stream coverage,
durable source identity or operational source admission.

The experimental source-connector and central-ingestion modules
implemented synthetic local and central persistence. Their supported
scope excluded production transport, real Manager admission and
complete acknowledgement and retirement processing.

The imported-alert API had no configured operational source by
default. The F-02 interface supported a separate offline fixture
preview.

The project did not demonstrate an end-to-end operational Wazuh
detection and ingestion pipeline into BlueGuard.

Evidence:

- B — `docs/verification.md`, lines 1040–1071.
- B — `blue-team/wazuh/README.md`, lines 3–17.
- B — `infrastructure/blueguard-pipeline/source-connector/README.md`,
  lines 1–19 and 42–63.
- B — `infrastructure/blueguard-pipeline/central-ingestion/README.md`,
  lines 1–8.
- B — `applications/blueguard-api/app/imported_alerts/provider.py`,
  lines 1–10.

### 6.3 Native endpoint telemetry

NTC-01 was a separate, one-shot POSIX Shell proof of concept
for Linux interface counters.

It read selected kernel statistics without packet capture,
additional language runtimes or network transmission.

Its purpose differed from that of the historical SSH collector.

| Property | Zeek SSH collector | NTC-01 |
|---|---|---|
| Input | Zeek connection logs | Linux interface counters |
| Execution model | Periodic incremental processing | One-shot observation |
| Implementation | Python | POSIX Shell |
| Transport | Restricted SSH | None |
| Primary objective | Deliver connection records | Observe local interface statistics |

Kernel counter readings were not atomic across all attributes.
Counter changes alone could not establish packet capture
completeness or reliable end-to-end delivery.

Limited functional observations were recorded on Ubuntu and
Rocky Linux configurations. General distribution support,
resource qualification and direct RHEL validation remained open.

### 6.4 Synthetic Wazuh transport observation

On 14 December 2026, a bounded laboratory observation recorded
two synthetic NTC-01 records through the existing Wazuh
Agent and Manager path.

| Indicator | Recorded observation |
|---|---|
| Matching records | 2 |
| Received record size | 694 UTF-8 bytes each |
| Observation window | 60.054 seconds |
| Observed duplicates | 0 |
| Observed dedicated alerts | 0 |
| Counter continuity | Unknown |
| Reliable average rates | Unavailable |

Offline validation established byte equality with the approved
synthetic records after removal of the original terminal line feed.

A separate operator-reported decoder test recognized JSON and
matched an existing level-zero rule.

The observation did not establish authenticated endpoint identity,
general delivery guarantees, sustained throughput, crash recovery,
complete indexing or production detection behavior.

Receiving an event, decoding it, generating an alert, retaining it
and making it available for investigation are separate outcomes.

Evidence:

- B — `blue-team/native-endpoint/README.md`, lines 33–65.
- B — `blue-team/native-endpoint/ntc-01.sh`, lines 224–227.
- B — `docs/ntc-wazuh-feasibility-03.md`, lines 3–67 and 85–103.
- B — `docs/ntc-03b3-rocky-linux-validation.md`, lines 1–8.
- B — `docs/ntc-03b4-mem03b-validation.md`, lines 43–63.

## 7. Recommendations for Kubernetes monitoring on Amazon EKS

The BlueGuard laboratory used k3s on EC2. It did not validate
an Amazon EKS deployment.

The following recommendations are proposed acceptance criteria
for future Kubernetes security monitoring assessments on Amazon EKS.
Product features, permissions, availability and pricing require
verification against the selected environment.

### 7.1 Monitoring coverage

| Monitoring objective | Candidate evidence source | Coverage question | Proposed acceptance check |
|---|---|---|---|
| Administrative activity | EKS audit, API server and authenticator logs | Which identities, actions and authorization outcomes are observable? | Trace an approved test change and a denied request through the selected logs. |
| Workload activity | Kubernetes events and application logs | Can a workload event be associated with the correct application and execution context? | Correlate a controlled restart with a known application event. |
| Endpoint monitoring | Existing agents and supported node telemetry | Which node types and execution environments expose the required observations? | Record supported, unsupported and inaccessible sources explicitly. |
| Network visibility | Flow metadata and selected network analysis | Which flows and protocol details remain observable? | Compare a controlled transfer against independent source and destination observations. |
| Detection fidelity | Decoded events, rules and alerts | Does the expected event produce the intended security outcome? | Compare generated events, received records and expected alerts separately. |
| Telemetry quality | Source health, ingestion progress and event timestamps | Can missing data be distinguished from inactivity? | Exercise an empty interval, delayed delivery and an authorized collection interruption. |
| Infrastructure lifecycle | Resource inventory and billing evidence | Can every created resource and associated cost be accounted for? | Reconcile the approved inventory before provisioning and after teardown. |

### 7.2 Security architecture

The monitoring design should:

- Identify every trust boundary between sources, collectors,
  transport, storage and analyst access.
- Use dedicated identities with the minimum required permissions.
- Separate acquisition credentials from presentation services.
- Restrict access to sensitive logs and network metadata.
- Validate authorization failures and credential rotation.
- Define retention and deletion requirements before collection.
- Verify network isolation independently of service discovery
  and application readiness.
- Record unsupported sources and incomplete observations.

BlueGuard's private service and restricted SSH arrangements
provided useful laboratory boundaries. Its lack of application
authorization and dependence on one host limit direct reuse.

Evidence:

- A — `docs/architecture.md`, lines 71–79.
- B — `docs/security.md`, lines 34–51 and 121–131.
- B — `docs/limitations.md`, lines 88–105.

### 7.3 Avoiding unnecessary custom components

Evaluate existing monitoring services and supported integrations
before introducing another collector, receiver, database, API or
dashboard.

A custom component should have a documented justification covering:

1. The specific monitoring requirement.
2. The existing alternatives evaluated.
3. The demonstrated functional or security gap.
4. The expected operational and resource costs.
5. Ownership, maintenance and recovery responsibilities.
6. Acceptance criteria and a removal strategy.

The most transferable BlueGuard design principle is the explicit
measurement of telemetry quality across independent stages.

## 8. Cost and infrastructure lifecycle

The historical laboratory required EC2 resources, network
mirroring, sensor processing, storage, periodic services and
operator-managed access.

The repository identifies Traffic Mirroring as a billable
laboratory resource and warns that stopped compute instances
can leave storage and other resources allocated.

The historical start and stop helpers covered three EC2 roles.
The separate Wazuh role required independent inventory management.

A successful shutdown observation did not establish the permanent
removal of every resource.

The following cost categories should be evaluated before future
monitoring experiments.

| Category | Information required |
|---|---|
| Compute and cluster operation | Resource types, duration and applicable service charges |
| Traffic Mirroring | Current regional pricing, billing units, enabled scope and duration |
| Network processing | Applicable traffic and transfer charges |
| Security telemetry | Collection, ingestion, indexing and query volume |
| Storage | Retained logs, volumes, snapshots and retention duration |
| Monitoring components | Sensor resources, agent overhead and operational maintenance |

**Illustrative estimate for continuous monitoring.** One source
interface enabled continuously for 30 days represents
1 × 30 × 24 = **720 interface-hours**. If the applicable hourly rate
per enabled source interface is *r*, the estimated mirroring cost
alone is **720 × r**. Verify the regional rate and billing rules
before using this model. Account separately for the other cost
categories above.

No current AWS price, invoice total or final decommissioning
cost has been established by this review.

Future experiments should define an approved spending limit,
an owner, a completion date and a teardown procedure before
provisioning.

The teardown record should include the resources created,
resources intentionally retained, unresolved dependencies and
the outcome of billing reconciliation.

Evidence:

- A — `docs/operations.md`, lines 7 and 38–71.
- A — `README.md`, lines 90–96.
- B — `docs/source-availability.md`, lines 69–70.
- B — `docs/limitations.md`, line 105.

## 9. Remaining limitations

The discontinued project leaves several questions unresolved.

- The precise causes of the observed mirror losses.
- The effect of MTU and encapsulation under controlled conditions.
- Capture completeness across representative workloads.
- Sustained throughput and resource consumption at scale.
- A fresh, independently timed end-to-end trace from mirrored
  traffic to browser presentation for the rc4 release.
- Operational Wazuh source admission and delivery continuity.
- Complete process and host failure recovery.
- General qualification of the native endpoint collector.
- Reproducible infrastructure provisioning and application builds.
- Current AWS resource inventory and final billing reconciliation.

These limitations define the boundaries of the historical
evidence. They do not constitute a continuing BlueGuard
development backlog.

## 10. External references for future verification

The following references are starting points for evaluating
future architectures. Their applicability must be checked against
the selected product versions, AWS region and configuration.

- [Wazuh architecture](https://documentation.wazuh.com/current/getting-started/architecture.html)
- [Wazuh log data collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/index.html)
- [Amazon EKS control plane logging](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)
- [Amazon VPC pricing](https://aws.amazon.com/vpc/pricing/)

These external references are separate from the historical
BlueGuard evidence.

## 11. Conclusion

BlueGuard demonstrated that an operational monitoring application
can present incomplete or stale observations.

Reliable security monitoring requires evidence of source coverage,
collection, transport, processing, retention and detection behavior.

Future Kubernetes monitoring work should prioritize measurable
coverage, explicit uncertainty, least privilege, controlled costs
and the reuse of qualified components.

BlueGuard development is discontinued. The repository is retained
as an engineering reference.
