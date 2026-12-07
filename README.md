# BlueGuard — AWS Network Security Monitoring Lab

The [NTC-02 offline evaluator](blue-team/native-endpoint/ntc-02-contract.md)
compares NTC-01 samples using exact decimal counter deltas. It makes no
counter-continuity, capture-coverage or deployment claim.

The offline [NTC-01 native endpoint proof of concept](blue-team/native-endpoint/README.md)
provides read-only Linux interface counter evidence for future M7 Assurance
Evolution. It has no installation, transport or integration with existing
Zeek, Wazuh, API or dashboard paths.

BlueGuard is an experimental network-telemetry platform built on **Amazon EC2, k3s Kubernetes and Zeek**. It demonstrates packet mirroring, secure incremental ingestion of Zeek connection records, telemetry-quality assessment and HTTP-based visualization in a containerized dashboard.

**Scope:** controlled cybersecurity laboratory. The recorded evidence does **not** establish a production SIEM, intrusion-detection engine, managed SOC service or customer-ready application.

## F-02 imported-alert WebApp — consolidated 4 December 2026

The reviewed F-02 frontend adds a read-only imported-alert
workspace backed by the existing M4 API. Its normal runtime has no configured
imported source and displays that state explicitly. An isolated loopback-only
fixture preview can be started for interaction; every sample is labeled
**Offline Fixture**, and independently observed source health remains unknown.
The prior synthetic overview, Zeek connection view and Telemetry Quality Gate
remain accessible. This source-level UI work has no live Wazuh feed or verified
deployment. See the [application preview instructions](applications/blueguard-api/README.md#f-02-local-ui-preview)
and [project state](docs/PROJECT_STATE.md) for validation provenance.

The 3 December refinement compacts the alert workspace, adds severity-based
local iconography and a wider structured investigation panel, and fails closed
when its same-origin UI provenance marker cannot be verified. Failed refreshes
clear current assurance and pagination. The owner reports completing the
desktop visual and manual browser acceptance checks; this does not establish
deployed behavior.

## Implementation status — 24 November 2026

| Component | Verified implementation | Status |
|---|---|---|
| AWS networking | VPC/subnet, EC2 nodes, Security Groups, temporary Traffic Mirroring | Validated in controlled tests |
| Kubernetes | One API Deployment/Pod and private ClusterIP Service; node-local image | **v0.5.0-rc4 deployed and healthy** at 18:41:45 UTC |
| Zeek | UDP/VXLAN capture, JSON connection logs, compressed archives | Verified; capture completeness is not guaranteed |
| Ingestion | Incremental collector, restricted SSH receiver, deduplication, checkpoint and retry; batch receipt | Verified; latest recorded batch contains 5 new records |
| Publishing | Periodic systemd publisher, validated JSONL snapshot, atomic replacement, read-only volume | Verified; heartbeat healthy at release check |
| Telemetry Quality Gate | Snapshot freshness, publisher and ingestion health, observed TCP gaps | **Implemented and deployed in rc4** |
| AWS CloudWatch integration | Historical manual metric queries; automated collector and endpoint planned | **Planned for rc5; not implemented** |
| Wazuh | Dedicated EC2 resource; no validated BlueGuard integration | **Not integrated** |

The rc4 Canary was removed after promotion; the main Pod was Ready (1/1) with zero restarts. Both rc3 and rc4 images were retained for rollback. This is a historical checkpoint, not a live health feed. The earlier four-instance shutdown record predates this release; no end-of-day AWS shutdown or mirror-session inventory was verified on 24 November.

## M4 offline imported-alert implementation — 30 November 2026

Committed implementation `4da1fef` on `feat/m4-wazuh-alert-contract` adds a
versioned imported-alert contract, strict synthetic-fixture normalization,
logical in-memory generation/cursor consistency, source-state modeling, and
separate read-only list, detail and source-state API routes. The runtime has no
configured imported source by default, so the new routes return 503. The seven
dashboard alert examples remain synthetic. At that M4 commit there was no
imported-alert UI; live Wazuh acquisition, durable publisher and crash recovery
remain absent after F-02.

The project owner supplied successful BlueGuard CI #9 logs for implementation
commit `4da1fef`: 176 indexed checksums, 41 host tests, 141 application tests
with 87 subtests, QA and application image builds, and Kustomize checks passed.
The 59 Zeek policy tests are separate local offline evidence and do not run in
CI. Scoped M4 offline acceptance and the mandatory M5 source-selection and
durability gates are recorded in [architecture decisions](docs/decisions.md)
and the [product roadmap](docs/product/PRODUCT_ROADMAP.md). Documentation
closeout was committed at `174e345`, and the owner formally closed M4 on
30 November 2026. CI #10 run and step conclusions were verified separately;
detailed counts remain owner-reported. M5 implementation and live operations
are not authorized by M4 closure.

## WP-1A.1 offline Source Connector foundation — 2 December 2026

The owner separately authorized a narrow offline WP-1A.1 slice. A new
[host-side local module](infrastructure/blueguard-pipeline/source-connector/README.md)
defines the synthetic SQLite schema, exclusive local owner, recoverable T0a
activation intent and T0b completion/initial checkpoint. It has no Manager
reader, T1 acquisition, central delivery, publication or live source type.
One-time initialization is explicit; existing-store open refuses missing state.
Recovery requires the first eligible synthetic record boundary, and composite
foreign keys bind epoch and initial segment.
That earlier WP-1A.1 slice is part of the current committed baseline;
M5.1/M5.2/M5.3 remain open. See [project state](docs/PROJECT_STATE.md) for
validation provenance.

## WP-1A.2 offline atomic acquisition — 2 December 2026

WP-1A.2 adds offline synthetic-only T1 acquisition to the
[host-side local module](infrastructure/blueguard-pipeline/source-connector/README.md).
One SQLite transaction commits a physical-record ID, raw and canonical
recovery archive, pending membership and contiguous coverage. Equivalent
replay returns the original ID; all acquired records remain pending. The new
schema version explicitly refuses version 1 without migration. No Manager
reader, central receipt, publication or live source is added. See
[project state](docs/PROJECT_STATE.md) for local validation and review status.
Focused WP-1A.2 remediation bounds synthetic witness metadata, streams startup
validation, and rejects malformed archived record framing. These source-level
checks do not establish live Manager provenance or host-crash durability.

## WP-2A offline synthetic central ingestion — 2 December 2026

The owner approved an early, synthetic-only dependency exception for a
[separate central T2 module](infrastructure/blueguard-pipeline/central-ingestion/README.md).
It stores a strict versioned envelope, exact canonical payload and immutable
receipt atomically in its own SQLite database. Equivalent authorized retry
returns the original receipt; conflicting identity, provenance or payload
is refused. Focused security review remediation reserves capacity for every
enabled principal's revocation, checks synthetic source coordinates and
segment identity, validates exact receipt numeric types, and preflights
startup capacity before evidence decoding. A test-only fixture derives an envelope from committed WP-1A.2
rows, leaving local pending membership unchanged. There is no production
delivery worker, local acknowledgment/retirement, real transport, Manager
admission, publisher or deployment. M5.1–M5.3 and N-08 remain open.

## Architecture

```text
EC2 Worker --[original TCP connection]----------------------> EC2 Control Plane
     |
     +--[temporary Traffic Mirroring: VXLAN/UDP 4789]--> Zeek
                                                         |
                                        conn.log / archived JSONL.gz
                                                         |
                                         collector (systemd, SSH)
                                                         |
                              Control Plane: restricted SSH receiver
                                                         |
                                  private store + ingestion receipt
                                                         |
                                    publisher + success heartbeat
                                                         |
                                     read-only published snapshot
                                                         |
                              k3s hostPath /app/data/zeek (read-only)
                                                         |
                           BlueGuard FastAPI + static UI (one Pod)
                        snapshot / publisher / ingestion / quality APIs
                                                         |
                              private ClusterIP Service :80
                                                         |
                                    SSH-tunneled browser
```

The backend and static frontend run in the **same container and Pod**. Zeek, collector and publisher are host services, not Kubernetes Pods. Telemetry is acquired periodically, not streamed live.

## Latest release and observed telemetry

| Check | Observed result |
|---|---|
| Application QA | 54/54 passed (37 existing, 14 Quality Gate backend, 3 UI smoke tests) |
| Container file checks | 24/24 SHA-256 matches against the rc4 development tree |
| Image smoke test | UID 10001, version rc4, six required GET routes in OpenAPI |
| Canary and promotion | Rollouts completed; main Service excluded Canary before promotion; seven HTTP endpoints succeeded |
| Final state | Main rc4 Deployment 1/1 Ready; zero restarts; Canary deleted |
| Quality Gate at 18:40:40 UTC | `degraded`; snapshot `stale`; publisher `healthy`; ingestion `stale`; `gaps_observed` |
| Available snapshot | 11 records; 9,136,929 aggregate `missed_bytes`; complete field coverage |

`degraded` is the expected classification of the available snapshot, not a failed deployment. Old gaps do not prove an ongoing capture incident. Zero gaps, likewise, would not prove lossless capture. The seven alert examples remain synthetic; the Zeek connection records are separate periodic telemetry. The [release report](docs/telemetry-quality.md) and [structured evidence](evidence/2026-11-24/result.json) document the policy and validation limits.

## Measured network results

| Experiment | Controlled workload | Measured network observation |
|---|---|---|
| HTTP mirroring, 16 Nov | Three HTTP GET requests | 3/3 HTTP 200; corresponding Zeek records |
| LIVE-AD-03, 18 Nov | 5 MiB, 256 KiB/s | 247 outbound mirror-skipped packets; Zeek `missed_bytes=357160` |
| LIVE-AD-04, 18 Nov | 5 MiB, 64 KiB/s | 3 outbound + 1 inbound mirror-skipped packets; Zeek `missed_bytes=4344` |
| LIVE-AD-05, 19 Nov | 5 MiB, 32 KiB/s | Zeek UID `CQN9op1cWFef1nHdCj`, `missed_bytes=0` |
| Diagnostic review, 24 Nov | Existing 300 s CloudWatch interval | 685,240 inbound mirror bytes, 6,979 outbound mirror bytes, zero skip bytes reported in both directions; no proof of complete capture |

The historical experiments and their caveats remain in [experimental results](docs/experimental-results.md). `missed_bytes=0` applies to an observed connection, not a general guarantee. AWS skip metrics and Zeek reconstruction gaps measure different phenomena.

## Source availability

The repository now contains the recovered **v0.5.0-rc4** application sources,
static assets, regression tests, Control Plane telemetry pipeline, Zeek collector,
sensor configuration and aligned Kubernetes manifests.

The 54 successful tests and container checks reported above are historical
AWS release evidence. Separately, the project owner reports that BlueGuard CI
run #3 succeeded on consolidated commit `caa8ce1`: 54 regression tests passed
with one warning, the QA and application images built, 143 canonical Git
checksums were verified, and the Kustomize baseline checks passed. This CI
result applies to that commit, not to subsequent documentation changes. A
bit-for-bit reproducible build and fresh end-to-end AWS validation have not
been established.

See [source inventory and remaining requirements](docs/source-availability.md)
and [current project state](docs/PROJECT_STATE.md).

## Repository contents

| Location | Contents |
|---|---|
| [`applications/`](applications/) | v0.5.0-rc4 API source, tests and Kubernetes laboratory baseline |
| [`blue-team/zeek/`](blue-team/zeek/) | Recovered Zeek configuration, collector, detection policies and systemd units |
| [`blue-team/wazuh/`](blue-team/wazuh/) | Wazuh integration scope; no deployed integration artifacts |
| [`infrastructure/`](infrastructure/) | AWS templates, Control Plane telemetry pipeline and historical Kubernetes manifests |
| [`scripts/`](scripts/) | AWS/SSH/diagnostic helpers; review before use |
| [`evidence/`](evidence/) | Structured lab observations and selected terminal excerpts |
| [`docs/architecture.md`](docs/architecture.md) | Components, trust boundaries, data flow |
| [`docs/telemetry-quality.md`](docs/telemetry-quality.md) | rc4 API contract, policy, test and release observations |
| [`docs/experimental-results.md`](docs/experimental-results.md) | Experiment measurements and interpretation |
| [`docs/implementation.md`](docs/implementation.md) | Software components and scheduling |
| [`docs/verification.md`](docs/verification.md) | Test matrix and read-only checks |
| [`docs/security.md`](docs/security.md) | Controls and residual risks |
| [`docs/limitations.md`](docs/limitations.md) | Unimplemented capabilities and constraints |
| [`docs/operations.md`](docs/operations.md) | EC2 lifecycle, validation, cleanup and rollback |
| [`docs/roadmap.md`](docs/roadmap.md) | Next release and acceptance criteria |

## Operational constraints

- Private ClusterIP and SSH forwarding only; no public Ingress or application authentication. No NetworkPolicies were present in the `blueguard` namespace at the rc4 review; ClusterIP is not a pod-level security boundary.
- Traffic Mirroring is temporary and billable while provisioned; approved test sessions must be explicitly removed.
- Collector/publisher timers and UI polling are periodic; the Zeek connection view refreshes every 30 s and the Quality Gate every 60 s while visible.
- The bounded store (1 MiB/batch, 10 MiB and 10,000 records total) has no durable retention or high availability.
- Review organizational policy, evidence and network metadata before external publication. Do not commit credentials, raw captures or operational stores.

**Documentation baseline:** 25 November 2026, based on historical repository evidence, supplied terminal outputs, and the project-owner CI report for `caa8ce1`. [Changelog](CHANGELOG.md).

**M4 source update:** 30 November 2026; see [current project state](docs/PROJECT_STATE.md). The historical rc4 release observations above remain dated evidence.

**M5.1 documentation rebaseline (2 December 2026):** The owner-approved
[Source Connector directions](docs/decisions.md) prioritize a separate,
forward-only candidate path from one named Wazuh Manager while preserving
Wazuh alert generation and Filebeat. The Indexer acquisition design is a
superseded candidate for the assured Alpha path; its experiments remain
historical evidence. M5.1 is still open. No connector, stream checkpoint,
durable commit or live feed is implemented or admitted. The M4 offline
identity/API contracts and CI evidence remain at their recorded baselines.
See [project state](docs/PROJECT_STATE.md) and [roadmap](docs/product/PRODUCT_ROADMAP.md).

**WP-2A scoped acceptance (3 December 2026):** The owner approved the
independently reviewed offline synthetic T2 central-ingestion candidate for
local Git consolidation. Schema v1 remains unchanged; CI for this change is
pending publication. This does not admit a live source or close M5. The
[acceptance evidence and limitations](docs/PROJECT_STATE.md) remain scoped to
the synthetic test environment.
