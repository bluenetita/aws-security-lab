# BlueGuard product requirements

**WP-1A.1 narrow offline exception (2 December 2026):** The owner authorized
only a synthetic local schema, exclusive owner and T0 activation foundation
after independent review of the revised architecture candidate. This is not
the source-specific implementation or admission anticipated by F-03. M5.1,
M5.2, M5.3, full T1 and N-08 remain open; no Manager access is authorized.

Status: **proposed product requirements**, first issued 26 November 2026; the scoped M4/M5 disposition below is dated 30 November 2026. Requirements describe future release gates, not implemented rc4 behavior. The maturity levels and exclusions are defined in [Product Vision](PRODUCT_VISION.md) and [MVP Scope](MVP_SCOPE.md).

**M4/M5 scoped disposition (30 November 2026):** M4 accepts the versioned offline contract, logical generation/cursor model and read-only API at `4da1fef`. Definitive Wazuh version/API selection, real source completeness, durable cursor/publication and crash recovery remain mandatory M5 gates before live integration. The target maturity of the requirements below is unchanged. The imported-alert UI in F-02 remains required for Technical Alpha and before dependent M6/M7 experience claims. See [roadmap](PRODUCT_ROADMAP.md) and [decisions](../decisions.md). The owner formally closed M4 on 30 November 2026 after documentation closeout at `174e345`; M5.1 remains open.

The prior WP-1A.1 statement records its authorization at that time.
WP-1A.2 was subsequently closed within offline synthetic T1 scope, and the
owner separately approved an early offline synthetic WP-2A T2 exception.
WP-2A commits a central envelope and receipt but does not record local
acknowledgment or retire pending entries. These exceptions do not close
M5.1–M5.3 or N-08, authorize Manager access, or change Alpha requirements.

## Functional requirements

| ID | Target | Requirement and testable outcome |
| --- | --- | --- |
| F-01 | Alpha | Preserve existing rc4 routes, response fields, synthetic alert semantics, health endpoints, and Telemetry Quality Gate policy v1/reason codes. Contract regression tests must pass before adding a feed. |
| F-02 | Alpha | Provide a separate, versioned read-only imported-alert API and UI view. Imported, synthetic, and replayed fixture events must have distinct provenance; replayed fixtures cannot appear as live imported alerts. |
| F-03 | Alpha | Acquire Wazuh alerts through an independent Source Connector, initially from one named Wazuh Manager and only forward from an explicit activation boundary. Preserve Wazuh alert generation and Filebeat. Prove stream schema, rotation, segment continuity, retention and least-privilege readability before implementation. FastAPI must not hold vendor credentials or poll Wazuh. Indexer acquisition remains a historical alternative and possible observation-only integration. |
| F-04 | Alpha | Validate, bound and publish complete alert generations. Require a recoverable atomic local commit of verified physical-record provenance, immutable record-to-ID assignment, record integrity evidence, durable pending spool entry and new versioned stream acquisition checkpoint before that checkpoint advances. Rereads and delivery retries reuse the assigned identity; newly emitted identical-content records remain distinct. Require idempotent delivery and deduplication, semantic identity-conflict detection, bounded replay from persisted state, durable recoverable central commit before acknowledgment, and pending-spool retention until the corresponding acknowledgment is verified and recoverably recorded. Track acquisition, acknowledged delivery and published revision separately. Expose authorization and transport failures, stale publication, missing data, incomplete trailing record, invalid data, uncertain continuity, established gap, and operator-visible retention/capacity exhaustion; fail closed on unproved identity or continuity. |
| F-05 | Alpha | Present a Data Exfiltration **candidate** pack with source event, rule, and context. Positive, benign, duplicate, late, out-of-order, missing-telemetry, and false-correlation cases must be tested. |
| F-06 | Alpha | Report Wazuh feed freshness and processing separately from Zeek capture and publisher quality. A successful empty acquisition interval does not establish source health or telemetry completeness. |
| F-07 | MVP | Authenticate users and enforce server-side RBAC on every protected API and UI operation; record security-relevant actions in audit logs. A private network path alone does not satisfy this requirement. |
| F-08 | MVP | Provide Wazuh endpoint inventory and state, an alert investigation workflow with attributable status changes, operational notifications, and bounded reporting. Define ownership and authorization for each write operation. |
| F-09 | MVP | Use persistent storage with documented retention, backup and restore, and reproducible installation and rollback. PostgreSQL is a candidate, not an approved dependency. |
| F-10 | MVP | Monitor the application independently of the telemetry it assesses, including availability, errors, and resource limits. Pass a security review and customer-access readiness gate before an approved pilot. |
| F-11 | Alpha | Page imported alerts within documented bounds; filter by time, source, severity, and rule; order deterministically with a stable tie-breaker. Test page boundaries and equal timestamps. |
| F-12 | Alpha | Report acquisition outcome, published-generation freshness, and independently observed source health as distinct assessments. A successful empty query cannot make the other assessments healthy. |
| F-13 | Alpha | Give each integrated source a stable identity and record which source and scope each alert and health observation describes. Treat absent or ambiguous identity as unknown. |
| F-14 | Alpha | Where the source supports it, collect an independent availability or heartbeat observation; otherwise report that observation as unknown rather than inferring it from alert count. |
| F-15 | Alpha | Assess Assurance per source and defined time window, with the observation window and evidence gaps visible; preserve Quality Gate policy v1 separately. |
| F-16 | MVP | Maintain an expected source registry with approved source identity, owner, expected reporting behavior, and lifecycle state. Compare expected sources with observed sources without treating silence as zero risk. |
| F-17 | MVP | Retain and query historical telemetry anomalies with source, time window, reason, and resolution context under the documented retention policy. |
| F-18 | MVP | Distinguish security alerts from telemetry operational incidents in API, workflow, notifications, and reporting. An outage must not be relabeled as a security detection. |

### Native Endpoint Telemetry deployment requirements (agreed direction, 11 December 2026)

These requirements are for a future product design; neither installation
method nor endpoint telemetry reception is implemented or qualified. The
[architecture decision](../decisions.md) records the separate collection,
management and transport boundaries. Milestone allocation and implementation
sequence require separate roadmap approval.

| ID | Agreed requirement | Acceptance to define and verify later |
| --- | --- | --- |
| NET-D01 | Let the customer choose manual installation guided by the BlueGuard WebApp or automatic deployment through authorized enterprise connectors. | Both paths use the same versioned collector artifacts, package integrity and security controls; record the chosen method and artifact version. |
| NET-D02 | Prefer native DEB/RPM packages and appropriate signature and integrity verification. | Define trusted signing, package provenance, supported distributions, upgrade and rollback procedures, then validate each target configuration. |
| NET-D03 | Separate the management plane from the telemetry plane. Automatic deployment may not rely on arbitrary privileged remote commands or unrestricted SSH credentials held by the telemetry backend. | Define authentication, RBAC, tenant isolation, approvals, audit logging, scoped credentials, controlled upgrades and rollback for each connector. |
| NET-D04 | Distinguish deployment completion from verified telemetry reception. | Record package/connector outcome separately from a later attributable NTC sample received and validated through the chosen transport and central acquisition path. |
| NET-D05 | Manage the collector's full lifecycle through either deployment path: installation, configuration, installed-version verification, controlled upgrades, rollback and clean uninstallation. | Both paths verify the same versioned artifacts, signatures or integrity evidence, authorization and security controls at every applicable step; record outcome and failure states separately from telemetry reception. |
| NET-D06 | Validate the binding among the native collector endpoint label, named Wazuh Manager instance, Wazuh Agent identity, and authorized tenant and endpoint inventory before attributing a received sample. | Reject or mark uncertain a self-declared payload identity without independent binding evidence; define enrollment, Wazuh Agent re-enrollment, reassignment, revocation and replay handling. Transport attribution does not prove collector execution, sample authenticity or counter correctness. |

## Proposed data contracts

**New alert envelope v1:** schema version; stable BlueGuard ID; source system and instance; original event ID and rule ID; event time, source ingestion time when available, acquisition time, and publication time in UTC; original severity and separately normalized severity; confidence or candidate classification; source identity (agent ID and/or sensor ID); optional network endpoints; bounded human-readable summary; provenance (`imported`, `synthetic`, or `replayed_fixture`); and a source reference. Imported-feed responses accept only `imported` events; test/replay responses identify fixtures explicitly. The existing rc4 synthetic `Alert` contract remains unchanged. Unknown values remain absent or explicitly unknown. Telemetry quality is a separate assessment linked by source and time, never folded into severity or confidence.

**Feed state v1 (historical M4 proposal):** source instance, query scope, last attempt and success, cursor/watermark, publication generation, accepted/rejected/duplicate counts, and typed state (`available`, `stale`, `no_data`, `authorization_error`, `transport_error`, `invalid_data`, or `unknown`). `no_data` means the query succeeded with no matching events; it does not prove coverage or health. A future stream state contract must be versioned and separately reviewed; it cannot conflate incomplete trailing data, invalid complete data, uncertain continuity and an established gap.

**Replay and publication:** M4 defines and tests an abstract source-order complete-window logical generation/cursor model; its timestamp-shaped fields do not make it the previous M5.1 candidate indexed event-time checkpoint. Its canonical identity algorithm and offline regression contract remain unchanged. The future Source Connector requires verified physical-record provenance and durable assignment of a stable opaque source event ID before that algorithm is applied. Incident identity or source-level logical equivalence cannot deduplicate a newly emitted physical record. Path, inode, offset, timestamp and content hash alone do not prove durable segment identity. A new versioned stream checkpoint must not reinterpret either earlier model. No automatic identity fallback is allowed; any fallback requires an explicitly reviewed and approved architecture decision proving stability, deduplication, replay behavior and operational consequences. M5 must atomically bind verified provenance, immutable assignment, integrity evidence, a durable pending spool entry and acquisition checkpoint locally before acquisition advances. Delivery retries reuse that assignment. Central durable recoverable commit precedes acknowledgment; retire a pending entry only after its corresponding acknowledgment is verified and recoverably recorded. Idempotent delivery, deduplication, semantic identity-conflict detection and bounded replay from persisted state remain requirements. Acquisition, acknowledged delivery and published revision are separate recoverable progress measures: publication advances only after its complete revision is durably committed, and it may lag acknowledged delivery; acquisition may lead both while pending entries remain durable. Authorization or transport failure must preserve recoverable progress and the last valid generation. Restore and rollback must fail closed if local-only unacknowledged records cannot be reconciled; a central witness cannot prove their completeness. Readers see one complete generation; on failure, retain the last valid generation and mark its age and failure. Missing-data and stale-publication states stay distinct. Retention or capacity limits must produce an explicit gap/error state and operator-visible evidence, never silent loss. M5 requires boundary and process/host crash-recovery tests before live integration; storage and transaction details remain M5.3 design work.

**Assurance evidence:** keep acquisition outcome, publication freshness, and independent source-health observations separate. Per-source, time-windowed assessments cite their observed interval and limitations. An expected-source registry and historical anomaly record are Product MVP contracts, not requirements for the first narrow Wazuh alert collector.

## Non-functional and security requirements

| ID | Target | Requirement and verification |
| --- | --- | --- |
| N-01 | Alpha | Keep the unauthenticated service private behind operator-controlled access. Preserve non-root execution, read-only root filesystem and telemetry mount, dropped capabilities, no privilege escalation, `RuntimeDefault` seccomp, and disabled service-account token automount. Review rendered manifests. |
| N-02 | Alpha | Keep Zeek's source-bound restricted SSH path and private-store/read-only-publication separation. Give a Wazuh collector its own least-privilege read identity, protected transport, and secret lifecycle. Test denial and rotation procedures before live use. |
| N-03 | Alpha | Bound event size, batch, page, query time, replay window, and store capacity. Reject over-limit input without partial publication; measure capacity against an approved workload before setting operational targets. |
| N-04 | Alpha | Preserve original severity independently of normalized severity, confidence, and quality. Degraded telemetry must not automatically suppress alerts or reduce severity. Test contradictory and missing inputs. |
| N-05 | Alpha | Log failures and counts without credentials, unrestricted raw payloads, packet captures, or unnecessary personal/network metadata. Review fixtures and evidence before sharing. |
| N-06 | MVP | Define and test retention, recovery objectives, restore integrity, audit retention, user/session controls, secure collector identity, and independent application monitoring. Values require product and security approval. |
| N-07 | MVP | Reproduce installation and rollback from documented inputs in an authorized environment. Complete threat review, access testing, dependency/provenance review, and customer-access approval. |
| N-08 | Alpha; mandatory M5 validation before live integration | Test process and host crashes before and after atomic local provenance/assignment/integrity/spool/checkpoint commit, central commit, acknowledgment recording and pending retirement, durable generation publication and cursor persistence. Test bounded replay from persisted state and retention/capacity exhaustion. No acknowledged source event may disappear silently. M4's synthetic logical transition tests do not satisfy this crash-recovery requirement. |

## Domain and trust boundaries

The FastAPI application remains a modular monolith for presentation and query contracts. Zeek and Wazuh remain independent security engines. Host or service collectors own external acquisition; a publisher owns validated read-only data made available to the application. A bounded snapshot may serve the Technical Alpha; persistent storage is required for Product MVP.

1. **Capture to Zeek:** mirror scope, packet loss, and sensor visibility limit coverage claims.
2. **Zeek to receiver:** retain pinned server identity, source-bound SSH authorization, forced command, bounded input, and private writes.
3. **Wazuh Manager to Source Connector:** validate read-only access to the actual alert stream, segment provenance, rotation, retention and transport without altering alert generation or Filebeat. The Indexer API remains a historical acquisition alternative and possible observation-only input; source admission is still open. Evaluate independent health observation separately.
4. **Private store to application:** publish a consistent read-only generation; the API has no write path into collector stores.
5. **Browser to API:** Technical Alpha access remains limited to authorized internal test environments and approved test data; it has no customer access. Product MVP adds authentication, server-side RBAC, audit, and a reviewed customer-access path. `ClusterIP` alone is not pod-level isolation.

Source-IP-only correlation is insufficient when IPs are reused or translated. Correlation must identify ambiguous joins and clock skew instead of inventing endpoint certainty.
