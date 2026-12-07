# System architecture

**NTC-02 offline source implementation (7 December 2026):** The pure
`app.ntc02` module evaluates two NTC-01/v1 sample objects in central Python
source. It is not called by FastAPI, the host pipeline, or the endpoint
collector. Qualified arithmetic differences retain unknown continuity.
The [contract](../blue-team/native-endpoint/ntc-02-contract.md) specifies
sample and interface boundaries. No new transport, persistence, route, or
Assurance policy integration is present.

**NTC-01 offline candidate (7 December 2026):**
`blue-team/native-endpoint/ntc-01.sh` reads selected Linux sysfs interface
counters and procfs boot identity into local, versioned JSON. It is not part
of the deployed lab topology, Zeek capture path, host ingestion pipeline or
FastAPI Pod. There is no transport, backend ingestion, Wazuh connection or
Assurance policy integration. The [M7 decision](decisions.md) records its
separate endpoint trust boundary and observation semantics.

**F-02 reviewed local UI (4 December 2026):** The static FastAPI page offers
an imported-alert workspace over the existing M4 read-only source-state, list
and detail routes. The normal dependency provider remains unconfigured. A
separate `app.offline_preview` entrypoint injects one controlled fixture state
for loopback interaction, without changing the imported-alert contract or host
pipeline. The narrow, same-origin `GET /api/v1/offline-preview` marker returns
an explicit `normal` mode in `app.main` and `offline_fixture` only through the
preview entrypoint's dependency override. The UI requires this marker before
rendering imported-alert rows; failed identification exposes no alert data.
The frontend keeps acquisition outcome,
publication freshness and independent source observation distinct. Existing
synthetic and Zeek/Quality views remain separate. This is local source work,
not an operational Wazuh connection or deployment.

## Deployment topology

**Environment:** AWS region `eu-south-1`, private lab subnet `10.20.1.0/24`, k3s on two EC2 instances.

| Host role | Private address | Components |
|---|---|---|
| Control Plane | `10.20.1.10` | k3s server, SSH receiver, ingestion store, publisher, BlueGuard Pod |
| Worker | `10.20.1.11` | k3s agent, HTTP traffic source for experiments |
| Zeek Sensor | `10.20.1.9` | Zeek traffic analyzer, collector and collector timer |
| Wazuh | `10.20.1.16` | EC2 resource only; application integration not verified |

IP addresses above are **historical private lab addresses**, not endpoint discovery or a deployment template. Validate current network configuration before operational use.

## Network-data path

```text
Worker (source ENI) ---------------- TCP/18080 ----------------> Control Plane
    |
    +---- VPC Traffic Mirroring session, VXLAN UDP/4789 -----> Zeek
                                                               |
                                                 conn.log + rotated .gz
                                                               |
                                         collector (incremental, systemd)
                                                               |
                                           restricted SSH TCP/22 / ACK
                                                               v
                                           receiver (forced command)
                                                               |
                                      /var/lib/blueguard-ingest/incoming/
                                                 conn.jsonl (0600)
                                                               |
                                       publisher (systemd, minutely)
                                                               v
                                        /var/lib/blueguard/zeek/
                        conn-ingested.jsonl (0440) + publisher/ingestion health JSON
                                                               |
                                         read-only Kubernetes hostPath
                                                               v
                    blueguard namespace / blueguard-api Deployment (1 replica)
                           1 Pod, 1 container: FastAPI + static frontend
                       /api/v1/zeek/connections + telemetry health/quality :8080
                                             |
                        blueguard-api ClusterIP Service :80
                                             |
                               Local SSH tunnel :18083
                                             |
                                         Web browser
```

The traffic-mirror session must exist for the Zeek instance to observe the selected Worker ENI traffic. The original network connection is not routed through Zeek.

## M4 offline imported-alert API boundary

Committed M4 implementation `4da1fef` adds separate read-only FastAPI list,
detail and source-state routes under `/api/v1/imported-alerts` and
`/api/v1/imported-alert-sources/current/state`. One immutable reference state
is read per request through a dependency. The runtime dependency returns no
configured imported source by default, so these routes return 503 without
claiming a live Wazuh connection. Synthetic test publications are injected
only by offline tests; the seven legacy dashboard examples remain synthetic.

The list route validates raw ASGI query bytes before strict percent and UTF-8
decoding, then applies exact filters, a bounded 24-hour window and 1–100 item
generation-bound paging. Unsigned tokens are reconstructable within the
current generation and are not access controls. The future acquisition and
durable publisher remain outside FastAPI and are mandatory, separately
authorized M5 work. The M4 transition returns a logically consistent in-memory
generation/cursor pair; it has no durable publication or crash recovery. No
filesystem reader, live Wazuh query, imported-alert UI, or deployment change
is part of this implementation. The imported-alert UI remains a Technical Alpha
requirement. The existing private, unauthenticated `ClusterIP` and operator
tunnel posture remains; `ClusterIP` alone does not
establish pod-level isolation.

## Collector continuity (M3.3 committed source)

The M3.3 collector source at `906a865` extends the version-1 active checkpoint with
`continuity: {offset, window_bytes, sha256}`. The digest covers up to 4096
bytes immediately before the committed offset; device and inode checks and
archive line checkpoints remain. On an existing nonzero active checkpoint
without continuity evidence, the collector replays the active file from byte
zero. Archive checkpoints are preserved. A changed active fingerprint also
causes replay from zero, while malformed checkpoint metadata is rejected.

For each pending batch, the collector hashes all bytes it read, including
blank lines, and retains the preceding committed anchor separately. Fresh
`os.pread` calls on the opened descriptor verify the anchor and pending batch
before delivery and after a receiver ACK, before atomic checkpoint
persistence. Short reads or observable rewrites abort with a diagnostic that
does not include event content. Only opening a missing active log is benign;
transport and persistence `FileNotFoundError` failures propagate. An ACK
followed by a failed check or save can cause replay; the receiver remains the
deduplication authority. Normal file append does not invalidate the already
read prefix. This is a locally tested source change, not evidence of a new
deployment or guaranteed delivery. See [decision record](decisions.md) and
[verification](verification.md).

## Zeek Data Exfiltration policy (M3.4 local source)

The recovered `blue-team/zeek/site/blueguard_exfil/` scripts consume completed
Zeek connection records through window aggregation, then emit native flow,
quality, Slow and Adaptive JSON streams. These policy logs are not the rc4
application's synthetic dashboard alerts or an implemented Wazuh ingestion
path. Detector conclusions depend on capture quality and completed connection
records; offline synthetic validation does not establish live effectiveness.

Adaptive host and destination baseline profiles have separate capacity limits
and independent last-observed-active timestamps. An existing profile's
activity clock advances on a real completed-window callback with `flows > 0`,
including degraded or zero-payload observations; idle maintenance does not
renew it. The configurable `profile_idle_expiry` defaults to 60 minutes for
the laboratory. At the completed-window tick barrier (Adaptive priority -10),
network-time inactivity at or beyond the interval expires a profile before
pending-sample confirmation. Pending samples are discarded and audited; a
separate expiration record accounts for retired confirmed history. Source-wide
learning holds survive profile deletion. New identities blocked during an
expiry tick can be admitted on a later callback with fresh history. A
nonpositive interval warns and disables expiration. Profile limits remain
bounded, but default-limit memory and performance have not been measured.
See [verification](verification.md) and [limitations](limitations.md).

## Kubernetes resources

| Resource | Observed configuration |
|---|---|
| Namespace | `blueguard` |
| Deployment | `blueguard-api`, 1 desired replica |
| Pod | 1 container with FastAPI backend **and static frontend** |
| Service | `blueguard-api`, `ClusterIP` (`10.43.19.117:80` at validation) |
| Container image | `localhost/blueguard-api:0.5.0-rc4`; `imagePullPolicy: Never` |
| Placement | `nodeSelector` targeting control-plane hostname |
| Volume | Host `/var/lib/blueguard/zeek` mounted read-only at `/app/data/zeek` |
| Probes | `/healthz` and `/readyz` |
| Identity | nonroot UID/GID 10001, restricted capabilities, read-only root filesystem |

The application is **not a two-Pod frontend/backend architecture**. Kubernetes only runs BlueGuard; Zeek and ingestion processes are Linux host services.

## Trust boundaries

1. **AWS capture:** SG controls UDP/VXLAN traffic into Zeek; mirror scope is defined by the session and filter.
2. **Zeek → Control Plane:** source-bound Ed25519 SSH identity, pinned server host key, forced receiver command, private network transport.
3. **Receiver → application:** private writeable store is separate from a publisher-generated read-only snapshot; Pod has no direct access to receiver files.
4. **Browser → API:** private `ClusterIP` reachable through an operator-controlled SSH tunnel. The application itself has no end-user authorization; no NetworkPolicies were present in the namespace at review.

## Proposed M5 Source Connector boundary (2 December 2026)

This is an owner-approved **design direction**, not an implemented or admitted
Wazuh path. A separate Source Connector would read the alert stream of one
named Wazuh Manager, forward only from a recorded activation boundary, while
leaving Wazuh alert generation and Filebeat unchanged. It would sit outside
FastAPI and its read-only publication boundary. The prior Indexer/PIT
acquisition design remains a historical alternative and possible future
observation-only source, not the current assured Alpha candidate.

The connector must prove segment provenance and continuity through rotation,
replacement and restore, and durably assign an ID to each physical emission.
The same proven record retains its assignment on reread; a new equal-content
emission remains distinct. Incident identity and logical event equivalence are
separate concepts. Path, inode, offset, timestamp and content hash alone do
not establish durable segment identity. A new versioned stream checkpoint
must be distinct from M4's implemented abstract source-order cursor and the
previous M5.1 candidate indexed event-time checkpoint. Incomplete trailing
records wait; invalid data, uncertain continuity and proven gaps have
different failure states. Unproved identity or continuity stops advancement.

Local acquisition progress, central acknowledged delivery progress and the
published revision are distinct. A recoverable atomic local commit must bind
verified physical-record provenance, immutable assignment, integrity evidence,
a durable pending spool entry and the acquisition checkpoint before it advances.
Delivery reuses the assignment; central durable recoverable commit precedes
acknowledgment. Pending entries remain until acknowledgment is verified and
recoverably recorded. Restore/rollback must
reconcile local and central evidence; central evidence cannot prove that
unacknowledged local-only records were complete. Exact protocol, transaction,
storage, stream source type and live API remain M5.2/M5.3 decisions. N-08
process/host crash tests are mandatory before separately authorized live
integration. See [decisions](decisions.md) and [project state](PROJECT_STATE.md).

The separately authorized WP-1A.1 early offline slice provides a host-side
synthetic SQLite schema, exclusive local directory-inode owner lock, T0a intent
and T0b completion/initial checkpoint. It does not read a Manager, persist a
T1 assignment or pending payload, advance acquisition coverage, deliver to a
receiver or publish an API revision. Its synthetic witness and internal source
type are not admitted stream evidence. Initialization is explicit and refuses
pre-existing state; ordinary open cannot recreate a missing directory or
database. Startup recomputes the first eligible C, while composite foreign
keys bind completion, checkpoint and assignment to the epoch's initial segment.
See the [local module README](../infrastructure/blueguard-pipeline/source-connector/README.md).

WP-1A.2 extends that offline synthetic store to schema version 2. One T1
`BEGIN IMMEDIATE` transaction verifies a complete record against the recorded
synthetic segment witness, active epoch, immutable source position and current
contiguous coverage. It commits the opaque assignment, raw/canonical archive,
pending membership and next versioned coverage row together. The original T0b
checkpoint remains immutable; the append-only coverage ledger defines its
current byte and sequence. Equivalent physical replay returns the same ID;
equal bytes at a distinct valid position receive a different ID. No receipt,
retirement, central ingestion or live source exists. Version 1 stores require
a separately reviewed migration. See the [local module README](../infrastructure/blueguard-pipeline/source-connector/README.md).

Focused WP-1A.2 remediation bounds the synthetic witness and range metadata
before activation and on recovery. Startup parses each witness once and streams
its assignment audit, checking ranges by ordinal and raw record framing. Each
T1 transaction instead checks the active witness, assignment/coverage counts,
logical byte total and latest coverage row before replay or append. The full
archive audit runs on open; append-only triggers and the exclusive local owner
preserve the audited state during ordinary transactions. This remains a
synthetic-only local guarantee, subject to the same-owner tampering limit.

WP-2A adds a separate offline synthetic central-ingestion database and T2
receiver under infrastructure/blueguard-pipeline/central-ingestion/. A
test-only adapter reads committed T1 assignment, payload, acquisition
coverage and activation/witness rows to form a canonical versioned envelope.
The receiver stores exact canonical payload bytes and immutable receipt
bytes in one SQLite transaction, with source coverage sequence distinct from
the central per-namespace commit sequence. It permits out-of-order source
delivery but does not infer a complete source prefix from the largest
sequence. Equivalent retry returns the original receipt under current
synthetic authorization; T1 pending membership remains unchanged. The
principal registry and declared-restore gate share the central transaction
domain. Enabled-principal revocation capacity is reserved in that same domain.
The compact source coordinates enforce ordinal, coverage and byte-order
relationships, including one byte of space for each omitted ordinal between
delivered records. Admission and startup audit apply the same check. Schema
v1 supports one initial synthetic epoch per namespace; its value may be any
positive integer under committed T1.
Physical segment metadata is immutable and separate from activation context.
Startup preflights counts and lengths before decoding persisted evidence. See
the [central module README](../infrastructure/blueguard-pipeline/central-ingestion/README.md).
WP-2A adds no transport, local acknowledgment/retirement, publisher, Manager
reader, M4 registry entry or operational restore protocol.

## Availability and data freshness

There is one application replica, local hostPath data and node-local OCI images. The workload is not highly available and does not automatically fail over to another node. Collector and publisher execute approximately once per minute; the Zeek connection view refreshes at 30-second intervals and the Quality Gate at 60-second intervals when active. These are periodic snapshots, not continuous streaming.

## Telemetry quality layer (rc4)

The API reads the same published directory for the connection snapshot, publisher heartbeat and ingestion receipt. The Quality Gate calls the three existing health functions in-process, evaluates their results with policy v1 and returns the original component assessments and reason codes. The frontend displays the result without recalculating the policy. The application does not perform direct AWS queries or probe Zeek connectivity. See [Telemetry Quality Gate](telemetry-quality.md).

During release validation a separate `blueguard-api-canary` Deployment used `app=blueguard-api-canary`, the same control-plane placement and a read-only shared snapshot. The primary Service continued selecting only `app=blueguard-api`. The Canary used loopback port-forwarding and an SSH tunnel, not a public Service, and was deleted after successful promotion. This is selector separation, not complete network isolation.
