# Security controls and residual risk

**NTC-01 offline candidate (7 December 2026):** The endpoint script reads
selected sysfs/procfs paths as an ordinary user and emits local JSON. It
does not use root, capture payloads, alter network or host controls, open a
network transport, or touch the existing SSH receiver and API. Its supplied
endpoint label and per-boot UUID may still identify a host or session; a
future importer needs authorization, retention and provenance controls. A
compromised endpoint can fabricate these observations. No compatibility or
customer deployment approval follows from synthetic tests.

**F-02 reviewed local implementation (4 December 2026):** The imported-alert workspace uses
same-origin, read-only M4 requests, safe DOM text assignment, bounded response
and request duration, and stale-response guards. It adds no public route or
relaxes the existing CSP or container controls. The normal runtime remains
unconfigured. The separate offline preview entrypoint is for loopback use
only, rejects non-loopback requests and labels fixture content explicitly.
The API still has no end-user authentication or authorization; this UI change
does not alter the private-access requirement.

F02-F01 remediation makes the same-origin mode response positive in both
entrypoints and requires exact version/mode fields. HTTP failure, malformed
response or timeout invalidates the displayed mode before any source/list
request; fixture rows cannot fall back to an imported label. F02-F02
remediation clears current acquisition, freshness, source observation,
generation, count, selection and page controls on failed refreshes. The
frontend retains no unlabeled last-known assurance. These are presentation
controls, not authentication or proof of source provenance. The owner reports
independent offline verification that F02-F01 and F02-F02 are remediated.
Any later merge still follows the repository's maintainer review requirement.

This is a **laboratory configuration**, not a customer-facing security service. The existence of a control below is based on the observed setup; it does not imply comprehensive hardening.

## Implemented controls

| Boundary | Implemented control | Residual consideration |
|---|---|---|
| Zeek network path | Traffic Mirroring filter and EC2 Security Groups | Coverage depends on source ENI, filter, enabled session and capture performance |
| Sensor identity | Dedicated `blueguard-sender` account and Ed25519 key | Requires protected private key and lifecycle rotation |
| SSH server identity | Pinned host key in root-managed `known_hosts` | Host-key changes require authenticated revalidation |
| SSH authorization | `from=10.20.1.9`, `restrict`, forced receiver command | Scope depends on SSH/SG configuration; keep accounts nonprivileged |
| Receiver writes | JSONL validation, deduplication, lock and atomic replace | Bounded store; errors can block ingestion |
| Store separation | Private receiver store; publisher-created file with read-only group access | Host-local file permissions and node dependency |
| Publisher service | `systemd` oneshot, `PrivateNetwork`, `ProtectSystem` and scoped writable paths | Publisher still executes as root for controlled publication |
| Application container | non-root UID/GID 10001, read-only filesystem, all capabilities dropped, no privilege escalation, `seccomp: RuntimeDefault`, token automount disabled | Does not replace application security review |
| Kubernetes access | Private `ClusterIP` and operator SSH tunnel; no public Ingress | App has no user-facing login or per-customer authorization; no NetworkPolicies in namespace at rc4 review |
| Credentials in this archive | Placeholder local config; no private key or live token intended | Review metadata and evidence before any public push |

An unauthorized SSH command (`id`) was rejected with exit code 126 in the restricted-receiver test. This is a targeted authorization check, not a full penetration test.

## Controls not yet established

For the proposed M5 Source Connector, no source-host permission, manager
stream identity, credential, transport, central commit or restore control has
yet been admitted. M5.2 must review a read-only, least-privilege scope for one
named Manager without altering Wazuh alert generation or Filebeat; protect
network metadata and identity evidence; and define failure and rollback
handling. An unproved segment identity or continuity must fail closed.
Acknowledgment requires durable, recoverable central commit, and M5.3 must
address local-only unacknowledged records that a central witness cannot prove
complete after restore. The M4 security-review timing exception does not
apply. See [decisions](decisions.md) and [product requirements](product/PRODUCT_REQUIREMENTS.md).

WP-1A.1 adds an offline synthetic local store only. It requires an owner-only
state directory and database, holds a Linux directory-inode `flock`, checks
that the path still names that inode, and refuses corruption, unsupported
schema and declared restore. Explicit initialization refuses pre-existing state;
existing-store open cannot recreate a missing database or directory. The lock
excludes cooperating processes; SQLite foreign keys, unique constraints and
insertion/update/delete triggers guard accidental inconsistent writes through
ordinary connections, including `INSERT OR REPLACE` with recursive triggers
disabled. They do not establish an adversarial security boundary or protect
against privileged schema/database replacement, same-owner tampering
or a rollback that also erases every independent witness. There is no source
credential, network transport, central receipt or live Manager access in this
slice. Focused security review and N-08 remain gates for later work.

WP-1A.2 adds synthetic-only T1 in the same private store. It checks active
epoch, segment witness, raw/payload digests, exact contiguous coverage and
logical capacity inside one SQLite transaction. Startup refuses missing
archive or pending membership, orphan rows, invalid digests and noncontiguous
coverage. All acquired records stay pending. The 10,000-record and 10 MiB
logical limits do not guarantee disk or journal headroom. The synthetic
witness cannot prove real Manager continuity, and no transport, credential,
receipt or authorization boundary was added. Same-owner tampering, full local
rollback and host power loss remain unverified; independent security review
is required before later integration.

Focused WP-1A.2 remediation bounds synthetic witness range metadata before
storage and on recovery, streams the complete startup acquisition audit, and
checks T1 tail consistency and logical capacity inside each transaction.
Recovery now rejects archived raw bytes with embedded LF inconsistent with one
complete record. The witness stores a segment digest and ranges, not the full
original segment; these checks do not prove arbitrary same-owner database
tampering or universal provenance. The synthetic metadata cap and local tests
do not establish real Manager admission or operational capacity.

WP-2A adds a separate private, single-owner synthetic central SQLite store.
The receiver accepts a trusted test principal context separately from
untrusted envelope bytes. Its own registry binds principal, namespace,
operation, envelope version and authorization generation; revocation and
ingestion serialize in one owner/transaction domain. Current authorization
and a declared-restore gate are checked for new ingestion and replay.
One history slot and its charged logical bytes are reserved for revocation of
each enabled principal. Repeat revocation is idempotent. This prevents normal
logical capacity exhaustion from blocking revocation, but does not guarantee
durability under filesystem exhaustion, I/O or host failure.
Historical binding and generation remain in immutable receipt/history data,
but a past receipt is not a present permission grant. This synthetic control
interface does not authenticate an arbitrary caller with code execution and
does not implement SSH, TLS, credentials or distributed fencing. The
receiver verifies payload and envelope bytes, not original raw-source bytes
or the supplied fingerprint's semantic meaning. Local-only records are not
proved complete by central receipts. Same-owner/privileged tampering, full
database rollback, host-crash durability and restore reconciliation remain
outside WP-2A; M5.2/M5.3 and N-08 stay mandatory.

- End-user authentication/MFA, application authorization and multi-tenant isolation.
- Production TLS termination, customer access gateway, network policy and end-to-end access auditing.
- Backup/restore with recovery objectives, automated retention and secure data erasure.
- Automated alerting for ingestion lag, collector/publisher failures, file limits or unexpected sensor silence. rc4 exposes quality/health assessments but does not alert or verify sensor connectivity.
- Continuous deployment, vulnerability scanning, image provenance, registry and immutable image-digest deployment. The project owner reports that BlueGuard CI run #3 passed on consolidated commit `caa8ce1`, but CI did not deploy or validate the recovered host pipeline, Zeek policies, or fresh end-to-end AWS behavior.
- Validated detection/correlation rules and Wazuh ingestion into BlueGuard.

**Deployment constraint:** do not publish the current API via a public LoadBalancer or Ingress until authentication and authorization are implemented. The presence of synthetic alerts must not be presented as detection evidence.

## rc4 release and frontend safeguards

The parallel Canary used a distinct selector and loopback-only port-forwarding. It inherited the read-only Zeek mount and existing container restrictions; it was deleted after promotion. The QA container ran as UID/GID 10001 with no network, read-only filesystem, dropped capabilities and `no-new-privileges`. The Quality Gate UI uses external JS/CSS under the existing CSP, `textContent` for dynamic content, response validation, a 10 s request timeout and stale-value clearing on request failure. UI smoke tests covered asset availability and security headers, not all browser behavior.

The planned rc5 AWS collector must be separate from FastAPI, use an approved read-only IAM role, avoid long-lived credentials in images or repository, and retain explicit authorization-error and missing-data states. No new IAM policy or role has been created by the recorded rc4 work.
