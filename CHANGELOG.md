# Changelog

This changelog records changes to repository artifacts and verified technical milestones; documentation edits are not described as deployments.

## 2026-11-30 — M4 offline imported-alert implementation and documentation reconciliation

- Committed the versioned offline imported-alert contract, strict normalization, logical generation/source-state model and separate read-only API at `4da1fef`, parent `906f04c`. The default provider has no configured source; no live Wazuh acquisition, durable publisher, imported-alert UI or deployment was added.
- The project owner supplied BlueGuard CI #9 logs for `4da1fef`: 176/176 indexed manifest checks, 41/41 host tests, 141 application tests and 87 subtests, successful QA/application image builds and Kustomize checks. The separately documented 59/59 Zeek offline tests were not part of CI. The CI run was not independently queried in the closeout review.
- Reconciled M4 as the accepted offline scope and retained definitive Wazuh source/API validation, durable cursor/publication, crash recovery and operational limits as mandatory M5 gates. The imported-alert UI remains a Technical Alpha requirement; P-07–P-09 and customer security gates remain open.
- The M4 documentation closeout was subsequently committed at `174e345`; GitHub Actions CI #10 run and step conclusions succeeded on that commit, while detailed counts remain owner-reported. The owner formally closed M4 on 30 November 2026. M5.1 remains open, and M4 closure does not authorize M5 implementation or live operations.

## 2026-11-24 — Telemetry Quality Gate and rc4 deployment

- Reviewed MTU/offloading, UDP socket and kernel counters, and historical AWS mirror/skip metrics; no new MTU experiment was required for the application release.
- Consolidated existing snapshot, publisher and ingestion assessments into policy v1 at `GET /api/v1/telemetry/quality`; added a read-only dashboard panel with reasons and explicit unknown/unavailable handling.
- Validated 54 application tests (37 existing, 14 backend, 3 UI smoke tests). Fixed source-file readability for the non-root QA container and scoped an ingestion UI regression assertion to its own section. One Starlette test-client deprecation warning remained.
- Built rc4 incrementally from the rc3 runtime without network access; verified 24 file checksums, UID 10001 and six required OpenAPI routes. Imported the image into k3s containerd.
- Validated an isolated parallel Canary, seven HTTP endpoints and the main Service selector. Promoted rc4 with a successful rolling update and deleted the Canary. Final observation: main Pod 1/1 Ready, zero restarts; rc3/rc4 images retained.
- At release verification, 11 Zeek records had 9,136,929 aggregate missed bytes; the snapshot and ingestion receipt were stale while publisher heartbeat was healthy. Quality Gate correctly reported `degraded` with `gaps_observed`.
- Updated documentation and selected evidence only. Confirmed the uploaded repository contains v0.4.2-lab sources, not the complete rc4 tree. No source synchronization, additional runtime change or AWS shutdown is claimed by this archive update.
- Next: rc5 CloudWatch collector and session inventory; not implemented. Manual browser refresh verification remains unconfirmed in the retained terminal evidence.

## 2026-11-20 — Repository documentation curation

- Replaced personal working notes and meeting-specific material with technical architecture, experimental measurements, test matrix, security controls, limitations and operations documentation.
- Removed obsolete duplicate status snapshots and historical instructions that described LIVE-AD-05 as merely planned.
- Preserved v0.2.0 application source, historical infrastructure examples and structured laboratory evidence without claiming that v0.4.2 source was included.
- Regenerated the file-integrity manifest. **No EC2, Kubernetes or application runtime changes were made as part of this archive revision.**

## 2026-11-19 — Verified laboratory milestones

- LIVE-AD-05: controlled 5 MiB HTTP upload at 32 KiB/s, Zeek `missed_bytes=0` on observed connection UID `CQN9op1cWFef1nHdCj`.
- Incremental Zeek collector, private SSH receiver and publisher implemented on Linux hosts; retry, deduplication and rotation scenarios validated.
- `systemd` collector and publisher timers activated and automatic runs observed.
- BlueGuard API **v0.4.2-lab** built and deployed to k3s; one Pod ready; endpoints and one Zeek record verified.
- Dashboard polling and UI state updates tested in a separate synthetic preview.

## 2026-11-18 — AWS Traffic Mirroring validation

- LIVE-AD-03/04: controlled 5 MiB HTTP transfers observed at 256 and 64 KiB/s.
- Cross-checked mirror/skip packet counters, network captures and Zeek connection records; quantified missing mirrored packets and Zeek `missed_bytes`.

## 2026-11-16 — Initial application and HTTP capture

- Preserved original BlueGuard API v0.2.0 sources and example Kubernetes deployment.
- Verified a three-request HTTP mirroring smoke test and captured Zeek JSON connection records.
