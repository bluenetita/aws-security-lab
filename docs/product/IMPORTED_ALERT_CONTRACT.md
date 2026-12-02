# Canonical Imported Alert Contract v1 — M4 offline implementation

Status: **scoped offline implementation accepted; M4 formally closed by the owner on 30 November 2026**. Committed implementation `4da1fef` adds strict canonical models, fixture normalization, a logical in-memory generation/source-state model, and separate read-only FastAPI routes. Its parent `906f04c` is the M3 documentation baseline. Documentation closeout was committed at `174e345`; GitHub Actions API inspection verified successful CI #9 and #10 run and step conclusions on the respective commits, while detailed test counts remain owner-reported. The default routes have no configured imported source. No filesystem publisher, live collector, imported-alert UI, or blanket product ADR approval follows. The original M4.2 proposal and independently authored examples remain below as dated design history; the scoped M4/M5 disposition is in [decisions](../decisions.md). See [product requirements](PRODUCT_REQUIREMENTS.md), [roadmap](PRODUCT_ROADMAP.md), and [project state](../PROJECT_STATE.md).

Normative **MUST**, **MUST NOT**, and **SHOULD** define accepted M4 offline behavior within the scoped disposition. Values called *offline candidates* require operational calibration in M5. No Wazuh source code, rules, configuration, or fixture is incorporated here.

## 1. Scope and non-goals

The first implementation serves one configured source instance and only independently authored test data. It defines a source-independent canonical envelope, a Wazuh-specific normalization policy, a read-only imported-alert API, source-state reporting, bounded paging, and logical publication/recovery behavior. The envelope permits future source types through a reviewed registry; v1 initially registers only `wazuh_indexer`. The API cannot imply that an Indexer connection exists in rc4.

The following are outside M4.2: application models, endpoints, collectors, storage, a database, a new dependency/service, live Wazuh access, agent inventory, investigation writes, correlation, a UI change, customer access, and changes to the existing Zeek Quality Gate. Indexer metadata is only a candidate source of stable identity. Neither its stability nor the selected Wazuh version/API is verified. No live identity fallback is approved.

## 2. Architecture, routes, and trust boundaries

```text
future Wazuh Indexer -> external least-privilege acquisition layer
                     -> validation/normalization with trusted source context
                     -> private bounded store and immutable generation publisher
                     -> read-only published generation -> FastAPI -> private browser
```

FastAPI MUST NOT poll Wazuh, hold Wazuh credentials, or write to the collector store. The publisher, not an imported document, assigns source instance, acquisition time, generation, and provenance. The application retains the rc4 non-root/read-only security controls and private access model. `ClusterIP` alone does not establish pod isolation.

The separate read-only routes are `GET /api/v1/imported-alerts`, `GET /api/v1/imported-alerts/{canonical_event_id}`, and **separate-prefix** `GET /api/v1/imported-alert-sources/current/state`. The source-state path cannot be captured by the detail path. Detail IDs MUST match `^bgid1_[0-9a-f]{64}$`; unknown well-formed IDs return 404, malformed IDs 422. The first source-state route describes exactly the configured source; it does not imply a source registry. Future multi-source routing requires a versioned review. A missing or invalid published generation makes list/detail return 503 with a typed reason; source-state remains able to report `unavailable` when configured. No route accepts writes.

The imported list/detail responses MUST contain only `provenance=imported`. M4.5 offline tests inject independently authored, schema-valid imported *test publications* through a dependency override; this is a test harness, not a runtime fixture fallback. An isolated fixture-inspection response, if later needed, MUST identify `replayed_fixture` and MUST NOT share the normal imported feed. Restart/recovery rereads of actual imported source events retain `imported` provenance.

### M4.5 offline API boundary and response choices

The default application has **no configured imported source** and its read-only state dependency returns `None`. All three new routes then return HTTP 503 with `{"detail":"source_unconfigured"}`; they do not invent a source identity, successful query, health observation, or fixture publication. Tests may override that dependency with one immutable `ReferenceState` per request. A configured state with no generation yields a versioned source-state object with `publication_freshness=unavailable` and `publication_reason=no_generation`, while list/detail return HTTP 503 `no_generation`. A publication whose time is more than 60 seconds ahead of the evaluation clock is unavailable to list/detail with HTTP 503 `publication_clock_skew`; the source-state route still reports its independent dimensions. A valid stale publication remains readable and is identified as stale by the separate source-state route. An empty valid generation returns HTTP 200 with empty `items` and `next_page_token=null`.

The new list route returns exactly the §9 list fields; detail returns the exact canonical alert envelope, and configured source state returns the exact §8 object. Every request captures one immutable state reference and one trusted UTC evaluation time. Errors from these routes use bounded `{"detail":"<code>"}` responses without supplied values: 404 `alert_not_found`, 409 `stale_generation`, 422 `invalid_query`, `invalid_canonical_event_id`, or `invalid_page_token`, and 503 `source_unconfigured`, `no_generation`, `publication_clock_skew`, or `invalid_generation`. The last code is reserved for an invalid trusted provider object or an impossible default-window boundary; it is not produced by the normal immutable reference state. Unconfigured source and unavailable publication checks precede request parameter checks. No global legacy error handler changes. The state route uses the separate literal path `/api/v1/imported-alert-sources/current/state`; no dynamic imported-alert detail route can capture it. Detail and state routes reject any nonempty raw query string. No HTTP route acquires, publishes, or changes state.

## 3. Wire rules and canonical envelope

**Two distinct entry points are required.** The untrusted-source adapter parses one bounded JSON document, reads only the exact fixture paths below, performs only the documented timestamp, port, protocol, and IP conversions, and assigns trusted context. The canonical-envelope validator accepts an already normalized mapping, rejects coercion, extra or missing wire fields, noncanonical strings/timestamps/IPs, and inconsistent derived IDs/severity/reasons. It also checks trusted context equality. A successful fixture adapter test is **not** evidence that a live Wazuh Indexer response has this shape.

The independently authored fixture paths are `timestamp` (required), `rule.id` (required), `rule.level` and `rule.description` (optional), `agent.id` (optional), and `data.src_ip`, `data.dest_ip`, `data.src_port`, `data.dest_port`, `data.dest_proto` (optional). `source_event_id`, `source_type`, `source_instance_id`, `provenance`, and `acquired_at_utc` come **only** from a typed trusted acquisition context supplied beside the fixture bytes. No source-ingestion time path is claimed; v1 fixture normalization emits `source_ingested_at_utc=null`. Source documents containing any canonical trusted-context field are rejected as override attempts, even if the supplied value matches the configured one. Unknown other source keys are ignored after bounded parsing and are not retained. A missing optional summary, agent, or network member produces `null` or omission **without** warning; an explicitly JSON `null` optional input has the same behavior. Missing or null `rule.level` alone produces `missing_original_severity`; present invalid non-null optional values produce their typed `invalid_*` warning.

The fixture root and `rule` must be objects; a missing/invalid `timestamp` or `rule.id`, or a present non-null non-object `data`, blocks normalization as `invalid_source_document`. An absent or null `agent`/`data` container denotes absent optional context. A present non-null non-object `agent` is omitted with `invalid_agent_id`. The parser's byte, depth, array, and string limits take precedence over optional-field warnings. All failures expose only a typed code, never the offending source value. These M4-F08 rules are tested independently of any live Wazuh schema.

All JSON input is UTF-8. Duplicate object keys, invalid UTF-8, unpaired surrogates, non-finite numbers, excessive nesting, and extra top-level **canonical envelope** fields MUST be rejected. The canonical validator MUST type-check before coercion: JSON booleans are never integers; `8.0` and `"8"` are not accepted as severity level 8. Unknown source document keys are ignored only by the bounded fixture adapter. Optional fields are explicit JSON `null` in the serialized canonical envelope even when their untrusted source path was absent; canonical input missing a wire field is rejected.

Source times accept a string of at most 40 UTF-8 bytes in the form `YYYY-MM-DDTHH:MM:SS[.ffffff](Z|±HH:MM|±HHMM)`, with 0–6 fractional digits, a real Gregorian date, no leap second, and an explicit offset within ±14:00. `Z`, `+00:00`, and `+0000` are accepted; `-00:00` and `-0000` are explicitly rejected as unknown/negative-zero offset. Serialize every accepted time as `YYYY-MM-DDTHH:MM:SS.ffffffZ`, preserving microsecond precision exactly; do not round or silently discard extra digits. Canonical-envelope input accepts **only** that fixed UTC serialization. Invalid calendar/offset values and UTC conversion overflow are validation errors, never unhandled exceptions. For validation, the trusted `acquired_at_utc` is the deterministic reference: `event_at_utc` MUST NOT exceed it by more than 300 seconds (equality accepted). A future optional source-ingestion time beyond that tolerance is omitted with a warning. No lower event-age bound is imposed by the envelope; replay and retention policies handle age separately.

String bounds below are UTF-8 **bytes** after JSON decoding unless a character bound is also stated. Strings MUST contain Unicode scalar values, no NUL or C0/C1 control characters, and no leading/trailing whitespace unless stated otherwise. Do not apply NFC/NFKC, case-folding, trimming, or other normalization to opaque source identifiers. The published object uses the exact field names below. Warning reasons are distinct, sorted lexicographically, and bounded to 16 entries. If more than 16 optional normalization failures arise, reject the document as `invalid_data` rather than suppressing evidence. An invalid required field rejects the document and blocks the entire attempted publication.

| Field | Type and bound; required? | Origin, accepted representation, and meaning | Missing/invalid behavior; serialization |
| --- | --- | --- | --- |
| `schema_version` | JSON integer literal `1`; yes | Trusted publisher; envelope wire version, independent of identity version. | Reject absent/other; serialize `1`. |
| `source_type` | Enum `wazuh_indexer`; yes in v1 | Trusted configured acquisition type, never document text. | Reject absent/unregistered; exact lowercase string. |
| `source_instance_id` | ASCII 1–64 bytes, `[a-z0-9][a-z0-9._-]*`; yes | Trusted configuration identifies one bounded query scope; immutable across its lifetime. | Reject absent/invalid; exact configured bytes. Rotation of identity is a reviewed migration. |
| `source_event_id` | UTF-8 1–256 bytes; yes | Opaque **verified stable** source alert identifier from acquisition metadata; not Wazuh `rule.id`, `agent.id`, or Zeek `uid`. | Reject absent/invalid/unstable; serialize exact decoded scalar sequence without normalization. No fallback approved. |
| `canonical_event_id` | ASCII `bgid1_` + 64 lowercase hex; yes | Derived by identity algorithm v1 below. | Recompute a supplied value and reject mismatch; serialize derived value. |
| `rule_id` | UTF-8 1–80 bytes; yes | Validated source rule/detection ID; Wazuh candidate is string `rule.id`. | Reject absent, wrong type, controls, or over-limit; preserve exact value. |
| `event_at_utc` | Timestamp as specified above; yes | Wazuh candidate `timestamp`, the alert time; do not substitute Zeek `data.ts`. | Reject absent/invalid/excessive future skew; serialize fixed UTC microseconds. |
| `source_ingested_at_utc` | Timestamp or `null`; no | Only a documented source ingestion time, if the chosen API exposes one. | Missing -> `null`; malformed/future -> `null` + `invalid_source_ingested_time`. Never substitute event/acquisition time. |
| `acquired_at_utc` | Timestamp; yes | Trusted acquisition-layer clock at receipt, not document input. | Reject invalid trusted context; fixed UTC microseconds. |
| `original_severity` | Object `{ "scale": "wazuh_rule_level", "value": integer 0–16 }` or `null`; no | Valid integer `rule.level`; preserve original Wazuh value. | Missing -> `null` + `missing_original_severity`; invalid -> `null` + `invalid_original_severity`; no coercion. |
| `normalization_policy_version` | Enum `wazuh-level-v1`; yes | Trusted BlueGuard mapping policy, not a source field. | Reject absent/unsupported; exact string. |
| `normalized_severity` | Enum `low`, `medium`, `high`, `critical`, `unknown`; yes | Derived only from valid original severity under stated policy. | Recompute and reject supplied mismatch; `unknown` when original severity is null. |
| `summary` | String 1–512 Unicode scalar values **and** ≤2048 UTF-8 bytes, or `null`; no | Validated source `rule.description` as plain display text. | Missing -> `null`; invalid/over-limit -> `null` + `invalid_summary`. Never parse network context from prose or render it as HTML. |
| `provenance` | Enum `imported`, `synthetic`, `replayed_fixture`; yes | Trusted publication path, never document input. | Reject absent/mismatch; normal imported API admits only `imported`. |
| `agent_id` | UTF-8 1–80 bytes or `null`; no | Validated `agent.id`; identity of an observed Wazuh agent within the source context. | Missing -> `null`; invalid -> `null` + `invalid_agent_id`. Does not prove endpoint ownership. |
| `network` | Object below or `null`; no | Allowlisted explicit source fields only, never description text. | Missing/all members invalid -> `null`; each invalid member is omitted with a typed reason. No inferred direction or endpoint certainty. |
| `confidence` | `null` in v1; yes | No verified Wazuh confidence measure exists in inspected evidence. | Any non-null imported value is rejected as unsupported; serialize `null`. Future confidence needs a versioned source policy. |
| `quality_ref` | `null` in first implementation; yes | Reserved for a trusted separate source/time-window Assurance reference, not a source field. | Non-null rejected in first implementation; serialize `null`. No quality-to-severity mapping. |
| `source_ref` | `null` in first implementation; yes | Reserved for a reviewed, bounded locator derived from source metadata. | Non-null rejected until source format/privacy review; serialize `null`. No raw document, index query, path, or credential. |
| `normalization_reasons` | Array of 0–16 unique reason enums; yes | Trusted validator output for omitted/normalized optional input. | Sort lexicographically; reject unknown, duplicate, or overflow codes. Empty array when none. |

`network` permits only `source_ip`, `destination_ip`, `source_port`, `destination_port`, and `protocol`, each optional. At least one valid member is required for a non-null object. Source IPs accept a string of at most 45 ASCII bytes parsed as IPv4 or IPv6 and serialize in canonical compressed form; IPv6 zone/scope identifiers containing `%` are rejected. **BG-BUG-004 portability policy:** IPv4-mapped IPv6 always remains IPv6 and serializes as `::ffff:` followed by two lowercase hexadecimal 16-bit groups without leading zeroes, such as `::ffff:c000:20a`. Mixed IPv4 notation, uppercase, and zero-padded input normalize to that form; strict canonical input rejects those alternative spellings. Ordinary IPv4 and IPv6 use the standard compressed form. This explicit rule keeps semantic fingerprints stable across Python 3.12/3.13 `ipaddress` rendering differences. IP canonicalization does not alter opaque source identifiers. Source ports accept a JSON integer or an ASCII decimal string matching `0|[1-9][0-9]{0,4}`, value 0–65535, then serialize as a JSON integer. Booleans, signs, leading zeroes, and floats are invalid. Source protocol accepts an ASCII case-insensitive spelling of `tcp`, `udp`, or `icmp` and serializes lowercase; unknown protocols are omitted. **Canonical** network ports accept integers only; canonical IP and protocol strings must already be canonical. Invalid-member reason codes are `invalid_network_source_ip`, `invalid_network_destination_ip`, `invalid_network_source_port`, `invalid_network_destination_port`, and `invalid_network_protocol`. The canonical object rejects arbitrary keys. Missing or null source members generate no warning; present invalid non-null members do.

The warning-code registry for v1 is exactly the five `invalid_network_*` codes above plus `invalid_source_ingested_time`, `missing_original_severity`, `invalid_original_severity`, `invalid_summary`, and `invalid_agent_id`. A missing optional summary, agent, or network member requires no warning. A present but null optional member is treated as missing. The adapter MUST NOT retain source payloads to explain warnings.

The global 2048-byte JSON-string parser bound applies **before** field-specific normalization. For example, a 513-character ASCII description is parsable but becomes `summary=null` with `invalid_summary`; a 2049-byte source string blocks the document at the parser boundary. Canonical `network` objects omit missing members rather than serializing null member values; only the top-level optional `network` field is explicit `null`.

## 4. Independently authored synthetic examples

The following is a **test vector**, not a Wazuh sample or a live imported alert. The fixture's event ID is invented for offline tests, and its provenance prevents it from entering the normal imported feed. The canonical ID follows the algorithm in §5.

```json
{
  "schema_version": 1,
  "source_type": "wazuh_indexer",
  "source_instance_id": "wazuh-test-01",
  "source_event_id": "fixture-alert-001",
  "canonical_event_id": "bgid1_65c67da8c1651e2ca825e09b4a39432f5278a175d2f14daaef5decf93d83ec7e",
  "rule_id": "TEST-1001",
  "event_at_utc": "2026-11-26T10:00:00.000000Z",
  "source_ingested_at_utc": null,
  "acquired_at_utc": "2026-11-26T10:00:05.000000Z",
  "original_severity": {"scale": "wazuh_rule_level", "value": 8},
  "normalization_policy_version": "wazuh-level-v1",
  "normalized_severity": "medium",
  "summary": "Synthetic contract test event",
  "provenance": "replayed_fixture",
  "agent_id": "test-agent-01",
  "network": {
    "source_ip": "192.0.2.10",
    "destination_ip": "198.51.100.20",
    "destination_port": 443,
    "protocol": "tcp"
  },
  "confidence": null,
  "quality_ref": null,
  "source_ref": null,
  "normalization_reasons": []
}
```

An isolated API test may construct the same semantic event with `provenance=imported` through a **test-only trusted publisher** and temporary publication root. Its fake source identity remains test data; no production environment variable or default fixture path may silently enable that feed. A second fixture with missing `rule.level` must yield `original_severity=null`, `normalized_severity=unknown`, and `normalization_reasons=["missing_original_severity"]`.

## 5. Identity algorithm v1 and exact vectors

Identity version **1** is independent of `schema_version=1`. Changing envelope fields or normalization policy does not automatically change identity. The domain prefix is exact ASCII bytes `BlueGuard\x00ImportedAlertIdentity\x00`, followed by one byte `0x01` (identity version), one byte `0x03` (field count), then three fields in order: `source_type`, `source_instance_id`, `source_event_id`. Encode each as a strict UTF-8 byte sequence preceded by its length as an unsigned 32-bit **big-endian** integer. No BOM, terminator, Unicode normalization, trimming, or case folding applies. Enforce the input constraints in §3 before hashing. The result is `bgid1_` plus lowercase hex SHA-256 of the complete byte stream. A supplied canonical ID is never trusted; recompute and compare exactly.

| Input tuple (`source_type`, `source_instance_id`, `source_event_id`) | Final field length/bytes | Total encoded bytes | Expected ID suffix |
| --- | --- | ---: | --- |
| `wazuh_indexer`, `wazuh-test-01`, `fixture-alert-001` | 17 / `666978747572652d616c6572742d303031` | 89 | `65c67da8c1651e2ca825e09b4a39432f5278a175d2f14daaef5decf93d83ec7e` |
| `wazuh_indexer`, `wazuh-test-01`, `a\|b` | 3 / `617c62` | 75 | `9ef63671001fc35eaf6f3c246f2596f1d6c9cd29f9927383261c4f08f97daa6f` |
| `wazuh_indexer`, `wazuh-test-01`, `café` (U+00E9) | 5 / `636166c3a9` | 77 | `ad19925b4df696dd4a0892f5dd41ca7b67451233c6a2cfff013c57b91113331a` |
| `wazuh_indexer`, `wazuh-test-01`, `café` (`e` + U+0301) | 6 / `63616665cc81` | 78 | `0be9f6b090ea27c7b5a196746c2201a5f103d8e05cf91d5450f104fff479f7aa` |

The first complete encoded byte string, for an independent implementation check, is:

```text
426c7565477561726400496d706f72746564416c6572744964656e74697479000103
0000000d77617a75685f696e6465786572
0000000d77617a75682d746573742d3031
00000011666978747572652d616c6572742d303031
```

The distinct composed/decomposed vectors guard against accidental identifier aliasing. These values were calculated locally with .NET SHA-256 over the specified bytes; the implementation acceptance suite must independently reproduce them. Wazuh Indexer `_id`/`_index` stability across rollover, reindexing, and recovery remains an M5 verification gate. Rule, agent, timestamp, and Zeek UID combinations are not approved fallback identities.

## 6. Semantic deduplication and conflicts

Deduplicate on the canonical identity. To distinguish a repeat from changed source content, compute `semantic_fingerprint` as SHA-256 over strict UTF-8 canonical JSON of the following projection: `rule_id`, `event_at_utc`, `original_severity`, `summary`, `agent_id`, and `network`. The projection includes every key, with absent optional values represented as `null`. Serialize object keys in Unicode code-point order (all v1 keys are ASCII), no insignificant whitespace, UTF-8 unescaped non-ASCII, JSON lowercase `null`, canonical UTC strings, canonical IP strings, JSON integers only, and no trailing newline. Prefix the JSON bytes with exact ASCII `BlueGuard\x00ImportedAlertSemantic\x00` and one byte `0x01` before hashing. This semantic-fingerprint version is separate from both envelope and identity versions.

Exclude `acquired_at_utc`, `source_ingested_at_utc`, publication metadata, `source_ref`, `quality_ref`, `confidence`, normalized severity, normalization policy version, normalization reasons, and provenance from this comparison. These are acquisition, derived, or publication facts that can change without changing the source alert. A future mapping-policy revision re-derives display severity in a new generation while preserving identity and semantic fingerprint. If a revision changes the semantic projection itself, version the fingerprint algorithm and migrate/recompute before comparing; do not compare different fingerprint versions as if equal.

For the complete synthetic example in §4, the canonical semantic JSON projection is **306 UTF-8 bytes** and the expected fingerprint hex is `3fb06e0a1092f0e5976554893a3d9f91eaf26033cbe631c571fc6a47836b1369`. This independently reproduced vector is normative for tests. Semantic comparison concerns **accepted canonical content**, not equality of the original raw source payload.

An identical identity and fingerprint is a duplicate; count it without a new alert. An identical identity with a different same-version fingerprint is `identity_conflict`: retain the previously accepted semantic event, reject the new version, increment conflict/rejection counters, and expose a typed failure. Store only bounded identity/fingerprint and reason evidence needed for audit, never raw-payload quarantine. A collision or inconsistent trusted source scope is fatal to that attempt. No previous valid generation or committed cursor is overwritten on a conflict.

## 7. Severity and provenance policy

The reference evidence contains `rule.level`; the request reports official Wazuh levels 0–16. **BlueGuard policy** `wazuh-level-v1` maps 0–5 to `low`, 6–9 to `medium`, 10–14 to `high`, and 15–16 to `critical`. These bands are not claimed as official Wazuh severity bands. Missing/invalid original level produces `unknown` and the reason code in §3. A valid source level stays in `original_severity` even if policy changes. A future source type needs its own approved normalization policy.

Severity, confidence, source health, telemetry quality, and provenance are independent. Degraded quality MUST NOT suppress an alert or lower its severity. `synthetic` denotes an authored demonstration, `replayed_fixture` an offline fixture replay, and `imported` an acquired real-source event or its idempotent recovery reread. The normal imported API rejects the first two. An empty feed does not prove a healthy source.

## 8. Source-state contract

The `GET /api/v1/imported-alert-sources/current/state` route returns a versioned source-state object for a configured source even before a valid generation exists. The M4.4 reference model builds this object in memory; M4.5 registers its read-only route. Its exact v1 field set is `schema_version`, `source_type`, `source_instance_id`, `query_scope_id`, `acquisition_outcome`, `acquisition_failure_reason`, `last_attempt_at_utc`, `last_successful_query_at_utc`, `last_publication_at_utc`, `generation_id`, `committed_complete_through_utc`, `replay_overlap_seconds`, `accepted_count`, `rejected_count`, `duplicate_count`, `conflict_count`, `processed_count`, `pages_received`, `raw_bytes`, `publication_freshness`, `publication_reason`, `source_health`, `source_health_observed_at_utc`, `source_health_scope_id`, and `source_health_method`. There is no ambiguous combined `failure_reason`. Nullable times/ID are `null` until observed; counters describe the most recent attempt, never lifetime totals. Do not expose a vendor pagination token or credential. An unconfigured runtime has no source identity to report and returns the typed 503 in §2.

The state wire format uses the same fixed UTC timestamp serialization as §3. `query_scope_id` is trusted ASCII 1–64 bytes with the `source_instance_id` pattern; `generation_id` is a lowercase canonical UUIDv4 string or `null`. `replay_overlap_seconds` is the JSON integer `900` in the offline policy. `accepted_count` means candidate **new** records processed in the attempt, regardless of a later publication failure. `processed_count = accepted_count + rejected_count + duplicate_count`; `conflict_count ≤ rejected_count`. Successful attempts have zero rejected and conflict counts; `success_nonempty` includes at least one accepted or duplicate hit, while `success_empty` has zero processed hits. The five document counters are JSON integers 0–10,000 (booleans excluded); `pages_received` is 0–100 and `raw_bytes` is 0–10,485,760. A first excess is reported as `capacity_exceeded` before that excess is counted. `source_health_observed_at_utc` is a timestamp or `null`; `source_health_scope_id` and `source_health_method` are trusted ASCII 1–64-byte identifiers or `null`, and MUST be `null` when health is `unknown`. When health is `available` or `unavailable`, all three observation fields are required and the observation scope MUST match the state query scope, including when state is constructed directly. Unknown or extra state fields and unsupported state versions are rejected. A future invalid on-disk state file must produce a bounded `unknown`/`unavailable` response, not a fabricated successful observation; M4.4 has no state file.

Three independent state dimensions are required:

| Dimension | Values and evidence |
| --- | --- |
| `acquisition_outcome` | `never_attempted`, `success_nonempty`, `success_empty`, `authorization_error`, `transport_error`, `invalid_data`, `unsupported_schema`, `capacity_exceeded`, `retention_gap`, `cursor_unverifiable`, `publication_error`. A complete query with zero source documents is `success_empty`; a nonempty duplicate-only query is `success_nonempty`. `publication_error` records a complete query followed by a simulated failure before commit. `last_successful_query_at_utc` records completed query evidence independently of publication. |
| `publication_freshness` | `unavailable` if no valid generation/invalid publication or age is **below -60 s**; `current` for age **-60 through 900 s inclusive**; `stale` for age **above 900 s**. An unavailable future publication has `publication_clock_skew`. The 900 s offline threshold requires M5 calibration. |
| `source_health` | `unknown` without an independently acquired observation, otherwise `available` or `unavailable` with its own observation time, scope, and method. A successful or empty alert query MUST NOT set this dimension. M4 fixture state uses `unknown`. |

`acquisition_failure_reason` is one of `none`, `authorization_error`, `transport_error`, `malformed_document`, `oversized_document`, `identity_conflict`, `capacity_exceeded`, `retention_gap`, `cursor_unverifiable`, or `publication_error`; unknown values fail validation. `publication_reason` is independently one of `none`, `no_generation`, `invalid_generation`, `publication_clock_skew`, or `stale_publication`. It describes the *currently visible* generation, not the latest acquisition attempt; `invalid_generation` is reserved for a future reader that detects a corrupt publication and cannot occur in the validated in-memory reference model. A blocking validation error, conflict, incomplete query, capacity error, or publication failure updates bounded failure evidence without replacing the last valid alert generation **or committed cursor**. Exact duplicates and permitted optional normalization warnings are counted but do not by themselves block publication. A successful empty incremental query updates last-successful-query evidence and MAY publish a new complete generation containing retained alerts; it MUST NOT erase retained alerts merely because no new events matched. Authorization/transport/incomplete-query failures leave last-successful-query time unchanged. A complete query followed by publication failure updates last-successful-query time but leaves last-publication time and cursor unchanged.

## 9. API filtering, pagination, and offline bounds

List responses contain `schema_version=1`, immutable `generation_id`, `content_digest`, `published_at_utc`, normalized `filters`, `items`, and `next_page_token` (`null` at end). `items` are ordered by `(event_at_utc DESC, canonical_event_id DESC)`; canonical ID is the stable tie-breaker. Detail reads use the same current generation. No API response claims live streaming. A generation change can alter the total set; v1 does not promise a global total count.

Filters are exact `source_instance_id`, normalized severity, and `rule_id`, plus a half-open event-time interval `[from_utc, to_utc)`. Query parameter times use the same accepted timestamp grammar as §3 and normalize to fixed UTC microseconds. Both bounds MUST be provided together, `from_utc < to_utc`, and span MUST be ≤86,400 seconds. With neither time bound, default to `[generation.published_at_utc - 86,400 s, generation.published_at_utc)` so default paging is generation-stable; older retained events require an explicit interval. Omitted source means the single configured source. A different source instance is 422. Severity must be a v1 enum; rule ID follows the envelope bound. Omitted `limit` is 20; allowed limit is 1–100. No offset pagination is provided.

M4.6a accepts only `source_instance_id`, `severity`, `rule_id`, `from_utc`, `to_utc`, `limit`, and `page_token` on the list route. The raw ASGI query string is limited to 8192 bytes before decoding; non-ASCII transport bytes, malformed percent escapes, invalid UTF-8, more than seven fields, and malformed parameter structure return 422 `invalid_query` without echoing input. Percent-encoded UTF-8, literal percent signs and plus signs are decoded strictly. Exactly 8192 raw bytes are permitted; the first excess byte is rejected. An unknown parameter or any repeated key, even with the same value, is 422 `invalid_query`. Explicit empty values are invalid. Source instance must match the configured source exactly. Severity accepts `unknown`, `low`, `medium`, `high`, or `critical` in lowercase; rule ID is exact and bounded to 80 UTF-8 bytes. `limit` must be a canonical ASCII decimal string from `1` through `100` (no sign or leading zero). Explicit time bounds normalize to fixed UTC microseconds before filter hashing. The response `filters` object always has exactly `source_instance_id`, `severity`, `rule_id`, `from_utc`, and `to_utc`; omitted severity/rule become JSON `null`, and omitted time bounds become the generation-relative default. Alert order is `(event_at_utc DESC, canonical_event_id DESC)`. The lower interval edge is included, upper edge excluded; the detail route can retrieve a retained alert outside the list's default interval.

`next_page_token` is an untrusted, unpadded Base64URL encoding of canonical JSON containing exactly `v=1`, `generation_id`, `content_digest`, `filter_sha256`, `limit`, `last_event_at_utc`, and `last_canonical_event_id`. `content_digest` is the generation's exact `sha256:` value from §10. `filter_sha256` is lowercase SHA-256 hex of canonical JSON for the complete normalized `filters` object above, including default time bounds and source. Neither hash is an authorization signature. Encoded token length MUST be ≤1024 ASCII characters before decoding and decoded bytes ≤768; spelling must be canonical unpadded Base64URL and decoded JSON must exactly match canonical serialization. Reject malformed encoding, duplicate/extra/missing keys, wrong types, unsupported version, malformed publication identifiers, mismatched filters/limit, or a last tuple absent from the **eligible filtered records** with 422 `invalid_page_token`. After token shape validation, if **either** generation ID or content digest differs from the current publication, return 409 `stale_generation` before checking filters or continuation boundary, and require a fresh first page. The next page starts strictly after its eligible last tuple. An exhausted page has `next_page_token=null`; replaying a valid token for the last eligible tuple yields an empty page and null token. The token is unsigned: a client able to forge it can choose a later eligible starting tuple within the same publication and skip records. It grants no authorization. A client can reconstruct it for different valid filters and limits, and choose any eligible continuation boundary in the same current publication; filter and limit hashes detect accidental mismatch, not tampering. The server still enforces the configured source, current generation UUID and digest, filter eligibility, query span, page-size bound, and safe decoding. M4.5 implements no token persistence or signing key.

| Offline candidate bound | Measurement and enforcement | Exact boundary behavior |
| --- | --- | --- |
| Input document 64 KiB | 65,536 UTF-8 bytes per complete source hit, including source metadata, checked **before JSON deserialization**. After bounded parsing, traverse and enforce depth ≤16, decoded JSON string ≤2048 bytes unless a narrower field bound applies, and arrays ≤100 elements. The M4.3 implementation uses the standard JSON parser; it does not stream-parse or guarantee structural limits before allocation. | Exactly 65,536 allowed; 65,537 rejected as `oversized_document`. Required-field error rejects document; invalid optional fields follow §3. Parser memory remains bounded by document bytes but has no pre-allocation structure guarantee. |
| Generation 10 MiB and 10,000 records | 10,485,760 UTF-8 bytes of the complete canonical serialized generation, plus record count; publisher enforces before pointer switch. | Equality allowed on either bound; any excess rejects the entire candidate generation as `capacity_exceeded`, retaining the previous generation and cursor. |
| API page 100 | Validated integer `limit`, 1–100; default 20. | 100 accepted, 0/101 rejected with 422. Never construct an unbounded page. |
| Explicit query span 24 h | 86,400 elapsed UTC seconds after normalization, not local calendar days. | Exactly 86,400 accepted; larger, reversed, or one-sided bounds rejected with 422. Default interval specified above. |
| Replay overlap 15 min | 900 elapsed seconds before the last **source-proven complete** boundary on the abstract source-order axis, not an API query-span or retention value. | Equality allowed. Late source-order data within overlap can be deduplicated; a trusted source-order gap beyond it requires recovery and an operator decision, never silent advancement. Event time alone cannot identify such a gap. |
| Aggregate attempted acquisition | At most 100 source pages of at most 100 documents each, 10,000 documents total, and 10,485,760 cumulative raw UTF-8 source-document bytes before normalization. Count before each append/parse and stop at the first excess. | Equality on each bound allowed; excess is `capacity_exceeded`, blocks the attempted generation and cursor, and retains the prior valid pair. These offline work caps require M5 calibration. |

Query timeout, generation retention count/time, source retention, filesystem free-space floor, freshness threshold, and replay horizon are distinct operational parameters. M5 must select and measure them for the chosen Wazuh version and workload. A 24-hour API query span is not a 24-hour source retention promise. The 15-minute overlap is an offline candidate, not proof that later events cannot occur.

## 10. Generations, cursor, replay, and recovery

### M4.4 exact offline wire and logical invariants

The in-memory generation wire object has exactly `schema_version=1`, `generation_id`, `source_type`, `source_instance_id`, `query_scope_id`, `published_at_utc`, `record_count`, `cursor_candidate`, `alerts`, and `content_digest`. `generation_id` is an injected lowercase canonical UUIDv4; timestamps are fixed UTC microseconds. `alerts` is an immutable tuple internally and a JSON array on the wire, sorted `(event_at_utc DESC, canonical_event_id DESC)` with unique IDs and `provenance=imported`. `record_count` equals its length. Every alert's trusted source type/instance matches the generation. `query_scope_id` is the trusted, non-secret ASCII 1–64-byte scope identifier; it is not a raw query or credential.

The content digest is `sha256:` plus lowercase SHA-256 of the UTF-8 canonical JSON **body excluding `content_digest`**, with sorted keys, compact separators, unescaped non-ASCII and no trailing newline as in §6. The body includes the generation ID, all other metadata, the complete ordered alert array, `record_count`, and `cursor_candidate`. The complete wire object including `content_digest` must fit 10,485,760 bytes and 10,000 alerts. This avoids circular self-hashing; changing any covered field changes the digest. Returning wire dictionaries must create fresh nested containers so callers cannot mutate the committed generation through them. The reference implementation materializes canonical JSON before checking the final length: the 10 MiB cap is a publication wire-size limit, **not** a process-RSS guarantee. Memory amplification and serialization alternatives require M5 workload measurement.

The cursor candidate and committed cursor share the exact wire fields `schema_version=1`, `source_type`, `source_instance_id`, `query_scope_id`, `complete_through_utc`, and `replay_from_utc`. The latter equals `complete_through_utc - 900 seconds` for this offline policy. The committed pair is either `(generation=null, cursor=null)` initially or `(validated generation, identical committed cursor)`; a mismatched pair is invalid. This cursor is an abstract complete-window boundary, **not** a Wazuh pagination token or a claim that Indexer query completeness is known.

The trusted **synthetic** completeness evidence, supplied separately from source documents, has `source_type`, `source_instance_id`, `query_scope_id`, `query_started_at_utc`, `complete_through_utc`, `expected_pages` (integer 0–100), `all_pages_received`, `stable_view`, `ordering_verified`, and `retention_gap` (strict booleans). Here `query_started_at_utc` denotes the inclusive **lower bound of the queried abstract source-order window**, despite its name; it is not the wall-clock time a request began. `complete_through_utc` is the inclusive upper bound proven complete on that same abstract ordering axis. Neither boundary is `event_at_utc` or a vendor pagination token. M5 must select and verify a real Wazuh ordering field, stable tie-breaker, retention behavior, and consistency mechanism before either boundary is operational. An event time before the replay floor or after the complete boundary does not itself prove a gap; the offline fixture lacks a source-order position.

The reference model measures pages actually received and requires equality to `expected_pages`, all three completion/consistency booleans true, and `retention_gap=false`. It requires `query_started_at_utc ≤ complete_through_utc ≤ attempted_at_utc`; on a subsequent attempt, the lower bound must be no later than the previous cursor's `replay_from_utc`, and the complete boundary must not move backward. A known retention gap or a lower bound after the required replay floor blocks with `retention_gap`; missing, wrong-scope, inconsistent, or unverifiable evidence blocks with `cursor_unverifiable`. The trusted `acquired_at_utc` of each consumed hit must not exceed `attempted_at_utc`. Attempt wall-clock time cannot regress; new publication time must be at or after attempt time and must not precede the current publication. A reused current generation ID, publication-time regression, or injected pre-commit failure is a typed `publication_error` after complete acquisition: the previous generation/cursor pair remains, while last-successful-query time advances. A regressing attempt time is rejected as `invalid_trusted_context` without a transition; malformed timestamps retain the existing `invalid_timestamp` code. Neither event maxima, result count, nor page count alone can establish completeness. This synthetic evidence is an offline test input and does not prove any Wazuh query complete.

The pure transition consumes an iterable of pages lazily under the §9 limits. Each document has bounded raw bytes and a separate `TrustedAcquisitionContext` with `provenance=imported`; raw bytes are not retained. Duplicate identity and identical semantic fingerprint count as duplicate within/across attempts; a changed fingerprint under the same identity counts as rejected and conflict, blocks the attempt, and leaves the previously committed alert untouched. An empty complete query retains prior alerts. A nonempty duplicate-only complete query has `success_nonempty`, zero accepted new records, and may publish a new generation with the retained alerts. Optional normalization warnings do not block. Expected `OSError` and `EOFError` interruptions from outer page or inner document iterators become bounded `transport_error` evidence with work-so-far counters. The future acquisition adapter must translate vendor transport/pagination interruptions to these expected types or an explicit `source_failure` and must not leak exception text; programming errors are not broadly caught. A new generation is built locally and is paired with its cursor at **one logical return/commit point**. An injected failure before that point returns the old pair plus updated attempt state; a successful return exposes the new pair together. No filesystem, process, host-crash, or vendor-pagination durability is implemented.

An immutable generation contains a versioned envelope list, source instance, generation ID, publication time, count, content digest, and a cursor candidate. The trusted publisher MUST assign a fresh canonical UUIDv4 for each new publication. The offline transition rejects reuse of the **current** generation ID; it keeps no unbounded historical UUID registry. Readers observe one published generation by a single current-generation reference. An alert absent from a successful **incremental** query remains in the retained set until an explicit, reviewed retention rule removes it; the source-state query result is not a replacement snapshot.

The internal cursor records source scope, cursor format version, source-supported stable ordering/tie-breaker, last **complete** source boundary, and replay lower bound. It MUST NOT advance merely to the maximum event timestamp returned. Advancement requires evidence that the entire bounded query window completed under a stable source view, all pages were received, identity was verified, documents were processed within limits, the new complete generation was durable, and its publication was committed. If source pagination or completeness is unverifiable, report `cursor_unverifiable`, retain the old committed cursor/generation, and stop. A bounded overlap intentionally permits at-least-once rereads; identity deduplication handles them. There is no exactly-once or complete-capture claim.

**Offline reference model:** tests model two immutable generations, a current pointer, and a committed cursor. Before a pointer switch, readers and recovery see the old pair; after it, they see the new pair. A failed validation, conflict, capacity limit, or interrupted attempt leaves the old pair intact. This establishes logical behavior only.

**Mandatory M5 implementation durability gate:** a real host publisher must write and validate generation and cursor candidate, flush file contents and containing directories as appropriate, atomically switch a single pointer/reference on the same filesystem, then expose the committed cursor through that reference. It must recover orphan candidates and validate the pointer target after process and host crashes without advancing past unpublished events or silently losing acknowledged events. The exact filesystem protocol, `fsync` behavior, file permissions, operational replay/retention calibration and crash-injection evidence remain for separately authorized M5 implementation review. Do not call the M4 offline reference model crash-durable.

If a needed source-order interval has expired under source retention, the trusted acquisition path identifies a source-order gap beyond overlap, or source history cannot be proven complete, expose `retention_gap` or `cursor_unverifiable`, preserve the last valid publication, and require an explicit recovery decision. Event time alone cannot establish that gap. Do not silently skip or reset. Such a gap is an operational source-state event, not a fabricated security alert.

## 11. Errors, privacy, and compatibility

Malformed required fields, unsupported schema versions, invalid trusted context, and identity mismatches reject the document. Optional invalid fields use only the typed reason codes in §3 when safe to omit. The publisher may count rejected documents and store bounded reason/identity hashes, but MUST NOT persist raw rejected payloads, credentials, unrestricted metadata, or operational packet captures. Logs use reason code, source scope ID, and bounded counts; they avoid full network context and human-readable descriptions. API errors use stable codes, not exception strings or source payloads. Test fixtures use documentation-only addresses and invented identifiers.

M4 implementation MUST leave `/api/v1/alerts`, `/api/v1/alerts/{alert_id}`, `/api/v1/summary`, `/api/v1/status`, `/api/v1/sensors`, `/healthz`, `/readyz`, `/api/v1/zeek/connections`, `/api/v1/telemetry/health`, `/api/v1/telemetry/publisher`, `/api/v1/telemetry/ingestion`, and `/api/v1/telemetry/quality` unchanged in route, fields, synthetic/live meaning, and policy-v1 reason codes. The imported feed is separate; its new state never turns Zeek quality healthy or changes existing readiness. No UI change is part of M4.2 or the first API-validation stage.

## 12. Offline acceptance matrix

| Area | Required tests/evidence before M4 contract implementation is accepted |
| --- | --- |
| Wire and fields | Minimal/full envelope; strict types; duplicate JSON keys; UTF-8/surrogates; unknown top-level keys; optional omission and exact sorted warnings; schema mismatch; fixed UTC serialization. |
| Time and numeric | `Z`, `+HH:MM`, and `+HHMM`; microsecond boundary, >6 digits, naive/leap/invalid offset; exact +300 s future bound; integer 0/16, bool, float and string severity; port 0/65535 and bad decimal formats. |
| Identity | All four exact vectors, length prefix/byte order, composed versus decomposed Unicode, wrong trusted instance, supplied-ID mismatch, overlong or control-bearing event IDs. |
| Deduplication | Independently reproduced 306-byte semantic JSON and fingerprint vector; same ID/fingerprint repeat; changed semantic content conflict; changed acquisition/publication/quality/policy metadata without conflict; old accepted event preserved; no raw quarantine. |
| Severity/provenance | Every threshold edge (0, 5, 6, 9, 10, 14, 15, 16), missing/invalid -> unknown with reason, source level preserved, real replay remains imported, fixtures excluded from normal feed. |
| Source state | Never attempted, nonempty, empty with retained alerts, auth/transport/invalid/capacity/retention failures, stale publication, future publication clock, independent unknown source health, bounded counters. |
| Query API | Equal timestamps, deterministic ID tie-breaker, source/severity/rule/time filters, default interval, 24-hour equality/excess, limit 1/100/101, empty page, token validation and changed-generation 409. |
| Resource bounds | 65,536/65,537-byte documents, parser depth 16/17, array length 100/101, 10,485,760/10,485,761-byte generations, 10,000/10,001 records, token encoded/decoded limits. |
| Publication/recovery | Logical failures before/after pointer commit, duplicate overlap, no cursor advancement on partial pages or uncertain completeness, retained old generation/cursor on conflict/oversize/capacity/publication failure, trusted source-order gap beyond overlap and source-retention gap. Exact duplicates and optional warnings remain publishable. Aggregate attempt work boundaries are tested. Real crash durability remains a separate implementation gate. |
| rc4 compatibility | Existing synthetic alert counts/provenance, status/sensor/readiness claims, Zeek API, three health models, Quality Gate v1/reason codes, and static UI smoke tests pass unchanged. |

Record the tested commit, environment, exact commands/results, and limitations. M4.6a local acceptance on 30 November 2026 passed 141 application tests and 87 subtests, 41 host tests and 59 Zeek tests with synthetic/offline inputs; the application suite reported one existing Starlette/HTTPX warning. The independent Python 3.13.5 reconstruction passed 77 selected tests with one deselected and 87 subtests, but did not include all legacy modules. At committed `4da1fef`, owner-provided CI #9 logs report 176/176 indexed manifest checks, 41/41 host tests, 141 application tests with 87 subtests, QA and application builds, and Kustomize checks passing. The 59 Zeek tests are separate local evidence and are not in CI. The local and CI results and limitations are recorded in [project state](../PROJECT_STATE.md) and [verification](../verification.md). M4 documentation closeout was committed at `174e345` and formally accepted by the owner; live source, durable publication and deployment evidence remain mandatory later gates.

## 13. Remaining decisions and M5 verification

This section records the M4 closeout's 30 November Indexer-first candidate
plan. The 2 December Source Connector direction in §14 supersedes that
candidate for assured Alpha acquisition while preserving this historical
decision and its M4 offline contract.

P-01, P-02, P-04, and initial P-05/P-06 semantics have individual scoped dispositions in [decisions](../decisions.md); those dispositions do not approve their later product-wide obligations. P-03 remains a candidate Indexer interface: M5 must select a Wazuh version and verify official API response shape, stable source alert ID, `_index`/`_id` rollover and reindex behavior, consistent pagination/snapshot support, ordering, rate/timeout limits, and least-privilege read scope. Evaluate Server API health separately. If no stable source identity and complete cursor boundary can be established, revise the design before live ingestion; no automatic hash-of-payload or other identity fallback is approved.

M4 formal closure is complete; M5 work still requires separate authorization. Before live M5 integration, approve preliminary threat/access requirements and a distinct collector identity, protected transport, credential lifecycle, source/query scope, retention and recovery policy, capacity and freshness measurements, failure/rollback procedure, and an authorized environment. P-07, P-08, and P-09 remain open; reference-code rights must be resolved before any reuse. M5 must demonstrate actual filesystem/process and host crash recovery and end-to-end behavior with attributable evidence under N-08, without silent disappearance of acknowledged events. No automatic source identity fallback is approved. The imported-alert UI remains required for Technical Alpha. This document alone approves neither M5 implementation, live integration nor deployment.

## 14. M5.1 Source Connector rebaseline (2 December 2026; design direction only)

Sections 1–13 specify and document the **implemented offline M4 v1** model,
including its registered `wazuh_indexer` fixture source type and implemented
abstract source-order complete-window cursor. They remain the regression baseline. The owner-approved
SC-D01–SC-D10 directions in [decisions](../decisions.md) prioritize a separate
Source Connector for future assured acquisition from one named Wazuh Manager,
forward only from an explicit activation boundary. The prior Indexer M5.1
architecture is a superseded candidate for that assured path; its observations
remain historical. No stream source type, wire schema, checkpoint or live API
contract is admitted by this addendum. `wazuh_manager_alert_stream` is only a
candidate registry name.

For a future stream adapter, distinguish the **physical record assignment**
from the M4 `canonical_event_id`, incident identity and source-level logical
equivalence. The adapter must durably assign an opaque source event ID to each
proven physical emission; the unchanged M4 algorithm then derives the
canonical ID from trusted source type, instance and that ID. A reread of the
same proven emission must recover its assignment. A newly emitted record with
identical source content must get a new assignment, even if a later product
feature relates the records to one incident. Do not use payload hashing,
timestamps, path, inode or offset as an automatic identity fallback. A
candidate identifier and segment-provenance scheme requires source-specific
evidence and review before admission.

The stream checkpoint must have a **new version and meaning**, separate from
the M4 abstract source-order complete-window cursor and the previous M5.1
candidate indexed event-time checkpoint. It must represent only verified
continuity and recoverable progress from the activation boundary. An
incomplete trailing record waits for completion without checkpoint advance;
a complete invalid record has a typed invalid-data disposition; uncertain
segment continuity stops progress as uncertainty; a proven missing range is
an established gap. Neither a central witness nor a published snapshot can
prove completeness of unacknowledged records that existed only on the source
host. Restore and rollback must reconcile local and central durable evidence
and fail closed if continuity cannot be established.

Maintain distinct local acquisition progress, centrally acknowledged delivery
progress and published revision. Before advancing acquisition, a recoverable
atomic local commit must bind verified physical-record provenance, immutable
record-to-ID assignment, record integrity evidence, a durable pending spool
entry and the acquisition checkpoint. Delivery and retry reuse that assigned
identity. A durable, recoverable central commit precedes acknowledgment; a
pending entry remains until its corresponding acknowledgment is verified and
recoverably recorded. Idempotent delivery deduplicates rereads of the same
proven record while detecting a changed semantic fingerprint under the same
identity as a conflict. Replay is bounded from persisted progress and retained
pending entries. Authorization and transport failures preserve recoverable
progress and the last valid publication; missing-data and stale-publication
states remain distinct. Retention and capacity exhaustion require
operator-visible stop/gap evidence, never silent retirement or checkpoint
advance. These are future implementation requirements, not M4 offline
durability. The exact storage/transaction boundary, delivery protocol,
stream checkpoint fields, live read contract and source state codes require
M5.2/M5.3 review. Preserve M4-D05 and N-08, including
process/host crash tests before live integration. The Wazuh alert-generation
and Filebeat pipeline remain in place. FastAPI remains a read-only consumer;
the connector's access must be least privilege. Nothing here changes the
offline M4 API or enables a live source.
