# Endpoint Assurance Workspace — UX specification

Status: **approved design reference for documentation consolidation**,
11 December 2026, at
`5a40fee23b218a4524cb95b2ad257a919b95dc1c` on
`feat/m4-wazuh-alert-contract`. The owner reports an independent **GO for
documentation consolidation** after final F06–F08 and O01–O05 remediation;
the reviewed pre-disposition file was 30,885 bytes, 390 lines, SHA-256
`a9894cbdf40393611b80c21678c3c7e8fbf465f53b1ee8f6f406f4598bfea213`.
That review validates the design specification, not implemented application
capabilities or experimental qualification. This describes future NTC-07
presentation and acceptance, not implemented application behavior, admitted
endpoint telemetry,
an assurance-policy change, or a revision to roadmap allocations. F01–F05
originated in the PRODUCT-UX-04 visual design review. An independent reviewer
recovered the PRODUCT-UX-01 requirement inventory EA-01–EA-12 and supplied
it for this remediation; the original UX-01 report was not locally available
for direct inspection. The traceability matrix below uses that supplied
inventory without claiming to have reviewed the original report.
The four private PRODUCT-UX-03 images were inspected as visual references and
are not tracked here. Their example endpoints, counts, thresholds, connection
states, timestamps and status chips are synthetic illustrations, not evidence
of validated operating-system support, integration or product capability.

## Basis and design boundary

The specification follows [product requirements](PRODUCT_REQUIREMENTS.md),
[roadmap](PRODUCT_ROADMAP.md), [MVP scope](MVP_SCOPE.md),
[architecture decisions](../decisions.md), [current project state](../PROJECT_STATE.md),
the [NTC-01/v1 schema](../../blue-team/native-endpoint/schema-v1.md), and the
[NTC-02/v1 offline evaluator](../../blue-team/native-endpoint/ntc-02-contract.md).
The present application has Overview, Imported Alerts, Zeek Connections and
Telemetry Quality navigation plus a read-only imported-alert detail panel.
Retain those routes, contracts, synthetic provenance labels, private-lab
warnings and the existing Quality Gate v1 policy/reason codes. Native endpoint
evidence is an independent source and must never inherit a Zeek or Wazuh
health conclusion merely because it appears on the same screen.

The visual direction is BlueGuard's dark navy shell, cyan emphasis, existing
brand mark and icon language, compact cards, scoped tables and contextual
detail panels. Maintain the existing imported-alert pattern of explicit
acquisition, publication, source-health and provenance context; apply the
same interaction pattern to endpoint evidence without reusing alert severity
as telemetry status. Color and icon alone never carry meaning. Do not copy
external benchmark assets or components.

## Information architecture and analyst flow

Place **Telemetry Assurance** beside the existing Security Operations group.
Its top-level destinations are Assurance Overview, Endpoint Inventory and
Evidence Explorer. Endpoint Detail is reached from an inventory row, an
overview attention item or an evidence attribution link, with a breadcrumb
back to the originating filtered view. A future **Collector Management**
destination may be shown only when its separate management-plane gates are
approved; the mockup's “Connectors” item is not an implemented or authorized
control. Existing navigation keeps its names and behavior.

| Workspace | Main content and primary workflow | Contextual detail and next action |
| --- | --- | --- |
| Assurance Overview | Select an explicit population, source and assessment window; inspect five separate assurance dimensions and a bounded attention list. Counts use the same scoped population or state their different denominator. | Selecting a dimension or row opens an assessment panel with observed interval, assessment time, reason, evidence reference and limitation; open the endpoint or evidence record. |
| Endpoint Inventory | Search and filter a bounded, authorized endpoint set by freshness, platform, binding and source; distinguish expected, observed and unattributed endpoints. Open one endpoint from a row. | Preview shows inventory identity, binding evidence state, last accepted sample, distinct agent connectivity and collector-execution states, assessment time and reason. |
| Endpoint Detail | Inspect an endpoint's summary and interfaces; use Overview, Interfaces, Evidence and Transport sections when the corresponding source is qualified. A bounded Telemetry Timeline shows only attributable milestones available in the current generation; retained History is later scope. Trace collection, transport, central reception, acceptance, assessment and publication independently. | Assessment panel explains each dimension with source, window, clock basis, reason and drill-down. Interface rows show observed `ifindex`/`iflink`, `operstate` and per-counter states; NTC-02 deltas are conditional arithmetic, with continuity and rates Unknown. Transport includes a qualified, read-only Connector Health breakdown, not administrative controls. |
| Evidence Explorer | Filter by authorized endpoint or unattributed queue, source, UTC interval and validation result; page through bounded evidence records. Open accepted, rejected and ambiguous items without treating rejected items as accepted telemetry. | Evidence panel shows schema validation, binding decision, reception and acceptance, provenance, reason codes and limitations. A structured field preview links to a separately authorized exact original-record view only if preserved original bytes exist. |

Primary paths: (1) start with a degraded or Unknown dimension, inspect its
reason and evidence, then return to the same scoped list; (2) find an expected
endpoint with no accepted sample, inspect inventory and transport evidence,
and leave the cause Unknown unless a specific failure is observed; (3) inspect
an accepted NTC-01 sample, its individual counter states and optional NTC-02
pair result; (4) inspect a rejected or unattributed record and its validation
or binding reason without silently adding it to endpoint counts. Preserve
filters and page position across drill-down/back navigation where the same
publication generation remains available; if it changes, announce the new
scope and require a fresh selection.

## Evidence and time model

NTC-01/v1 `ok` or `partial` is one bounded JSON object. It has
`schema_version`, `status`, self-declared `endpoint_id`, `boot_id`,
`started_at`, `finished_at`, and up to four `interfaces`. Each interface has
`interface`, `identity` (`state`, `reason`, `ifindex`, `iflink`), `operstate`,
`operstate_state`, and `interfaces[].counters` with eight nested entries:
`rx_packets`, `tx_packets`, `rx_bytes`,
`tx_bytes`, `rx_dropped`, `tx_dropped`, `rx_errors`, `tx_errors`. Each counter
has `state` and a decimal-string `value` only when `state=ok`; otherwise the
value is null. Keep uint64 values as exact strings. An NTC-01 `error` object
has a fixed error code and no endpoint data; it is not an accepted sample.
A structurally valid `partial` sample may be accepted with explicit
non-`ok` counter, operstate or identity states; a malformed sample fails
schema validation and is not promoted to `partial`. Display the precise
schema and field state rather than treating `partial` as all-`ok` or a missing
counter as zero.

The following are distinct event times, each with a labeled origin and UTC
display. Unknown timestamps remain Unknown; do not synthesize them from a
neighboring clock or from browser load time.

| Time | Meaning and source |
| --- | --- |
| Observation window | NTC-01 `started_at` and `finished_at` bound sequential, non-atomic source reads; per-counter read instants are unknown. |
| Collection completion | NTC-01 `finished_at`, a collector wall-clock reading, is the available completion evidence. It is not proof of durable local logging or delivery. |
| Reception | A future receiver's attributable receipt event, qualified by receiver stage (Wazuh Agent, Manager or BlueGuard central receiver). NTC-01 contains no receipt timestamp. |
| Acceptance | A future central validation and binding decision time; rejected and ambiguous records have no accepted-sample time. NTC-01 contains no acceptance timestamp. |
| Assessment | The time a named policy evaluated a defined source, population and window. NTC-01/NTC-02 contain no integrated assessment timestamp. |
| Publication | The time an immutable, complete read-only generation became available. It may lag acceptance and does not prove upstream completeness. |

For freshness, label both **observation age** (assessment time minus the
accepted sample's collection completion, only with a trusted clock basis)
and **publication age** (reader time minus publication time). Show the
configured assessment window and approved threshold with provenance; the
mockup's 300 seconds is an example, not a policy default. Clock reversal,
missing timing, uncertain source clock or no accepted sample yields Unknown
for the affected calculation, with an explicit reason. A stale last valid
generation remains visible as stale, with its publication identifier and
failure reason; never present it as current acquisition.

The Evidence Explorer's illustrated JSON uses `name` and flat counter fields,
which are **not** NTC-01/v1 interface fields. In the future product, a
“Structured preview” renders validated fields from the actual schema,
including nested `identity` and counter `{state, value}` entries. A preview
states “selected fields”, the number of omitted fields and the originating
record identifier. It is never labeled an original payload or serialized as
apparently complete JSON with an ellipsis. Redacted or sanitized previews
remain derived views and retain a visible transformation label; they are
never substitutes for exact original bytes. “Original record” is available
only if exact received bytes and their provenance/integrity are retained under
an approved sensitive-data and access policy; show a separate byte-faithful
view, content hash, byte length, source and truncation status. If bytes were
not retained or the viewer is unauthorized, say so and keep the preview
available under its own label. Do not expose unrestricted raw logs by default.

## Status semantics and scoped counts

Use the five [architecture](../decisions.md) dimensions as separate
assessments: Source Health, Capture Fidelity, Ingestion Integrity, Data
Freshness and Coverage Assurance. Each has an evidence reference, assessed
source and interval, policy/version, state and reason. This candidate defines
presentation semantics only; it does not change Quality Gate v1 or approve
an integrated M7 policy. A positive observation in one dimension cannot
upgrade another dimension. In particular, a valid received sample is evidence
of schema/content validation for that sample, not proof of all expected
samples being delivered. Agent connectivity is an independently sourced
transport observation, not proof that the collector ran or that an NTC-01
record is authentic or correct. NTC-02 `qualified_delta` is a conditional
arithmetic difference, not proven continuity, a rate, loss percentage or
coverage estimate.

The proposed **per-dimension assurance presentation vocabulary** is Healthy,
Degraded, Critical, Unknown and Not Applicable. It requires separately
approved dimension policies and is not a current API enum or a new aggregate
assurance policy. Preserve NTC-01 `ok`/`partial`/`error` and counter states,
NTC-02 eligibility/status/reason codes, and Zeek Quality Gate v1
classifications exactly as their own contracts define them.

| Proposed assessment state | Rule |
| --- | --- |
| Healthy | The named dimension has sufficient qualified evidence for the stated source, population, interval and approved policy's healthy condition. A separate metric such as “sample schema valid: 10 of 10 received and evaluated” cannot by itself make Ingestion Integrity or delivery completeness Healthy. |
| Degraded | A specific observed failure or an approved threshold breach affects that dimension; show the threshold, clock basis and evidence. |
| Critical | Qualified evidence meets a separately approved critical condition for that dimension; show the policy threshold and evidence. An HTTP or publication request failure alone cannot set this state. |
| Unknown | Evidence, expected population, binding, clock basis or approved policy is absent or ambiguous. Do not render as zero, healthy, disconnected or no risk. |
| Not Applicable | An approved policy explicitly excludes this dimension for the named source and scope; missing evidence is Unknown, not Not Applicable. |

**Data availability and view states are independent of assessment.** Loading
means a request is pending; Empty means a successful, authorized, bounded
query returned no matching records; Unavailable means the requested source or
generation cannot currently serve the view; Error means the request failed;
Unauthorized means access was denied. Show the data state with its request
scope and retry or access guidance. Keep the last qualified assessment, if
one exists, labeled with its original assessment time and publication
generation. Otherwise show assessment Unknown. A failed HTTP request or
publication read does not itself make an endpoint Degraded or Critical, and
Empty does not establish source health or completeness. Stale publication is
a separately evidenced freshness assessment, not a synonym for Error.

Proposed **UI explanation codes**, pending a versioned future endpoint
assessment contract, are `no_accepted_sample`, `sample_validation_failed`,
`binding_unverified`, `binding_conflict`, `collector_execution_unverified`,
`transport_observation_missing`, `delivery_completeness_unproved`,
`reception_gap_observed`, `source_clock_untrusted`, `observation_stale`,
`publication_stale`, `capture_fidelity_unproved`, `expected_population_unknown`
and `coverage_unproved`. They are labels for future design and must not be
emitted as current API values or substituted for NTC-01 error codes, NTC-02
reason codes or Quality Gate v1 codes. An NTC-02 reason (for example
`first_observation`, `counter_decreased` or `unreliable_time_basis`) is shown
with its contract identity and counter/interface scope. A row can have
multiple independent codes; retain the evidence and precedence of its source
contract rather than collapsing them into a single reassuring badge.

Every metric and filtered table displays a scope line: tenant or authorized
laboratory scope, source/Manager, endpoint population definition, UTC window,
publication generation and filter set. “Expected endpoints” requires an
approved expected-source or inventory registry; until then the label and
denominator are Unknown, and an observed-endpoints count must carry its own
name. Fresh, stale, no accepted sample and Unknown are mutually exclusive
subsets of one declared population at one assessment time and sum to that
population. Unattributed records are shown separately and never silently
assigned to an endpoint. “10 of 10 valid” means **10 valid among 10 received
and evaluated in this scope**; it cannot be labeled Ingestion Integrity or
complete delivery. If a count is a page count, say “rows on this page”; if
the full filtered total is unavailable, show “total unknown”, not the page
size as the total. Changing any filter refreshes the header, cards, table,
denominator and detail context together from one coherent generation.

## Binding, authorization and safe interaction

The collector's `endpoint_id` is an operator-assigned label and `boot_id`
is a per-boot UUID. Neither proves physical host identity. A future binding
decision must cite independent, current evidence linking the label to the
named Wazuh Manager instance, Agent identity and authorized tenant/inventory.
Show the binding state, evidence source, observed time and lifecycle version;
mark missing, re-enrolled, reassigned, revoked, conflicting or replayed
attribution Unknown or rejected according to a reviewed admission policy.
Do not treat matching text, IP address or transport attribution alone as a
verified binding. A “Connected” chip requires an independent time-scoped
Agent/Manager observation and may coexist with Unknown collector execution
and delivery completeness. The mockup's synthetic “Bound” and “Connected”
values are not repository evidence.

NTC-07's first implementation is a private, read-only experience over a
qualified, bounded published source. Server-side authorization must scope
every future query and drill-down to the viewer's approved population before
returning counts or identifiers; authentication, server-side RBAC, audit,
tenant isolation and customer access are Product MVP gates, not capabilities
of the current private lab. No customer-facing deployment is permitted before
those controls and a security review. Read-only views must not offer install,
upgrade, rollback, delete, incident write or remote-command actions.
Render untrusted labels, interface names, reasons and evidence fields as text;
escape output, avoid raw HTML/JSON injection, and redact secrets and
unnecessary network or personal metadata. Exact originals require a separate
authorized, audited retrieval decision and bounded display/export controls.

All queries need server-enforced limits for time window, page size, search
length, result bytes, per-record bytes and total work; defaults and maxima
require measurement and approval, so no mockup count is a limit. Use stable
ordering with a tie-breaker, generation-bound opaque pagination, explicit
previous/next states and an expired-generation response that restarts the
query without mixing pages. Do not trust client-side filtering or pagination
for authorization or resource bounds. Use the independent data availability
states above; distinguish a zero-result query from no accepted sample, and
show stale publication with its last-valid generation. A successful empty
query means no matching records in the stated query, not healthy collection.

Use semantic headings, landmarks, labeled filters and tables with column
headers, keyboard-operable rows/actions, visible focus, and a detail panel
with focus entry/return and accessible close. Announce changed result counts
and errors without flooding live regions; support reduced motion, zoom,
screen readers and adequate contrast. At narrow widths, collapse the nav and
stack cards; render tables with accessible horizontal scrolling or a
field-labeled row layout, and let detail occupy the viewport with a clear
back action. Preserve context and status text at every breakpoint. Test
representative desktop, tablet and phone widths, keyboard-only navigation,
screen-reader reading order and 200% zoom before acceptance. WCAG 2.2 AA is
the future accessibility target and requires actual verification; this
documentation review does not certify conformance.

## Incremental scope and dependencies

**Minimal future NTC-07 candidate:** implement the four read-only workspaces,
bounded filters and pagination, evidence-backed identity and timestamps,
sample validity, explicit Unknown states, an attributable bounded Telemetry
Timeline, a qualified read-only Connector Health pipeline breakdown and
contextual drill-down only after
an approved NTC-06 source/retention/publication contract supplies them.
Missing dimensions remain visibly Unknown. An inventory may initially list
only attributable observed endpoints; “expected” counts wait for an approved
registry. NTC-02 results may be shown only with their offline contract limits
and attributable input samples; no rate or continuity claim follows. If any
pipeline stage lacks qualified evidence, Connector Health displays Unknown
for that stage rather than a synthetic connected state. It has no install,
configuration or deployment controls.

**Subsequent product evolution:** expected-source registry, retained anomaly
and telemetry timeline history, richer cross-source/time-window Assurance,
notifications, reporting,
investigation writes and customer access follow their separate M7/M8 gates.
Collector Management and either manual WebApp-guided lifecycle or automatic
deployment follow NET-D01–D06 and NTC-08: verified versioned DEB/RPM
artifacts, integrity/signature policy, install/configuration/version/upgrade/
rollback/uninstall procedures, separated management plane, scoped connector
credentials, authentication, RBAC, tenant isolation, approvals, audit and
rollback. Package or connector completion is never telemetry reception.
The telemetry backend must not gain unrestricted SSH or arbitrary privileged
remote execution. No visual affordance in these mockups authorizes deployment.

Dependencies remain open: NTC-03B3 Ubuntu Server/RHEL/Rocky qualification;
NTC-03B4 calibrated resource assessment; NTC-04 dedicated non-root systemd
and bounded local logging; NTC-05 Wazuh transport qualification; NTC-06
investigation of Wazuh 4.14.4 decoder behavior, central acquisition surface,
receipt, validation, exact-record retention,
binding and publication; independent health and clock evidence; M5.1–M5.3
and N-08 durability/live-admission gates; M6 semantics; integrated M7
Assurance acceptance; and M8 access/customer readiness for customer use.
None is closed by this UX candidate or the four images.

Wazuh decoder qualification, transport qualification and BlueGuard central
acquisition qualification are separate dependencies. The existing
[architecture decision](../decisions.md) and [roadmap](PRODUCT_ROADMAP.md)
require investigation of decoder behavior, including the NTC-01 interface
array. Successful full JSON decoding by Wazuh need not be a prerequisite if
an independently approved original-record candidate preserves and exposes
the complete payload through a qualified acquisition surface with fidelity,
identity, ordering, limits and failure behavior established. That route is
still a candidate: neither decoder compatibility nor transport, acquisition
or source admission has been demonstrated here.

## Design finding resolution matrix

| Finding | Required resolution in a later implementation | Review evidence |
| --- | --- | --- |
| F01 | Render actual nested NTC-01/v1 fields; label selected-field preview and omitted fields; offer exact original bytes only when retained and authorized. | Schema fixture and byte-fidelity/omission tests; no excerpt styled as complete original JSON. |
| F02 | Show sample validation as a received/evaluated subset; assess reception, accepted publication and delivery completeness separately. | Valid sample with missing predecessor or transport gap leaves completeness Unknown/degraded according to qualified evidence. |
| F03 | Keep observation window, collection completion, stage-qualified reception, acceptance, assessment and publication as distinct UTC fields. | Different timestamps and missing/clock-fault cases preserve labels and Unknown calculations. |
| F04 | Carry population, interval, generation, filters and denominator into every count and detail; page count differs visibly from full total. | Filter/pagination tests recompute coherent totals and never use a page size as the population. |
| F05 | Require independent Manager–Agent–label–tenant/inventory binding and separate connectivity observation. | Self-declared label, matching IP, Agent re-enrollment and conflicting binding cases cannot display “Bound” or collector-execution success. |
| F06 | Keep proposed Healthy, Degraded, Critical, Unknown and Not Applicable assessments separate from Loading, Empty, Unavailable, Error and Unauthorized data/view states; do not infer endpoint degradation from request failure or add an aggregate policy. | Failed HTTP/publication, empty query and last-valid-generation cases preserve prior assessment provenance or show Unknown; source contract enums remain unchanged. |
| F07 | Investigate Wazuh decoding separately from transport and central acquisition; allow an approved, complete original-record acquisition candidate if full decoding is unnecessary. | Review records decoder behavior and exact payload fidelity at the chosen surface without claiming compatibility or closing an admission gate. |
| F08 | Trace supplied EA-01–EA-12 requirements to UX-A01–UX-A08 and name deferred scope. | Matrix below and acceptance evidence identify minimal read-only coverage and later management/history work. |

## PRODUCT-UX-01 requirement traceability

The EA inventory in this table was supplied by the independent reviewer; the
original PRODUCT-UX-01 report was not locally inspected. “Minimal” means a
future NTC-07 candidate subject to the dependencies above, not a feature in
the current application. “Deferred” retains the requirement for subsequent
product evolution and its independent gates.

| Requirement | Disposition | UX acceptance link |
| --- | --- | --- |
| EA-01 Assurance Overview | Minimal, five independent dimensions and scoped attention list. | UX-A03, UX-A05, UX-A08 |
| EA-02 Endpoint Inventory | Minimal, attributable observed inventory; expected population waits for an approved registry. | UX-A04, UX-A05, UX-A06 |
| EA-03 Endpoint Detail | Minimal, evidence-backed summary and contextual panels. | UX-A02, UX-A03, UX-A04 |
| EA-04 Network Interfaces | Minimal, nested NTC-01 states and qualified NTC-02 interpretation. | UX-A02, UX-A04 |
| EA-05 Evidence Explorer | Minimal, bounded authorized list, preview and conditional original access. | UX-A02, UX-A06 |
| EA-06 Connector Health | Minimal, qualified read-only pipeline breakdown with Unknown for unproved stages; administrative controls deferred. | UX-A03, UX-A04, UX-A08 |
| EA-07 Telemetry Timeline | Minimal, bounded current-generation attributable milestones; retained historical timeline deferred. | UX-A03, UX-A05, UX-A06 |
| EA-08 Collector Management | Deferred to NTC-08 and separately approved management-plane security, lifecycle and authorization. | UX-A08 gate; later control-specific acceptance required |
| EA-09 Distinct unavailable/error states | Minimal, independent data/view states and assessment states. | UX-A03, UX-A06 |
| EA-10 Authorized evidence access | Minimal private internal scope with server-enforced bounds; customer auth/RBAC/audit gate deferred to M8. | UX-A06, UX-A08 |
| EA-11 Accessible workspace | Minimal target WCAG 2.2 AA, subject to measured verification. | UX-A07 |
| EA-12 Avoid misleading assurance claims | Minimal explicit provenance, scopes, Unknown and independent stage/policy gates. | UX-A01, UX-A03, UX-A04, UX-A05, UX-A08 |

## Proposed regression acceptance

1. **UX-A01 — Contract preservation:** existing rc4/API, imported-alert,
   health and Quality Gate v1 route/policy/reason-code regressions still pass;
   no endpoint view silently rewrites their meaning.
2. **UX-A02 — Evidence fidelity:** NTC-01 `ok`, `partial` and `error` fixtures,
   all eight nested `interfaces[].counters` entries, uint64 maximum and
   nested interface identity render correctly; structurally valid `partial`
   remains distinct from malformed input, and missing/null never becomes
   zero. Exact-original bytes remain separate from redacted/sanitized and
   selected-field previews; labels pass F01 cases.
3. **UX-A03 — Independent progress:** synthetic missing, duplicate, rejected,
   delayed and out-of-order observations distinguish collection, transport,
   receipt, acceptance, assessment and publication in the bounded timeline
   and read-only Connector Health breakdown; a valid sample alone cannot
   yield delivery-complete, healthy source or coverage claims. HTTP or
   publication request failure cannot change an endpoint assessment to
   Degraded or Critical.
4. **UX-A04 — Identity and uncertainty:** unbound/revoked/re-enrolled Agent,
   payload-label spoofing, ambiguous interface identity, first observation,
   counter decrease, clock reversal and absent expected population remain
   Unknown or rejected with source-contract reason and evidence drill-down.
5. **UX-A05 — Scope arithmetic:** cards, table and detail use one named
   population/window/generation; category totals reconcile, filter changes
   update denominators, and unknown full totals are explicit.
6. **UX-A06 — Bounds and isolation:** unauthorized and cross-scope record,
   count and original-byte requests are denied server-side; oversized
   filters/pages/records fail within configured bounds; pagination is stable
   and generation expiry does not merge pages. Loading, Empty, Unavailable,
   Error and Unauthorized remain independent of assessment state.
7. **UX-A07 — Accessibility and responsive behavior:** keyboard, focus,
   screen-reader labels, status announcements, contrast, zoom and narrow
   layouts pass a recorded review; color-only state and inaccessible detail
   panels fail acceptance. Verify WCAG 2.2 AA against the implemented UI;
   the target alone is not a conformance claim.
8. **UX-A08 — Provenance and release gate:** synthetic fixtures and concept
   values are labeled; accepted implementation reports commit, environment,
   source version, policy, tests, security review and residual limits. A
   source-level UI pass cannot close NTC-03B3/B4, Wazuh transport, M5 or
   integrated M7, or establish customer readiness. Collector Management and
   administrative connector controls remain gated by NTC-08 and the separate
   management-plane security and authorization requirements.

## Private visual references

Inspected on 11 December 2026 from the owner's private `PRODUCT-UX-03`
directory. These files remain outside tracked repository paths. SHA-256
digests identify the inspected bytes; they do not prove implementation or
source authenticity.

| Filename | SHA-256 | Design reading |
| --- | --- | --- |
| `BlueGuard-Assurance-Overview.png` | `bfeed5fc025a1be3783f1268fa320606ef253b8d0014cc4b19a4ae416a2ec2af` | Five dimensions, scoped attention table and assessment side panel; example counts/thresholds need explicit denominators and evidence. |
| `BlueGuard-Endpoint-Inventory.png` | `d68146484204fe2bfdf28e53177bbb65e2366e00053909ff65382fe354349f20` | Search/filter/pagination and endpoint preview; expected-population and binding chips depend on future contracts. |
| `BlueGuard-Endpoint-Detail.png` | `29149ceeb0bb1d1ae944581e15c36fcd4190aaa9f5c5544a055df1c0ee2c4774` | Per-endpoint pipeline, dimensions and interfaces; its stage badges need independent provenance and publication freshness remains separate. |
| `BlueGuard-Evidence-Explorer.png` | `e7629a6b8c6a09d2203406288227bfce939a8797a61ecb480b81b0426303b24a` | Evidence list/detail and excerpt; the illustrated flat interface JSON is not the NTC-01/v1 schema and cannot be called a complete original record. |
