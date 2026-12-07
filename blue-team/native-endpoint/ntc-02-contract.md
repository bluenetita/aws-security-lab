# NTC-02 offline counter evaluation contract

Status: approved for offline source consolidation on 7 December 2026;
the integrated M7 gate remains open. This evaluator consumes
two NTC-01/v1 success samples. It does not change the endpoint collector,
backend routes, Telemetry Quality Gate v1, or any deployment.

## Input and observation scope

`previous` may be null for a first observation; `current` must be a complete
NTC-01/v1 `ok` or `partial` object. An error object is not a sample. The
evaluator accepts the exact v1 fields, at most four distinct interfaces and
the eight named counters. Each counter is independently `ok` with a canonical
uint64 decimal string or `missing`, `invalid`, or `failed` with null value.
Malformed counter entries are treated as invalid observations for that field;
malformed sample structure or identity evidence invalidates the sample.
The optional JSON loader accepts at most 16 KiB, rejects duplicate keys, and
does not coerce JSON numbers to strings. Inputs are untrusted observations,
not authenticated endpoint evidence.

`endpoint_id` is an operator-assigned label, not a hardware identity.
`boot_id` is a per-boot UUID, not a monotonic sequence. The interface name
and stable within-sample `ifindex`/`iflink` pair describe the selected Linux
interface in the collector's own network namespace. The sample contains no
network namespace identity. Stable indices at both reads do not exclude an
interface disappearing and being recreated with the same indices, including
between samples. An ambiguous identity invalidates comparison for that
interface. If two different names report the same stable `ifindex` within
either sample, both are ambiguous for pair comparison. Other interfaces
remain independently evaluable. The same `iflink` on different interfaces
is allowed. Sequential reads and absent network namespace identity mean
this collision check still cannot prove absolute interface identity.
Counter reads between `started_at` and `finished_at` are sequential
and non-atomic; individual read instants are unknown.

Timestamps are second-resolution UTC wall-clock values. The previous window
must end before or at the current window's start; both windows must be ordered
internally. Equal full windows with identical samples are duplicates; equal
full windows with different samples are conflicts. Reversed windows, earlier
observations, overlap, and equal end timestamps without an exact duplicate
yield no delta. A gap or collection window over 3600 seconds is rejected by
this offline policy; there is no extrapolation. Smaller gaps do not prove an uninterrupted clock
or interface. An undetected wall-clock step cannot be excluded. There is no
reliable elapsed time for average rates in v1, so `average_rate` is always
null. Qualified deltas carry `rate_reason:unreliable_time_basis`; other
results have no rate reason.

## Output

The pure evaluator returns one deterministic `ntc-02/v1` object. Sample-wide
`reason` is `null` when the ordered windows and endpoint/boot identities are
comparable. `pair_eligibility` is `eligible` when both samples pass the
sample-wide comparison checks, `ineligible` for a first observation or a
sample-wide identity/time reason, and `unavailable` for malformed sample
structure. Eligibility does not guarantee any delta. The top-level
`observation_interval` contains both bounding
windows when a previous sample exists. Each interface has
`identity_consistency` (`observed_match`, `unknown`, or `mismatch`),
`continuity` (`unknown`), `reason`, and all eight counter results. A result is
`qualified_delta` with exact decimal-string
`delta`, or `unknown`/`unavailable` with null delta and a reason. Even a
qualified delta is only the arithmetic difference between two reported
cumulative values, conditional on unproven continuity. It is not a measured
traffic total for the full interval. Zero is a valid delta only for two valid
equal values. A decrease is `unknown`, never inferred to be wrap or reset.
No rate, loss percentage, capture fidelity, coverage assurance, or endpoint
to Zeek comparison is produced. `operstate` is not used as counter continuity
evidence. The result has no freshness or source-health assessment.

`delta_counts` reports the number of `qualified_delta`, `unknown`, and
`unavailable` counter results across all listed interfaces. When the pair
is eligible, aggregate `status` has this deterministic precedence:

1. `complete`: every counter result is `qualified_delta`.
2. `partial`: at least one qualified delta and at least one unknown or
   unavailable result.
3. `unknown`: no qualified delta and at least one unknown result, even if
   other counters are unavailable.
4. `unavailable`: no qualified delta and all counter results are unavailable.

An ineligible pair has `status:unknown` and all listed counters unknown.
A malformed sample has `status:unavailable`, `reason:invalid_sample`,
no interface results, and zero counts. For an eligible pair, sample-wide
`reason` remains null even when status is partial, unknown or unavailable;
per-interface and per-counter reason codes explain the failed comparisons.
Sample-wide reasons take precedence over interface reasons. Within an
eligible pair, a duplicate stable `ifindex` takes precedence over a missing
or mismatched interface; then counter validity and decreases are assessed
independently. The aggregate describes delta availability, never proven
counter continuity or telemetry completeness.

Reason codes are stable API-like values for offline consumers:

| Code | Meaning |
| --- | --- |
| `first_observation` | No prior sample exists. |
| `invalid_sample` | A required sample field, shape, identity or timestamp is malformed. |
| `endpoint_changed`, `boot_changed` | Reported identity differs. |
| `clock_discontinuity` | A collection window ends before it starts. |
| `out_of_order`, `overlapping_windows`, `identical_timestamp` | Windows cannot form a strictly ordered pair. |
| `duplicate_sample`, `conflicting_observation` | Same windows and identity have identical or different content. |
| `interval_too_long` | A gap or collection window exceeds 3600 seconds. |
| `interface_missing`, `interface_identity_ambiguous`, `interface_identity_changed` | Interface comparison lacks consistent observed identity. Ambiguous includes a duplicate stable `ifindex` on different names within either sample. |
| `counter_missing`, `counter_invalid`, `counter_failed` | One counter observation is unavailable or malformed. |
| `counter_decreased` | New cumulative value is lower; reset/wrap cause unknown. |
| `unreliable_time_basis` | No average rate can be supported by v1 wall-clock evidence. |

The `qualified_delta` result does not promote observed identity consistency
to proven counter continuity. Collection failures stay explicit and never
become a zero. The first observation cannot yield a delta.
