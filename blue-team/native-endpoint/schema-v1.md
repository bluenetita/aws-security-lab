# NTC-01 sample schema v1

The collector emits exactly one JSON object and exits 0 for an `ok` or
`partial` observation. A preflight failure emits an `error` object and exits
2. No sample is published by this proof of concept.

```json
{
  "schema_version": "ntc-01/v1",
  "status": "ok",
  "endpoint_id": "lab-ep-1",
  "boot_id": "12345678-1234-1234-1234-123456789abc",
  "started_at": "2026-12-07T10:00:00Z",
  "finished_at": "2026-12-07T10:00:00Z",
  "interfaces": [{
    "interface": "eth0",
    "identity": {"state": "stable", "reason": null, "ifindex": "2", "iflink": "2"},
    "operstate": "up",
    "operstate_state": "ok",
    "counters": {
      "rx_packets": {"state": "ok", "value": "100"},
      "tx_packets": {"state": "ok", "value": "90"},
      "rx_bytes": {"state": "ok", "value": "12000"},
      "tx_bytes": {"state": "ok", "value": "11000"},
      "rx_dropped": {"state": "ok", "value": "0"},
      "tx_dropped": {"state": "ok", "value": "1"},
      "rx_errors": {"state": "ok", "value": "0"},
      "tx_errors": {"state": "ok", "value": "0"}
    }
  }]
}
```

All counter values are exact decimal strings in the range 0 through
18446744073709551615. Never convert them through binary floating point.
Each counter has `state` of `ok`, `missing`, `invalid`, or `failed`. Only `ok`
has a decimal-string `value`; all others have null. `missing` means the path
was not readable and did not identify a regular file, `invalid` means a
completed read contained malformed bytes or a value outside uint64, and
`failed` means an existing unreadable or non-regular source, or a read utility
error. A failed read's partial output is discarded. `partial` indicates at
least one non-`ok` counter, unavailable operstate, or ambiguous interface
identity. `identity.state=ambiguous` sets both indices to null and supplies a
`reason` of `missing`, `invalid`, `failed`, or `changed`; stable identity has
null reason. The sample retains counters as observations but their interface
attribution is uncertain. `operstate` is one of `up`, `down`, `unknown`,
`dormant`, `lowerlayerdown`, `notpresent`, `testing`, or null;
`operstate_state` is `ok`, `missing`, `invalid`, or `failed`.

Timestamps are UTC wall-clock readings around collection, not a monotonic
duration or an atomic snapshot. A reversed interval can result from clock
adjustment and is retained without interpreting elapsed time. A boot change,
missing/invalid boot evidence, failed boot read, or missing timestamp evidence
fails the whole sample.

Error objects contain `schema_version`, `status:"error"` and a fixed
`error` code. They contain no endpoint data. Known codes include
`invalid_arguments`, `invalid_interface`, `duplicate_interface`,
`too_many_interfaces`, `too_many_arguments`, `invalid_root`, `missing_interface`,
`missing_or_invalid_endpoint_identity`, `missing_or_invalid_boot_identity`,
`boot_read_failed`, `boot_changed_during_collection`, `missing_timestamp`, and
`serialization_failed`.

The collector accepts at most 16 command-line tokens, four interfaces, and
65 bytes per source read (at most 54 reads for four interfaces). It accepts
one optional LF terminator from each source file; embedded or extra LF,
control bytes, and non-ASCII bytes are invalid. The output is bounded by
these limits and the fixed schema. Fixture roots are explicit, trusted test
inputs. Per-counter reads are sequential and can cross reset/wrap boundaries;
computing deltas needs future continuity and time-window rules. No packet
loss or coverage field is defined.
