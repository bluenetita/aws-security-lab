# NTC-WAZUH-FEASIBILITY-03 synthetic transport smoke test

**Disposition:** `PASS_OBSERVED_WINDOW` for two approved synthetic NTC-01/v1
records in one bounded observation window on 14 December 2026. This is an
experimental result in the existing laboratory, not Wazuh transport or
BlueGuard source-admission qualification. The repository baseline for the
offline validation was `1b1eb6dbddbc0d87d2678e0f6b4ffb00345e40f1` on
`feat/m4-wazuh-alert-contract`.

## Evidence and provenance

The private `transport-evidence.sw1vdAUm` file (SHA-256
`14a6bb32fe3fe330966c0063d2e5f06ba5eda7b63de4fabaffe55dc858ea6adf`)
contains the observer's baseline, two received samples and final result. The
private `central-validation-report.md` (SHA-256
`db72a4f3dc1e30b8a3b5f2eb2ac03f4c90eba5efd851e58a1abf9acbcb92260b`)
records the offline validation. The exact one-off observer source,
`blueguard_ntc_wazuh03_observer.py` (SHA-256
`cf35c464b3032fc9cc28db608f32d05f65ce6c424ea98575fc903e4e12387880`),
was locally available and its digest was verified during this consolidation.
These are private evidence references, not source files admitted to the
repository. No raw records or private paths are reproduced here.

The observer recorded two payloads attributed to the named Wazuh Manager,
Agent and dedicated test source. Offline validation checked that each received
`full_log` encodes to exactly 694 UTF-8 bytes and matches its approved original
synthetic record byte for byte after removal of precisely the original terminal
LF. The previous/current payload SHA-256 values were respectively
`2de257ed6ccafecf01d16b534c3266db9a3f808f083e630d1bdc1092944bf17c`
and `e0c48337ec93a9a06a81fbbe0b5027f6afa6d5bcfca949b602a44ff9a835eb00`.
The observer reported two matches, zero duplicates observed, zero dedicated
alerts observed and 60.054 seconds of observation. These counts apply only to
this window. Attribution and hashes do not authenticate collector execution or
formally bind the payload's endpoint label to an authorized inventory entry.

The received bytes passed the existing `ntc02.load_sample` interface and
[NTC-02 evaluation contract](../blue-team/native-endpoint/ntc-02-contract.md).
The unchanged `ntc02.evaluate` returned an eligible pair, `complete` status and
eight qualified decimal-string deltas: `rx_packets="10"`, `tx_packets="1"`,
and `"0"` for the other six counters. Interface identity consistency was
`observed_match`, continuity remained `unknown`, and all average rates were
`null` with `unreliable_time_basis`. These are arithmetic differences between
two synthetic cumulative observations, not measured traffic rates or capture
coverage. The prior local non-root WSL regression run passed 53/53 native
endpoint tests in 33.237 seconds, with no failures, errors or skips; this
documentation consolidation did not rerun that suite.

## Decoder and rule sandbox observation

The operator reports a separate Wazuh 4.14.4 `wazuh-logtest` sandbox run of
the same two synthetic records on 14 December 2026. Both completed
pre-decoding and decoding; `json` was the recognized decoder, and top-level
fields displayed correctly. The tool displayed `interfaces` as a Python-like
textual representation with single quotes and `None` for JSON `null`. This is
an observation of the tool's display, not proof of the internal decoded field
type or native array support. The exact `full_log` bytes observed later in the
Manager archive are the basis for NTC-02 evaluation.

Both sandbox records also completed rule matching against an existing level
zero rule described as `Json alerts` and classified in the `zeek` group. The
tool showed fired counts of one and two, respectively, and indicated no alert
generation. The `zeek` grouping is semantically notable for Native Endpoint
Telemetry records. The underlying rule definition was not independently
inspected, and neither a decoder nor a rule was changed. These sandbox details
come from an operator-provided terminal transcript, not the transport evidence
or observer source. They do not establish general alert suppression or
downstream classification behavior.

## F01 accounting reconciliation

The original validation found `bytes_read` one byte above the archive and
alert window offset differences. Direct local inspection of the exact observer
source showed that its read budget includes boundary probes; `Reader.read_at`
adds each read length to `used`; `baseline` reads one byte immediately before
each nonempty initial offset to verify the terminal LF; and the final result
reports `used` as `bytes_read`. Two fresh offline temporary-file checks using
that `Reader` produced one boundary byte plus the new window bytes and zero
residual in each case. The recorded archive accounting is 590,414 window bytes
plus one boundary byte, or 590,415 bytes read; alert accounting is 102,212
plus one, or 102,213 bytes read. **F01 is resolved for this recorded
accounting; residual discrepancy is zero bytes for both sources.** This does
not independently establish the provenance or completeness of the Manager
files.

## Laboratory variance and remaining gates

This separately authorized smoke used existing laboratory resources and a
temporary dedicated test source. It did not implement the proposed NTC-04
private bounded logging service or establish the isolated infrastructure,
identity binding and retention conditions described in the preparation plan.
The operator reports that the original Agent configuration was restored and
connectivity recovered after the test, and that no new dependencies were
installed. Those post-test operational claims were not reproduced by the
offline validator. Laboratory isolation and retention authorization were not
formally verified.

The result gives no general Wazuh delivery or exactly-once guarantee, complete
transport or acquisition qualification, authenticated collector execution,
formal endpoint identity binding, capture-completeness guarantee, or reliable
rate calculation. [NTC-03B3 Enterprise Linux
qualification](ntc-03a-enterprise-linux-validation.md) and NTC-03B4
resource/operational assessment remain open. NTC-04 through NTC-08, M5, M6 and
integrated M7 remain gated. Source admission is not authorized.

The **next proposed experimental activity** is NTC-03B3 Enterprise Linux
qualification, subject to separate authorization. For any newly created
laboratory VMs, the owner-directed storage choice is `local-btrfs` with RAW
disk format; no VM creation or storage change occurred in this consolidation.
