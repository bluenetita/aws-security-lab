# NTC-03B1 offline validation harness

Status: local review candidate, 9 December 2026. This is development tooling,
not an endpoint component. It invokes the unchanged NTC-01 shell collector
with explicit private fixture roots and passes its actual JSON to the
unchanged central NTC-02 evaluator. It does not collect native endpoint
telemetry or establish distribution support.

## Input and execution contract

Run only on Linux as an ordinary user with effective UID nonzero and zero
effective Linux capabilities. The harness reads its own `/proc/self/status`
for `CapEff`; it does not read host telemetry. The only CLI inputs are a
`smoke` or `pilot` profile and a new report path. No executable, fixture root,
shell expression, endpoint identifier, limit or arbitrary scenario can be
supplied. `smoke` uses five benchmark calls; `pilot` uses 30. Each also uses
16 collector calls for deterministic interoperability cases. The maximum is
100 calls per campaign, with sequential execution, five seconds per call,
ten minutes per campaign, 8 KiB stdout, 16 KiB stderr and 10 MiB serialized
report. These are laboratory safety limits, not performance acceptance
thresholds. No extended campaign is implemented.

The harness owns a mode-0700 temporary directory and creates regular fixture
files below its `sys` and `proc` subdirectories. It rejects roots outside
that directory, native `/sys` or `/proc`, symlinks and special files. It
passes a synthetic label and boot UUID. It uses fixed `/bin/sh`, and a
controlled `PATH` restricted to `/usr/bin:/bin`. Interoperability calls
prepend one harness-created `date` shim to inject fixed UTC seconds; benchmark
calls use the installed `date`. The shim is created in the private directory
and is never accepted from the CLI. This is a trusted local development
environment assumption. An attacker with write access to harness source,
utilities or the temporary directory could race fixture inspection and
execution; no hostile concurrent writer is supported.

The supervisor starts one new process session per call, concurrently drains
both pipes with byte caps, uses external monotonic deadlines, and sends TERM
then KILL only to that session on failure or leftover descendants. Cleanup
attempts use a separate 1.2-second allowance after the execution deadline.
Failure to establish group cleanup aborts the campaign.
Uninterruptible kernel I/O and children deliberately escaping the session
cannot be absolutely terminated by this mechanism. The unchanged collector
is trusted not to detach descendants. No network, package, configuration or
system service operation is part of the harness.

## Report contract: `ntc03b1-evidence/v1`

Output is one strict UTF-8 JSON object, `allow_nan=False`, with no duplicate
keys or nonfinite numbers (including exponent overflow), at a new path mode
0600. Top-level fields are `schema_version`, `mode`, `profile`, `status`,
`abort`, `counts`, `campaign_id`, `source`, `configuration`, `inventory`,
`measurements`, `benchmark`, `scenarios`, `comparisons`, `statistics`,
`calibration`, and `limitations`. `status` is `complete` or `aborted`.
`counts` records attempted, completed, failed and timed-out calls; `excluded`
counts benchmark observations omitted from timing statistics.
An aborted campaign retains bounded partial run records and an `abort` object
with the reason, stage and last known cleanup result; the CLI exits nonzero.
An aborted report cannot be packaged as complete evidence. Preflight failure
before campaign setup may only produce a nonzero diagnostic.
`outcome=completed` means the supervised collector returned and its JSON was
parsed; it does not mean the observation qualified for the campaign. An
unexpected partial sample or error envelope stops the campaign at that call
and remains a completed observation in its aborted report. Only an unexpected
benchmark observation increments `excluded`; a scenario abort retains its
case name and the exact attempted-call count. A supervision or
parsing failure remains a failed observation. The harness validates report
semantics before declaring completion; `require_complete=False` admits
internally consistent aborted evidence for diagnosis only.

`source` records Git HEAD and SHA-256 of
collector, evaluator and fixture source. Each collector call records a
content hash of its actual synthetic fixture tree, exit and classification,
elapsed seconds, output byte counts and cleanup result. The report retains
no raw collector JSON, native host identifiers, credentials or sensitive
configuration. The unchanged NTC-02 v1 parser and sample validator qualify
collector JSON; the harness additionally requires the exact collector
envelope, synthetic identity, interface list and canonical counter entries.
`comparisons` records full independently specified expected and actual
NTC-02 results for all 15 cases: every interface, every counter state and
reason, exact decimal or null delta, observed identity, unknown continuity,
and null average rate. The expected error envelope must have
`missing_or_invalid_boot_identity`; it is rejected as a success sample.
Any mismatch aborts the campaign.
The validator independently reconstructs the fixed fixture tree hash for
each profile call and scenario from the checked local fixture source. It
permits a missing-counter or invalid-boot variant only as the last unexpected
completed observation of an aborted campaign. Every interoperability call is
checked against its expected classification before the next call; the two
intended partial scenarios and the specific error envelope remain expected
negative cases. These checks compare report consistency against local bytes;
neither a matching hash nor JSON
validation proves that an execution occurred or who produced it.

`wall_seconds` is an external `time.monotonic()` interval around process
launch, bounded pipe reading and cleanup. It includes observer overhead and
is not the collector's second-resolution timestamp. `stdout_bytes` and
`stderr_bytes` are observed pipe octets; an over-limit stream terminates the
run. A successful completed observation must remain within the exact 8 KiB
and 16 KiB limits. A limit-plus-one byte count is valid only for a matching
failed overflow classification. User, system and total process-tree CPU
seconds, individual maximum
RSS KiB and concurrent aggregate process-tree RSS KiB are JSON `null`:
standard-library facilities here do not reliably attribute short-lived
grandchildren to one invocation or recover concurrent tree memory. A
cumulative child-rusage difference or a single child's maximum RSS would be
misleading. No cgroup or privileged accounting facility is required.

Calibration alternates five fixed no-op shell executions under the supervisor
and direct wait. It reports both medians and their nonnegative difference as
an **approximate** launch/pipe observer overhead in seconds; scheduling and
the collector's utility process tree are not calibrated by this control.
Quantiles use all successful benchmark observations: minimum, ordinary
median, nearest-rank p95, nearest-rank p99 and maximum. The report explicitly
counts failed, partial, timed-out and excluded benchmark runs; the campaign
stops on an unexpected run, so a successful report has zero in those fields.
Five and 30 observations give weak tail estimates: p95 and p99 may equal the
observed maximum. No pass/fail performance threshold exists.

Git HEAD retrieval runs with a controlled environment, capped pipes and the
remaining campaign deadline. Source hashing and calibration also check that
deadline. The packager reads reports only after size checks and uses the same
strict evidence validator to require a complete profile, inventory, source
hashes, run classifications, cleanup, comparisons, counts and recalculated
statistics. It creates both ZIP and sidecar exclusively. The internal
`SHA256SUMS` and external ZIP digest establish byte integrity of the packaged
files; they do not prove that the claimed execution occurred or establish
authenticity. Independent review must assess the execution context and
evidence provenance.

## Local commands

From the repository root in an authorized unprivileged Linux environment:

```sh
python3 -B tools/ntc03b1/harness.py --profile smoke --output /tmp/ntc03b1-smoke.json
python3 -B tools/ntc03b1/harness.py --profile pilot --output /tmp/ntc03b1-pilot.json
python3 -B -m unittest discover -s tests/native_endpoint -p 'test_ntc03b1.py' -v
python3 -B tools/ntc03b1/package_review.py --smoke /tmp/ntc03b1-smoke.json --pilot /tmp/ntc03b1-pilot.json --output review/ntc03b1-review.zip
```

The report path must not already exist. Review it locally before any export.
Successful harness validation is only offline synthetic evidence. NTC-03A
native gates B through G, target distribution compatibility, operational
impact, performance acceptance, continuity, rates, capture coverage and
packet loss remain Unverified.

## Proposed NTC-03B2 authorization checkpoint

Before a native Ubuntu Server pilot, obtain owner approval for the exact VM
image, release, checksum, kernel, account and policy; ordinary UID with zero
effective capabilities; selected interface and private evidence location;
maximum invocations, wall time and storage; abort and cleanup procedure;
utility/resource-accounting method; and sensitive-data review before export.
Approve native collection, any image acquisition and any tracing separately.
Run a small smoke first and review it before a larger native pilot. Do not
apply this synthetic report to RHEL or Rocky Linux support decisions.
