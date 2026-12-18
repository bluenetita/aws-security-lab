# NTC-03B4 offline measurement harness

The separate [MEM-03B Ubuntu experimental validation](../../docs/ntc-03b4-mem03b-validation.md)
records one internally consistent controlled-lifetime trial after two failed
or incomplete attempts. It is not validation of this fixture harness as a
native executor; `native.sh` remains disabled.

Status: independently approved for offline harness consolidation, 15 December
2026, per the owner-provided R2 review decision. The first implementation
received independent findings F01–F06, addressed in R1. The independent R1
re-review reported F07–F09, addressed in R2. This is laboratory development
tooling. It does not execute NTC-01, call systemd, install a unit, or establish
operational impact. The only executable adapter accepts static
synthetic fixtures; there is no real systemd backend or command dispatch.
Python is used centrally for offline validation, never as an ordinary endpoint
collection dependency. `offline.sh` is a POSIX Shell entry point for the
fixture mode.

## Measurement contract

The operator-reported Ubuntu 24.04.4 and Rocky Linux 9.9 transient **user**
service probes motivate a future dedicated cgroup v2 measurement. They ran
`/bin/sh` with `sleep 5`, not NTC-01. Their reported final values are preserved
as synthetic accounting fixtures; they are neither independently reproduced
nor collector benchmarks. Both reported final probes had empty `ControlGroup`,
`MainPID=0`, `ActiveState=active`, `SubState=exited`, `Result=success`,
`ExecMainCode=1`, and `ExecMainStatus=0`. The fixtures now preserve those final
properties and the original CPU, memory, and timestamp integers. Their
separate running-phase `ControlGroup`, positive `MainPID`, and `InvocationID`
values are **synthetic assumptions**, not operator-observed probe properties.
The identical synthetic `InvocationID` in running and final records models
correlation; it does not authenticate a real invocation.
The token is exactly 32 lowercase hexadecimal characters and must contain at
least one nonzero digit. A leading zero is valid.

The parser first validates running `Id`, invocation token, exact dedicated
user-manager cgroup path, `active/running` state, and positive `MainPID`. It
then requires matching final `Id` and invocation token, terminal state,
`MainPID=0`, and either an empty final `ControlGroup` or the same expected
nonempty path. An empty final group is therefore accepted only with validated
running identity and consistent final state. Unexpected nonempty paths and
missing or ambiguous identity remain explicit failures. Final accounting
requires `CPUUsageNSec`, `MemoryPeak`, both monotonic timestamps, `Result`,
`ExecMainCode`, and `ExecMainStatus`. It rejects missing or duplicate fields,
unsupported control characters, noncanonical decimals, overflow, inconsistent
outcomes, and reversed timestamps. Empty, `n/a`, `[not set]`, and uint64-max sentinel
metric values are unavailable. Zero monotonic timestamps are also unavailable;
zero CPU time is valid. Missing outcome or
property lines invalidate accounting; a disappeared unit is `lost_unit`, never
success.

For this synthetic single-main-process model, `ExecMainCode=1` means normal
exit and requires status zero for `success` or nonzero for `exit-code`.
`ExecMainCode=2` means signal termination without a core dump and pairs with
`Result=signal`; `ExecMainCode=3` means a core dump and pairs with
`Result=core-dump`. Both use a Linux signal number from 1 through 64 in
`ExecMainStatus`. Timeout, watchdog, resource and protocol failures retain
their distinct `Result` values and may carry normal-exit or signal termination
details. This mapping only validates the current mock lifecycle; it makes no
general claim about every systemd service lifecycle.

Raw properties retain integer nanoseconds, bytes, and microseconds. The
derived `MainLifetimeUSec` is exit minus start in microseconds. This is
main-process lifetime, not exact collector code time or complete unit
startup/cleanup latency. `CPUUsageNSec` is charged cgroup CPU, without a
user/system split. `MemoryPeak` is charged cgroup memory, not process RSS or
aggregate process-tree RSS. No final user/system split is derived from
incomplete `cpu.stat`. Execution `success` requires `Result=success`,
`ExecMainCode=1`, `ExecMainStatus=0`, no overflow, a present unit and successful
targeted cleanup. A successful execution can still have unavailable metrics;
neither it nor the summary is a performance PASS. Failure, timeout, signal,
lost-unit, interruption, overflow, cleanup failure, missing running identity,
and unavailable accounting
remain explicit outcomes. Summary quantiles cover only successful runs with
available values, while counting every failed or unavailable sample. Median
can be a half integer in the original metric unit, represented as an exact
decimal string to avoid floating-point rounding. P95/p99 use nearest rank.
Outliers are retained.

## Evidence and bounds

The supervisor creates one new mode-0700 directory and mode-0600 artifacts:
`stdout`, `stderr`, `diagnostics`, `running_properties`, `properties`,
`metadata`, `cleanup`, and
`manifest.json`. Collector streams and systemd diagnostics are separate.
Mock output is written with preventive caps of 8,192 stdout bytes, 16,384
stderr bytes, 4,096 diagnostic bytes, 4,096 running-property bytes, and 4,096
final-property bytes. Exactly the cap
is accepted; cap plus one sets `truncated=true`, stores only the cap, and
classifies the run as overflow. The fixture file is limited to 32 KiB.
JSON integer tokens are converted with a bounded parser: at most 20 decimal
digits and magnitude no greater than uint64. Field-specific checks still
apply. Malformed or excessive integers return a controlled input error before
an evidence directory is created.
Input fixtures have the same bounded regular-file reader, without a private
mode requirement because committed fixtures are public. The reader rejects
symlinks and special files before opening, checks declared and actual size,
uses nonblocking/no-follow flags where available, and reads at most cap plus
one byte. The evidence manifest itself must be regular, mode-restricted, and
at most 8,192 bytes; metadata and cleanup are capped at 8,192 and 2,048 bytes.
The manifest hashes each artifact, and central validation checks hashes,
sizes, restrictive POSIX permissions, expected paths, accounting, outcome, and
derived metrics. These checks detect inconsistency; they do not authenticate
an execution or make the evidence safe to export. Ancestor symlinks and
concurrent mutation remain outside the protection of these checks; POSIX mode
checks do not establish Windows ACL privacy. An unexpected adapter or write
error attempts targeted cleanup, leaves incomplete evidence without a valid
manifest, and returns a controlled CLI error where possible. Simulated timeout
does not enforce an elapsed-time deadline; the cleanup result and unit absence
are mock booleans, not independent containment proof. Use a private path outside
Git for generated evidence, inspect it for sensitive content, and keep it
under restricted local access. Committed fixtures contain only synthetic
labels and no boot UUID, host identifier, or operational telemetry.

From the repository root in an authorized offline Linux environment:

```sh
sh tools/ntc03b4/offline.sh --fixture tools/ntc03b4/fixtures/ubuntu.json --output /private/offline-evidence/new-ubuntu
python3 -B tools/ntc03b4/harness.py --validate /private/offline-evidence/new-ubuntu
python3 -B -m unittest discover -s tests/native_endpoint -p 'test_*.py' -v
```

The output directory must not exist. The example private path is a
placeholder; choose a locally authorized private location. Validation reads
only existing evidence. The shell entry point has no live-mode option.
CLI exit code 0 means fixture processing and evidence validation completed,
including a simulated nonzero exit, timeout, lost unit, interruption, or
cleanup failure. It does not mean the synthetic workload succeeded. Exit code
2 means fixture, evidence, or processing failed; an unexpected external
interrupt may terminate with an incomplete directory and a different process
exit code.

## Future adapter and calibration proposal

A future separately authorized native adapter would keep the supervisor
outside the measured cgroup and use `systemd-run --user` with a fresh,
validated `bg-ntc03b4-<16 lowercase hex>` unit name. It would require
`Type=exec`, `RemainAfterExit=yes`, explicit `CPUAccounting=yes` and
`MemoryAccounting=yes`, `RuntimeMaxSec`, `TimeoutStopSec`,
`KillMode=control-group`, `Restart=no`, and bounded `TasksMax`. It would
validate the selected user manager and exact cgroup path; never enable root
cgroup controllers or manipulate unrelated units. It would avoid `--collect`
until final accounting is recorded, acquire raw final properties first, then
target only its own unit for stop and absence checks. No persistent unit or
timer, privilege escalation, package installation, packet capture, or endpoint
Python is part of this proposal. Unit removal alone does not prove complete
process-tree containment. A real adapter needs separately reviewed streaming
pipe bounds, deadline behavior, output-file safety, signal handling, and
systemd-version validation before it can be enabled.

The proposed bounded calibration order is: minimal no-op, known-duration
sleep, bounded CPU, bounded memory, rapidly terminating, multi-process,
then timeout and cleanup. Record observer overhead, unit lifecycle behavior,
accounting availability, and failure cases separately for each distribution.
Only then plan NTC-01 pilots with approved invocation counts, quiet windows,
storage, retention, abort rules, and source/VM provenance. Calibration and
pilot observations do not constitute formal qualification. The NTC-03A
proposed **aggregate process-tree RSS** target cannot be evaluated using
`MemoryPeak`; any metric substitution or formal threshold revision needs
owner approval. Gate E and Gate D remain unverified. RHEL direct validation,
M5 and integrated M7 remain open.
