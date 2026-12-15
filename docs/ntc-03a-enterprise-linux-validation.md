# NTC-03A enterprise Linux compatibility validation proposal

Status: **qualification plan with a limited operator-supplied native smoke pilot**, updated 9 December 2026. Original proposal baseline: `8d33b599a3259cf8b30ec55d50f981666196ad5e`; pilot documentation baseline: `37e50ab0e6d0aa41ccfd3f6e4d1b57a3673418b0`, branch `feat/m4-wazuh-alert-contract`. The pilot is not a distribution support decision or completed resource/security qualification. M5 and integrated M7 gates remain open.

Later update, 15 December 2026: the [NTC-03B3 Rocky Linux functional smoke](ntc-03b3-rocky-linux-validation.md)
passed within its tested configuration. Formal Rocky Linux distribution
qualification, RHEL validation, NTC-03B4, M5 and integrated M7 remain open.
The NTC-03B2 gate map below remains a dated assessment of the earlier Ubuntu
pilot; it is not a consolidated distribution decision.

## NTC-03B2 smoke pilot and NTC-03A gate map (9 December 2026)

The operator reports **PASS within the tested laboratory configuration** for
four native NTC-01 invocations on Ubuntu 24.04.4 LTS, x86_64, unsigned
Mainline Linux 6.9.9-060909-generic, one vCPU and approximately 3.8 GiB RAM.
The account had UID 1000 and zero effective capabilities. AppArmor was enabled,
but execution was unconfined. The reported userspace included dash
0.5.12-6ubuntu5, GNU Coreutils 9.4-3ubuntu6.3, GNU AWK 5.2.1 and GNU Time
1.9. There was a loopback and an Ethernet interface, no additional package
installation, and no reported change to existing kernel or system
configuration. The original VM image provenance was not independently
verified. These are operator-supplied results; Codex did not reproduce them.

The calls were in **separate execution windows**: T01 loopback and T02
Ethernet were individual observations, followed by one bounded two-observation
campaign, T03 and T04, using both interfaces. They were not all executed
within a single five-minute campaign. Each single-interface call had 8/8
valid counters, 40 ms wall time and 690/701-byte JSON respectively, with
40/30 ms reported CPU time. Each combined call had 16/16 valid counters,
70 ms wall time and 1181-byte JSON, with 60/70 ms reported CPU time. All
four reported 3840 KiB maximum RSS, exit zero, empty stderr and no timeout:
4/4 successful calls and 48/48 valid counter observations. The operator
reports 16/16 evidence checksums verified centrally and 33980 bytes
retained in the private VM pilot directory. Operator-supplied postflight
observations report unchanged kernel,
UID/GID, observed capabilities and AppArmor execution context; the same
observed interfaces; available sysfs and procfs; and no recorded monitor
PID/PGID groups observed. The private evidence directory had mode 700 and
retained 33980 bytes. This is not a complete system-state attestation or
complete process-tree cleanup proof; deletion of retained evidence was not
reported.

Exactly one temporal native pair, T03–T04, was evaluated across the two
interfaces. NTC-02 returned `status=complete`, `pair_eligibility=eligible`
and `delta_counts` of 16 qualified, zero unknown and zero unavailable. The
central validation wrapper independently checked same boot identity and
arithmetic correctness for all 16 qualified deltas. Ethernet had eight
qualified deltas (four positive, four zero); loopback had eight (all zero).
Both had `identity_consistency=observed_match`, `continuity=unknown` and
`average_rate=null`. Arithmetic qualification does not prove counter
continuity, packet capture completeness, packet loss or Zeek reconciliation.

| NTC-03A gate | Evidence from this pilot and earlier offline work | Qualification status |
| --- | --- | --- |
| A. Repository and synthetic | Earlier NTC-03B1 review and 53/53 WSL synthetic suite at its documented baseline; pilot documentation HEAD identified. No fresh synthetic suite or full source/blob attestation for this pilot was supplied. | Prior offline evidence; full gate not newly closed. |
| B. Environment inventory | Release, custom kernel, architecture, resources, UID/capabilities, AppArmor context and utility versions reported. Postflight observations include unchanged kernel, UID/GID, observed capabilities, AppArmor context and interfaces, with sysfs/procfs available. Original image provenance, full mount/namespace and package-ownership inventory not independently verified. | Partial; standard-image qualification open. |
| C. Unprivileged native collection | Four successful real loopback/Ethernet calls, 48/48 valid counters, ordinary UID and zero effective capabilities. Failure-state and confined-policy native behavior were not tested. | Functional smoke pass for this configuration; full gate open. |
| D. Security/read-only | Recorded monitor PID/PGID groups were not observed at postflight; private evidence directory mode 700, with 33980 bytes retained. No complete process-tree cleanup proof, runtime syscall trace, complete no-network/no-write proof or full pre/post state attestation. | Unverified. |
| E. Operational impact | Four wall/CPU/output and maximum-RSS observations with no timeout. No calibrated aggregate process-tree memory attribution, approved thresholds, representative campaign or statistical acceptance. | Descriptive smoke measurements only; gate open. |
| F. Collector/evaluator interoperation | Exactly one native pair, T03–T04, was eligible across two interfaces. NTC-02 produced 16 qualified deltas; the central validation wrapper independently verified same boot identity and all 16 arithmetic results. Continuity stayed unknown; broader error/partial interoperation remains synthetic evidence. | Native success-pair smoke pass; full gate open. |
| G. Distribution decision | No independent maintainer and focused security decision on A-F or standard Ubuntu image/kernel, and no RHEL/Rocky native runs. | Unverified; no support decision. |

The full NTC-03A acceptance protocol below remains a future qualification
task. This pilot does not establish execution authenticity, a calibrated
aggregate process-tree memory peak, statistical performance acceptance,
runtime network/write absence, capture coverage or production readiness.

## Scope and evidence boundaries

Validate the existing [NTC-01 collector](../blue-team/native-endpoint/ntc-01.sh), [sample schema](../blue-team/native-endpoint/schema-v1.md), and [NTC-02 evaluation contract](../blue-team/native-endpoint/ntc-02-contract.md) without redesigning them. NTC-01 is a one-shot POSIX Shell process. It requires an operator-assigned endpoint label and one to four explicit interface names; there is no interface discovery or daemon. It reads `/proc/sys/kernel/random/boot_id`, then for each interface reads pre/post `ifindex` and `iflink`, `operstate`, and eight `/sys/class/net/<name>/statistics` attributes. It invokes `awk`, `od`, and `date`; a normal run needs neither Python nor a package installed for BlueGuard. It emits one bounded `ntc-01/v1` JSON object locally and has no transport. Central NTC-02 uses Python *after* collection and is not an endpoint runtime dependency.

The current 17 NTC-01 and 13 NTC-02 regression tests use synthetic fixtures. A WSL run exercises a Linux userspace and WSL kernel interface, but does not establish a native Ubuntu Server boot, ordinary VM security policy, or RHEL/Rocky behavior. A container shares its host kernel and may have a synthetic or restricted `/sys`, `/proc`, network namespace and capabilities; its distribution image tests userspace commands but cannot alone validate a native distribution kernel and service policy. Neither is counted as a target distribution pass. A VM result applies only to its recorded image, kernel, architecture, shell, utilities, policy and execution context. No results are transferable by family name alone.

## Proposed compatibility matrix

These are **qualification targets**, not verified compatibility or an assertion about current image availability or vendor lifecycle. The NTC-03B2 Mainline-kernel pilot is limited to its recorded configuration. Choose supported, unchanged images already approved for the remaining isolated laboratory work. Record the exact point release and image provenance before testing; if an image differs, amend the matrix before running. A second architecture or major version is a separate configuration.

| Target configuration | Why this initial target | Current status | Future decision |
| --- | --- | --- | --- |
| Ubuntu Server 24.04 LTS, x86-64, standard server image | Representative Ubuntu LTS and relevant to the Ubuntu 24.04 CI userspace; native VM tests the missing kernel and host-policy boundary. | NTC-03B2 functional smoke evidence on 24.04.4 with an unsigned Mainline kernel; standard image provenance and GA-kernel qualification unverified | Supported only after gates A–G pass for the recorded configuration. |
| Red Hat Enterprise Linux 9, x86-64, standard server image | Representative enterprise Linux 9 with its normal SELinux configuration; entitlement and image access require separate approval. | Planned; no RHEL evidence | Same configuration-specific gates. |
| Rocky Linux 9, x86-64, standard server image | Enterprise Linux 9 derivative tested independently for packaging, policy and kernel differences. | NTC-03B3 functional smoke on Rocky Linux 9.9 Minimal; standard-image provenance and formal qualification unverified | Same configuration-specific gates. |
| Other point releases, architectures, custom kernels, hardened images, containers, WSL and later major releases | Not represented by the three native VM targets. | Unknown compatibility; WSL/fixture results are partial evidence only | Propose a separate matrix row and repeat applicable gates. |

“Unsupported” is reserved for a measured configuration that fails a required gate and cannot meet it within the approved zero-package, unprivileged contract, or is explicitly excluded by a reviewed decision. A failed or missing run is **Unknown/Unverified** until diagnosed. Do not silently classify an untested system as supported or unsupported.

For each VM, inventory `/etc/os-release` content, image identifier and checksum or trusted catalog reference, kernel release/build, `uname -m`, virtualization and network namespace context, `/bin/sh` resolved path and implementation/version, `awk`, `od`, and `date` resolved paths, implementations, versions and package ownership where tools already exist. Record shell/utility version output only if available without installing tools. Capture locale, `PATH`, mount type and visibility of the selected sysfs/procfs paths, effective UID/GID, capability sets, SELinux/AppArmor status, and the names and types of selected interfaces. Redact host names, addresses, boot UUIDs and persistent machine identifiers in shared evidence. Preserve command output, exit code, UTC time, VM/image reference and collector Git blob hash in a run record. Do not infer identity or support from an OS label alone.

## Dependency and read-access procedure

Use the ordinary unprivileged account intended for later collection. Verify `/bin/sh` exists, is executable and can parse `ntc-01.sh` with `sh -n`. Record the resolved shell implementation and run the actual fixture and native cases under that shell. Confirm `awk`, `od`, and `date` are discoverable on the controlled `PATH` and execute the exact operations used by source: `awk` decimal-string, character and `sprintf("%c", n)` logic; `od -An -v -tu1 -N 65` and unrestricted argument octet conversion; `date -u '+%Y-%m-%dT%H:%M:%SZ'`. A version banner alone is insufficient. Verify shell command substitution, arithmetic, `test -f/-r`, `case`, and quoted argument behavior through collector scenarios. Record any difference between default interactive `PATH` and the scheduled account's environment.

Inspect `/sys/class/net/<selected>/` for `ifindex`, `iflink`, `operstate` and all eight named statistics, and `/proc/sys/kernel/random/boot_id` for a regular readable source through supported sysfs symlinks. Record mount state and per-path accessibility without copying raw boot identity into review material. Observe with the ordinary account using read-only commands; do not change permissions, policy or mounts to make the test pass. A missing or unreadable statistic may yield a valid `partial` sample, while missing/invalid boot evidence or timestamp fails the sample. Decide compatibility against the expected behavior and deployment need, not merely process exit 0. Check the `od` 65-byte source-read bound and output-size bound from the schema.

The proposed endpoint dependency budget is zero *additional* packages. Existing OS utilities are runtime dependencies; Python, a JSON validator, GNU time, tracing, statistics scripts and archive tools are optional **laboratory** tooling. They must not be required for ordinary collection. If a target image lacks a required utility or feature, record a failing gate and a dependency gap. At most two standard OS packages may be considered later only through explicit authorization, package provenance, transitive dependency assessment, security review and a revised matrix. No package installation or system update is part of NTC-03A.

## Scenario specification

Run the existing `tests/native_endpoint` suite against temporary synthetic roots in an authorized test environment. Extend the *future* plan with table-driven fixtures where coverage is absent; the harness itself is not part of this proposal. For each case record fixture hash, shell and utility versions, invocation, stdout/stderr, exit code, parsed schema result and expected state. Use a separate native pass on each VM using real `/sys` and `/proc`; never substitute fixture success for kernel-interface evidence. Use an operator-assigned nonsecret test label and explicitly selected interface names. Native samples may be taken without generating traffic or changing any interface.

| Scenario | Synthetic fixture expectation | Native observation and limit |
| --- | --- | --- |
| Normal counters, loopback and ordinary Ethernet | One selected interface; exact decimal strings, correct eight keys, `ok` when all attributes valid. | Select actual `lo` and one ordinary Ethernet device if present, separately and together. Record type and namespace; no claim that counters must increase. |
| Explicit and multiple interfaces | Selection order preserved; one to four distinct safe names accepted; duplicate, unsafe or fifth name rejected. | Use only existing approved devices; four-device coverage is Unknown if the VM lacks four, unless an approved synthetic-only gate is explicitly accepted. |
| Missing, unreadable and failing attributes | `missing`, `failed`, `invalid`, null values and `partial` match schema; a nonregular FIFO is rejected by fixture. | Record genuine permissions and existing missing paths; do not alter native permissions or create devices. Synthetic cases establish failure mapping only. |
| Disappearance, index/link change, and same-index recreation | Pre/post change yields ambiguous identity; same-index ABA case demonstrates residual blind spot. | Observe only naturally occurring changes, if any. Do not remove/reconfigure an interface. Absence of such an event is not a native pass for recreation handling. |
| Boot identity and time | Valid boot UUID read twice; missing, malformed, unreadable or changed boot evidence yields error; malformed or reversed wall clock is not elapsed time. | Confirm boot source is readable without publishing its value. Never reboot solely for this plan; changed-boot behavior stays synthetic unless separately authorized. |
| uint64 boundary and malformed source | `0` and `18446744073709551615` preserved exactly; overflow, leading zeros, embedded LF, control/non-ASCII, oversized or failed read give specified state/error. | Native files may never reach boundaries; synthetic evidence is required. |
| Schema and NTC-01 → NTC-02 | Parse exactly one JSON object; validate v1 shapes, statuses, nulls and error envelope. Feed two actual fixture-produced samples into the existing central evaluator, check exact decimal delta, first observation, decrease, mismatch, collision, duplicate and unavailable behavior. | Pair two ordinary native samples only after protecting their metadata. A qualified delta is conditional arithmetic, never proved continuity, capture completeness or packet loss. |
| SELinux/AppArmor | Fixture cannot represent mandatory access policy. | Record active policy mode and relevant denials on the applicable VM using already available, authorized tools. No policy disablement or rule change; absence of accessible denial logs is Unknown, not proof of no denial. |

For schema validation, use the existing Python test environment or a separate offline validator, not Python on the collected endpoint. Retain exact collector bytes to check one-object output, bounded size, no mixed diagnostic text and exit status; parse and compare the documented [v1 schema](../blue-team/native-endpoint/schema-v1.md). Error envelopes intentionally are not NTC-02 success samples. Native samples are sensitive metadata and should remain inside the isolated lab unless separately reviewed for export.

## Privilege and security contract

Run from a non-root UID with no effective capabilities. Capture real/effective UID/GID and capability sets immediately before the sample, and verify the collector and all children inherit this context. A successful UID check alone does not establish absent capabilities. Review source and execution setup for read-only access to the named sysfs/procfs paths, stdout emission, ordinary process spawning, no `sudo`/`su`, mount, module load, eBPF, packet capture, firewall, routing, interface or policy changes, no persistent service and no network call. The operator controls the invocation and stdout destination; any evidence collector must not send data externally.

Static source inspection and current tests support a **source-level** no-network/no-write claim only. For a runtime claim, compare pre/post filesystem and configuration state within a scoped baseline, inspect the process tree to confirm termination, and use an approved syscall/network trace of the collector and descendants to account for `connect`, socket creation, `execve`, write-capable opens, and writes. Account for harmless library/runtime reads and output writes rather than equating any `write` syscall with a violation. If tracing tooling is absent, intrusive, requires root, or could reveal host metadata, mark the runtime claim Unverified and seek separate authorization. A firewall counter or empty connection list alone cannot prove zero attempted network calls. Do not install a tracer, elevate the collector, or modify security policy under this proposal. Validate that exported records use only an operator label and per-boot UUID; compare against an allowlist to prevent accidental stable machine ID, serial, MAC, IP or customer-name exposure. The per-boot UUID and interface metadata still need access and retention controls.

## Operational impact protocol and proposed targets

Use the same unchanged collector blob and explicit interface set on each VM. Record vCPU model/count, RAM, storage type, VM load, kernel, power/clock settings, shell/utilities and measurement tool versions. Use no generated network load. Measure one-interface `lo`, one ordinary Ethernet interface, and the maximum *available* four-interface case separately; do not combine latency distributions across configurations. Warm up 30 invocations, then collect at least three blocks of 2,000 one-shot invocations per configuration, spread across separate quiet windows. Store per-run monotonic wall duration, exit/result class, stdout/stderr byte count and CPU/RSS observations. This yields about 20 observations in the top 1% per block; a p99 is still a sample estimate, not a worst-case bound. Report per-block median, nearest-rank p95/p99 and maximum for duration, CPU, peak RSS and output size where measurement is valid, plus the worst block p99 for each. Include failed and partial runs in a separate breakdown, not just successful runs. Repeated execution should leave no descendant or persistent process and no accumulating output unless the authorized harness captures it outside the endpoint.

Use an existing `/usr/bin/time` implementation where available to record user/system CPU and peak RSS for the command **and its children**; confirm its accounting semantics with a controlled calibration or compare to already available cgroup/process-group accounting. Many `time` implementations report a maximum child RSS rather than the concurrent sum; label that metric explicitly and do not call it total process-tree peak memory. If aggregate peak RSS cannot be measured with existing tooling, gate E remains Unverified for that metric. Per-child process samples may be captured by existing `/proc`/cgroup facilities or an approved lab observer with enough sampling frequency; report observer overhead and missed short-lived processes. Wall time should come from a monotonic clock outside the collector because its v1 timestamps are second-resolution UTC wall time and can step. CPU time is user plus system for the process tree. Report tool resolution, timing overhead, discarded runs and failures. Observe a bounded failing fixture under an external deadline, its exit code, children and cleanup; an uninterruptible kernel read can exceed a signal deadline, so report rather than assert a hard termination guarantee.

Initial **proposed** acceptance targets for a one-interface, ordinary, quiet VM run are typical duration (median) <1 s, p99 <2 s, aggregate process-tree peak RSS <16 MiB, total user+system CPU <100 ms per sample, zero additional packages, zero network connections/attempts and zero persistent processes. Treat the four-interface results separately and propose a threshold only after measurement. These figures are planning hypotheses, not product guarantees or current acceptance criteria. The 6,000-run minimum per configuration supports an initial tail estimate but may miss rare stalls; repeat under an approved representative workload and define hardware classes, tolerance, confidence method and final thresholds **before** accepting a product bound. If a target cannot be measured validly, keep the corresponding gate Unknown. Costs and elapsed lab time are to be estimated from the selected existing VMs and tool availability before authorization; no cloud spend is approved.

## Acceptance gates and decision record

| Gate | Required evidence | Decision if absent or failing |
| --- | --- | --- |
| A. Repository and synthetic | Exact commit/blob, cleanly identified local changes, syntax check, all existing native endpoint tests and specified synthetic scenarios with expected status/schema. | Do not advance to native claims; record failure or Unverified. |
| B. Environment inventory | Exact image/release/kernel/architecture/shell/utility/policy/mount/UID inventory and provenance per VM. | Configuration remains Unknown. |
| C. Unprivileged native collection | Ordinary UID, no effective capabilities, required paths readable, genuine `lo` and Ethernet samples, correct `ok`/`partial`/error interpretation. | No compatibility support claim for that configuration. |
| D. Security/read-only | Source review plus scoped runtime process/syscall and pre/post evidence for no unauthorized mutation, network activity, capture or persistence; sensitive output reviewed. | Security runtime claims Unverified; block support decision if a required security property fails. |
| E. Operational impact | Protocol, raw per-run measurements, calibrated process-tree accounting, quantiles and failure/termination results; proposed targets assessed after threshold approval. | Resource gate Unknown until measured; no performance guarantee. |
| F. Collector/evaluator interoperation | Actual collector-produced v1 success pairs parsed by central NTC-02, exact expected reasons/deltas; error objects rejected, uncertainty retained. | Interoperation Unknown or failed. |
| G. Distribution decision | Independent maintainer and focused security review of A–F, documented exceptions, exact configuration and residual risks. | Only reviewed configurations can gain a narrowly scoped support decision; otherwise Unknown or Unsupported with reason. |

Keep a per-distribution gate sheet with `Pass`, `Fail`, or `Unknown/Unverified`, evidence pointer, reviewer, date and configuration fingerprint. A fixture-only pass never satisfies C, D or E. Any approved exception must name the affected gate and narrower claim; it cannot waive M5 or integrated M7. Record failures, not just successful outputs.

## Future laboratory execution, evidence and cleanup

Prefer existing authorized isolated VMs: one each for the three target rows, x86-64, with a standard server installation, normal distro security policy, ordinary test account and a selected `lo`/Ethernet interface. A provisional small VM class (two vCPU and 2–4 GiB RAM each) is sufficient to *plan* the inventory and one-shot tests, but benchmark comparability and capacity must be confirmed before execution; record actual allocation and background load. Three concurrent VMs would provisionally use six vCPU and 6–12 GiB RAM, plus host overhead. If all three interface configurations are available on all VMs, the minimum protocol calls for 54,000 measured invocations and 270 warmups; at an average of one or two seconds this is about 15 or 30 hours of serialized collector time, before setup, repeated workload windows and review. A full-size 8 KiB stdout capture on each measured run would approach 422 MiB before timing/trace logs; plan private storage and retention accordingly. These are arithmetic planning estimates, not measured usage or a cost quote. Prefer already funded lab capacity; obtain a VM-hour/storage estimate and explicit approval before any paid resource use. Require approved, provenance-known images. RHEL image access and subscription/entitlement must be arranged by the owner through approved channels; do not assume availability or bypass entitlement. Confirm image licensing and any hypervisor cost before provisioning. This plan grants no access to further images, VMs, packages, infrastructure or customer systems.

Separate authorizations are required for further use or creation of VMs, images or RHEL entitlement, privileged tracing/measurement tooling, native collection, export of sanitized evidence, and later deployment or integration. The future operator should copy only the reviewed collector and needed test materials through an approved path, record source blob/hash and VM snapshot or baseline, run the gates with an ordinary account, and store raw logs in a private lab location with restricted retention. Review and redact boot UUIDs, host/network identifiers, image references and policy logs before a scoped review package; include hashes, command line, time, exit code, environment, tool versions, expected/actual comparison and limitations. Do not place raw operational samples or credentials in Git.

After an authorized run, stop any test observer, verify no collector descendants remain, remove only explicitly created temporary test artifacts from the isolated VMs, and restore an approved VM snapshot or dispose of test VMs according to the operator's procedure. Recheck that firewall, routing, interfaces, policy, mounts and package inventory match the recorded baseline. Record cleanup failures and costs. Native collection is read-only by design, but cleanup must not assume a VM is safe to reuse without these checks.

## Open risks and review checkpoint

Kernel interface read latency and symlink races prevent an absolute duration bound; sequential counters are not an atomic snapshot. Same-index interface recreation, namespace changes, counter wrap/reset and wall-clock steps can escape NTC-01/NTC-02 qualification. A compromised endpoint can fabricate data. `operstate` is not independent health. No Zeek capture coverage, packet loss, wire traffic, Wazuh integration or production readiness follows from these gates. A test account's policy may differ from a later service account. The proposed performance limits may be unrealistic for four interfaces or a constrained VM. Do not convert an unmeasured metric into a pass.

The original proposal required independent maintainer and focused security
review plus an owner authorization decision on the future validation plan.
The separately reported NTC-03B2 smoke pilot above does not close the full
qualification gates or authorize a larger campaign, integration or deployment.
