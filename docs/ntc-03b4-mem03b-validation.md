# NTC-03B4 MEM-03B Ubuntu experimental validation

Status: offline documentation consolidation, 18 December 2026. The private
MEM03C independent report was reviewed at SHA-256
`9331b5423d0a4e4a193063f2f8e778035f2771d236432cef349e2c6c2b0627d7`.
The three standalone probes, archives and raw laboratory evidence remain
outside Git. This page summarizes the report without publishing operational
identifiers or raw evidence. The target runs and transfer are operator-reported;
the central review independently checked the preserved local file contents.

## Evidence integrity and experimental sequence

The central offline review matched the supplied outer manifest digest, all
94 listed payload hashes, and all three original probe hashes. It found no
missing, duplicate, unsafe or unlisted payload entries and no unexpected
symlinks or reparse points. All three inner experiment manifests independently
matched their listed files. The original evidence hashes matched before and
after validation. These are local integrity and consistency checks, not
authentication of the host, acquisition, transfer or author.

| Trial | Stored evidence and result | Interpretation |
| --- | --- | --- |
| R2 | Creation exited nonzero with an unsupported `DelegateControllers` assignment. | Experiment completion failed; accounting was unavailable, cleanup unconfirmed and feasibility unverified. |
| R2.1 | Service creation and the child workload completed. Raw memory and CPU files were captured, but the CPU parser rejected a dotted `cpu.stat` key. The subsequent wait timed out and the final unit state was failed. A targeted stop and reset preceded manager-reported absence. | Completion failed and feasibility stayed unverified. The raw files do not change the recorded post-exit-accounting verdict of unavailable. |
| R2.2 | One recorded Ubuntu lifecycle has matching creation, manager, worker, final and cleanup identity; delegation and CPU/memory accounting were reported enabled. The child was recorded in the workload leaf and completed successfully. Initial and post-exit leaf statements have a matching inode and report an empty post-exit workload. Raw accounting, successful terminal state, targeted stop and manager-reported unit absence are mutually consistent. | The probe's five verdict axes are internally supported for this one stored run: completion, cleanup, evidence integrity and feasibility `pass`, with post-exit accounting `available`. Broader feasibility is unverified. |

For R2.2, the preserved raw `memory.peak` is **311296 bytes** and `cpu.stat`
reports **626 microseconds** of CPU usage. The measurement includes the shell
launcher and helper as well as `/bin/true`; it is a composite total. No
estimated overhead has been subtracted, including from peak memory. The two
reported monotonic event values differ by **230 ms**. This is a probe-reported
event interval, not the collector's execution duration, an independently
measured interval or an absolute deadline guarantee.

The R2.2 before and after shared-controller snapshots match byte for byte.
That bounds the comparison to the sampled shared paths and times; it does
not establish whole-host isolation or rule out transient changes. The
operator reports no residual units or cgroups after the experiments. The
transferred R2.2 manager record independently supports unit absence at its
query point; it does not independently prove universal cgroup or process-tree
absence.

## Limits and next activity

The transfer does not include raw initial or post-exit inode reads,
`cgroup.events`, `cgroup.procs`, supervisor membership or independent timing
captures. The preserved event statements are internally consistent but cannot
be replayed against the original kernel state. Checksums do not prove origin.
One successful Ubuntu run does not establish repeatability, cleanup under
failure, support for RHEL or Rocky Linux, NTC-01 measurement suitability,
laboratory isolation or production readiness.

The next separately authorized calibration should repeat fixed workloads on
the exact target kernel and systemd version, preserve bounded timestamped raw
parent, supervisor and leaf state before launch, immediately after exit and
before removal, and measure controller and child timing independently. Include
normal, failure and timeout paths, and characterize launcher/helper overhead
with matched baselines without subtracting it from the observed peak. Review
repeatability and cleanup before broader distribution qualification.

The controlled-lifetime approach remains experimental. `native.sh` remains
disabled. Gate D, Gate E, direct RHEL qualification, M5 and integrated M7
remain open. This record changes no roadmap or production architecture.
