# NTC-01 offline native endpoint collector

The operator reported an NTC-03B2 **native functional smoke pilot PASS within
one tested laboratory configuration** on 9 December 2026: Ubuntu 24.04.4
LTS, x86_64, unsigned Mainline Linux 6.9.9-060909-generic, UID 1000 and zero
effective capabilities. Four calls across separate execution windows returned
48/48 valid counter observations. Exactly one temporal pair, T03–T04, was
evaluated across both interfaces: NTC-02 produced 16 qualified deltas, and
the central validation wrapper independently verified their arithmetic and
same boot identity. This was operator-supplied evidence, not a Codex
reproduction or a distribution support decision. The [pilot record and gate map](../../docs/ntc-03a-enterprise-linux-validation.md)
retain the custom-kernel, image-provenance, runtime-security, resource and
other-distribution limitations.

The [NTC-03B1 offline harness](../../tools/ntc03b1/README.md) is separate
development tooling. It uses synthetic fixture roots and adds no endpoint
runtime dependency or native distribution validation.

The [NTC-03B4 offline measurement harness](../../tools/ntc03b4/README.md)
validates synthetic systemd accounting evidence with a mock lifecycle. It
does not run NTC-01 or systemd, add an endpoint dependency, or close the
NTC-03A operational impact and security gates.

The [NTC-03A enterprise Linux validation plan](../../docs/ntc-03a-enterprise-linux-validation.md)
defines native VM, security and resource gates for Ubuntu Server, RHEL and
Rocky Linux. The limited NTC-03B2 pilot does not close those gates;
distribution support remains unverified.

The separate [NTC-02 offline evaluation contract](ntc-02-contract.md)
describes a central Python comparison of two NTC-01 samples. It adds no
endpoint dependency, collection action, transport or live integration.

`ntc-01.sh` is a read-only, one-shot POSIX Shell proof of concept for Linux
interface statistics. It uses standard `awk`, `od` and `date`
utilities. No endpoint language runtime, root privilege, packet capture,
network access, installation, background service or system configuration
change is required by the collector. No additional collection package is the
design target; installed utility availability was observed on one Ubuntu
Mainline-kernel VM, while broader distribution availability is unverified.

Example for a separately authorized local experiment:

```sh
sh blue-team/native-endpoint/ntc-01.sh --endpoint-id test-node-1 --interface eth0
```

`--endpoint-id` is an operator-assigned, nonsecret label (1–64 printable ASCII
bytes). Do not use a machine ID, serial number, MAC address or customer name.
`--interface` is mandatory and repeatable up to four distinct names of at most
15 safe ASCII characters. Unsupported names fail explicitly. `--sys-root`
and `--proc-root` allow trusted offline fixture injection; their defaults are `/sys`
and `/proc`. The script reads only selected `/sys/class/net/<name>` attributes
and `/proc/sys/kernel/random/boot_id`, never writes to those roots, and sends
nothing over a network. Run tests with `python3 -B -m unittest discover -s
tests/native_endpoint -p 'test_*.py' -v` from the repository root.

The boot UUID changes on reboot and is included to qualify samples. It is
still potentially sensitive metadata, so control access to exported samples.
The collector does not read stable machine ID or MAC address. A stable
`ifindex`/`iflink` pair across reads reduces identity ambiguity, but cannot
exclude disappearance and recreation between reads with the same indices.
Individual statistics reads are not atomic and can span traffic, resets or
interface changes. `operstate` is a kernel report, not independent source
health. These counters do not prove physical wire transmission, packet
capture completeness, loss percentage or assured coverage. See
[schema-v1.md](schema-v1.md) and [the M7 decision](../../docs/decisions.md).

The collector bounds selection, source bytes and JSON size, and rejects
non-regular source attributes before opening them. Linux sysfs interface
directory symlinks remain supported. There is no absolute execution-time
guarantee: a symlink can change after the file-type check and a kernel I/O
read can stall. The offline test harness enforces a five-second process-group
deadline. GNU `timeout` is available in the tested WSL environment and could
be an operator-side deadline wrapper, but it is not a POSIX requirement or a
collector dependency; even a signal may not promptly interrupt uninterruptible
kernel I/O. Any later deployment needs an externally enforced schedule and
failure isolation. Static source checks for network commands are not a
network system-call trace.

Ubuntu Server, RHEL and Rocky Linux are compatibility targets only. The
operator-supplied pilot observed AppArmor enabled but ran unconfined; it did
not establish confined-policy behavior, calibrated resource impact or
distribution support. NTC-01 has no systemd activation, transport, Wazuh
connection, ingestion or deployment.

| Target | Status | Evidence needed before support claim |
| --- | --- | --- |
| Ubuntu Server | Limited operator-supplied smoke pass on one Mainline-kernel VM; support unverified | Standard-image provenance and GA-kernel qualification, security and resource gates |
| Red Hat Enterprise Linux | Target, unverified | Same, including SELinux policy behavior |
| Rocky Linux | Target, unverified | Same, including SELinux policy behavior |
