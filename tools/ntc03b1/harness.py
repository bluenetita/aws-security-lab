"""NTC-03B1 isolated synthetic collector/evaluator validation (Linux only)."""

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import re


ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = ROOT / "blue-team/native-endpoint/ntc-01.sh"
EVALUATOR = ROOT / "applications/blueguard-api/app/ntc02.py"
FIXTURE = ROOT / "tests/native_endpoint/fixtures/normal.json"
FIELDS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
          "rx_dropped", "tx_dropped", "rx_errors", "tx_errors")
BOOT = "12345678-1234-1234-1234-123456789abc"
ENDPOINT = "ntc03b1-synthetic-endpoint"
LIMITS = {"smoke": 5, "pilot": 30}
MAX_CALLS = 100
CALL_SECONDS = 5.0
CAMPAIGN_SECONDS = 600.0
OUT_LIMIT = 8192
ERR_LIMIT = 16384
ARTIFACT_LIMIT = 10 * 1024 * 1024
JSON_LIMIT = 16384
SCENARIO_NAMES = ("baseline", "increase", "zero", "decrease", "boot_change",
                  "ifindex_change", "missing_counter", "invalid_counter", "uint64_exact",
                  "uint64_previous", "error_envelope", "duplicate_ifindex",
                  "conflicting_observation", "prior_window", "overlap_window", "reversed_window")
COMPARISON_NAMES = ("increase", "zero", "first", "decrease", "boot", "ifindex",
                    "duplicate_ifindex", "duplicate_sample", "conflict", "overlap",
                    "reversed", "missing", "invalid", "uint64", "error")
CLEANUP_SECONDS = 1.2
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


class HarnessError(RuntimeError):
    def __init__(self, message, *, cleanup_ok=None):
        super().__init__(message)
        self.cleanup_ok = cleanup_ok


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pairs_unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def strict_json(raw, limit=JSON_LIMIT):
    if not isinstance(raw, bytes) or len(raw) > limit:
        raise ValueError("JSON size limit")
    def finite_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError("nonfinite JSON")
        return parsed
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs_unique,
                           parse_float=finite_float,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def context():
    if sys.platform != "linux" or not hasattr(os, "geteuid"):
        raise HarnessError("Linux unprivileged context required")
    if os.geteuid() == 0:
        raise HarnessError("effective UID zero")
    status = Path("/proc/self/status").read_text(encoding="ascii")
    caps = [line.split()[1] for line in status.splitlines() if line.startswith("CapEff:")]
    if len(caps) != 1 or int(caps[0], 16) != 0:
        raise HarnessError("effective capabilities absent or nonzero")
    return {"unprivileged_euid": True, "effective_capabilities_zero": True}


def validate_tree(base, roots):
    base = base.resolve(strict=True)
    for root in roots:
        if not root.is_absolute() or ".." in root.parts:
            raise HarnessError("fixture parent traversal or relative root")
        if root == Path("/sys") or root == Path("/proc"):
            raise HarnessError("native telemetry root rejected")
        if not root.is_relative_to(base) or root == base or not root.resolve(strict=False).is_relative_to(base):
            raise HarnessError("fixture root escapes private directory")
        if not root.exists():
            raise HarnessError("fixture root missing or broken symlink")
        ancestor = root
        while ancestor != base:
            if not stat.S_ISDIR(ancestor.lstat().st_mode):
                raise HarnessError("symlink or special fixture ancestor rejected")
            ancestor = ancestor.parent
        for path in (root, *root.rglob("*")):
            if not path.resolve(strict=False).is_relative_to(base):
                raise HarnessError("fixture path escapes private directory")
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise HarnessError("symlink or special fixture rejected")


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(value) + "\n", encoding="ascii")


def fixture_hash(base, sysroot, procroot):
    digest = hashlib.sha256()
    for root in (sysroot, procroot):
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            digest.update(str(path.relative_to(base)).encode("ascii") + b"\0" + path.read_bytes())
    return digest.hexdigest()


def expected_fixture_hash(name, *, missing_field=None, invalid_boot=False):
    """Rebuild the fixed fixture bytes without trusting a reported digest."""
    source = json.loads(FIXTURE.read_text(encoding="utf-8"))["interfaces"]["eth0"]
    values = dict(source)
    boot = "bad-boot" if invalid_boot else "00000000-0000-0000-0000-000000000000" if name == "boot_change" else (
        "bad-boot" if name == "error_envelope" else BOOT)
    changes = {"increase": ("rx_packets", "110"), "decrease": ("rx_packets", "1"),
               "invalid_counter": ("rx_packets", "18446744073709551616"),
               "uint64_exact": ("rx_bytes", "18446744073709551615"),
               "uint64_previous": ("rx_bytes", "9007199254740993"),
               "conflicting_observation": ("rx_packets", "101"),
               "ifindex_change": ("ifindex", "3")}
    if name in changes:
        field, value = changes[name]
        values[field] = value
    paths = {"proc/sys/kernel/random/boot_id": boot + "\n"}
    interfaces = ("eth0", "eth1") if name == "duplicate_ifindex" else ("eth0",)
    for interface in interfaces:
        for field, value in values.items():
            if (name == "missing_counter" and field == "rx_packets") or field == missing_field:
                continue
            suffix = "statistics/" + field if field in FIELDS else field
            paths["sys/class/net/" + interface + "/" + suffix] = str(value) + "\n"
    digest = hashlib.sha256()
    for root in ("sys/", "proc/"):
        for path, value in sorted(paths.items()):
            if path.startswith(root):
                digest.update(path.encode("ascii") + b"\0" + value.encode("ascii"))
    return digest.hexdigest()


def fixture(base, *, counters=None, boot=BOOT):
    sysroot, procroot = base / "sys", base / "proc"
    source = json.loads(FIXTURE.read_text(encoding="utf-8"))
    write(procroot / "sys/kernel/random/boot_id", boot)
    values = source["interfaces"]["eth0"]
    for key, value in values.items():
        if key in FIELDS:
            value = (counters or {}).get(key, value)
            if value is None:
                continue
            write(sysroot / "class/net/eth0/statistics" / key, value)
        else:
            write(sysroot / "class/net/eth0" / key, value)
    validate_tree(base, (sysroot, procroot))
    return sysroot, procroot, fixture_hash(base, sysroot, procroot)


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def cleanup(process):
    """Terminate only this process session within a separate 1.2 s allowance."""
    pgid = process.pid
    for sig, duration in ((signal.SIGTERM, 0.3), (signal.SIGKILL, 0.7)):
        if not group_exists(pgid):
            break
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        end = time.monotonic() + duration
        while time.monotonic() < end and group_exists(pgid):
            time.sleep(0.01)
    try:
        process.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        pass
    return not group_exists(pgid) and process.poll() is not None


def supervise(argv, env, deadline, *, stdout_limit=OUT_LIMIT, stderr_limit=ERR_LIMIT, cwd=None):
    start = time.monotonic()
    if deadline <= start:
        raise HarnessError("campaign deadline before invocation")
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, start_new_session=True, cwd=cwd)
    streams = selectors.DefaultSelector()
    data = {"stdout": bytearray(), "stderr": bytearray()}
    for name, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
        os.set_blocking(pipe.fileno(), False)
        streams.register(pipe, selectors.EVENT_READ, name)
    reason = None
    stop_at = min(start + CALL_SECONDS, deadline)
    try:
        while streams.get_map() or process.poll() is None:
            now = time.monotonic()
            if now >= stop_at:
                reason = "campaign_deadline" if deadline <= start + CALL_SECONDS else "timeout"
                break
            for key, _ in streams.select(min(0.05, stop_at - now)):
                name = key.data
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    streams.unregister(key.fileobj)
                    continue
                data[name].extend(chunk[:max(0, (stdout_limit if name == "stdout" else stderr_limit) + 1 - len(data[name]))])
                if len(data[name]) > (stdout_limit if name == "stdout" else stderr_limit):
                    reason = name + "_limit"
                    break
            if reason:
                break
    finally:
        streams.close()
        ok = cleanup(process)
        process.stdout.close()
        process.stderr.close()
    elapsed = time.monotonic() - start
    return {"exit_code": process.returncode, "classification": reason or ("exit_zero" if process.returncode == 0 else "nonzero_exit"),
            "cleanup_ok": ok, "wall_seconds": elapsed, "stdout_bytes": len(data["stdout"]),
            "stderr_bytes": len(data["stderr"]), "stdout": bytes(data["stdout"]),
            "stderr": bytes(data["stderr"]),
            "user_cpu_seconds": None, "system_cpu_seconds": None,
            "total_cpu_seconds": None, "max_rss_kib": None,
            "aggregate_tree_rss_kib": None}


def quantiles(values):
    if not values:
        return {"count": 0, "min": None, "median": None, "p95": None, "p99": None, "max": None}
    ordered = sorted(values)
    n = len(ordered)
    return {"count": n, "min": ordered[0], "median": (ordered[(n-1)//2] + ordered[n//2])/2,
            "p95": ordered[math.ceil(.95*n)-1], "p99": ordered[math.ceil(.99*n)-1], "max": ordered[-1]}


def calibration(deadline):
    """Estimate pipe/supervisor overhead using the same fixed no-op child."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    supervised, direct = [], []
    command = ["/bin/sh", "-c", ":"]
    for _ in range(5):
        run = supervise(command, env, deadline)
        if run["classification"] != "exit_zero" or not run["cleanup_ok"]:
            raise HarnessError("calibration process failed", cleanup_ok=run["cleanup_ok"])
        supervised.append(run["wall_seconds"])
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HarnessError("campaign deadline during calibration")
        start = time.monotonic()
        try:
            plain = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True, timeout=min(CALL_SECONDS, remaining))
        except subprocess.TimeoutExpired as exc:
            raise HarnessError("campaign deadline during calibration") from exc
        if plain.returncode:
            raise HarnessError("calibration baseline failed")
        direct.append(time.monotonic() - start)
        if time.monotonic() > deadline:
            raise HarnessError("campaign deadline during calibration")
    return {"procedure": "five alternating fixed /bin/sh no-op pairs: supervised pipes versus direct wait",
            "supervised_median_seconds": quantiles(supervised)["median"],
            "direct_median_seconds": quantiles(direct)["median"],
            "estimated_observer_overhead_seconds": max(0.0, quantiles(supervised)["median"] - quantiles(direct)["median"]),
            "limitation": "Approximate launch/pipe observer difference; scheduling variation and utility process trees remain uncalibrated."}


def provenance(deadline):
    git = shutil.which("git", path="/usr/bin:/bin")
    if git is None:
        raise HarnessError("git unavailable for provenance")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C",
           "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"}
    result = supervise([git, "rev-parse", "HEAD"], env, deadline,
                       stdout_limit=128, stderr_limit=256, cwd=ROOT)
    if result["classification"] != "exit_zero" or not result["cleanup_ok"] or result["stderr"]:
        raise HarnessError("bounded Git HEAD retrieval failed: " + result["classification"],
                           cleanup_ok=result["cleanup_ok"])
    try:
        head = result["stdout"].decode("ascii").strip()
    except UnicodeError as exc:
        raise HarnessError("invalid Git HEAD output") from exc
    if not HEX40.fullmatch(head):
        raise HarnessError("invalid Git HEAD output")
    hashes = {}
    for name, path in (("collector_sha256", COLLECTOR), ("evaluator_sha256", EVALUATOR),
                       ("fixture_source_sha256", FIXTURE)):
        if time.monotonic() >= deadline:
            raise HarnessError("campaign deadline during provenance")
        hashes[name] = sha(path)
        if time.monotonic() >= deadline:
            raise HarnessError("campaign deadline during provenance")
    return {"git_head": head, **hashes}


def evaluator():
    spec = importlib.util.spec_from_file_location("ntc03b1_evaluator", EVALUATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_collector_output(raw, exit_code, *, boot, interfaces):
    """Apply the existing v1 sample validator plus collector-specific shape checks."""
    ntc = evaluator()
    try:
        obj = ntc.load_sample(raw)
    except (ntc.InvalidSample, ValueError, TypeError) as exc:
        raise HarnessError("invalid collector JSON") from exc
    if exit_code == 2:
        if (not isinstance(obj, dict) or set(obj) != {"schema_version", "status", "error"}
                or obj["schema_version"] != "ntc-01/v1" or obj["status"] != "error"
                or not isinstance(obj["error"], str)
                or obj["error"] not in {
                    "invalid_arguments", "too_many_arguments", "invalid_interface",
                    "duplicate_interface", "too_many_interfaces", "invalid_root",
                    "missing_interface", "missing_or_invalid_endpoint_identity",
                    "boot_read_failed", "missing_or_invalid_boot_identity",
                    "missing_timestamp", "boot_changed_during_collection",
                    "serialization_failed",
                }):
            raise HarnessError("invalid collector error envelope")
        return obj
    if exit_code != 0:
        raise HarnessError("collector nonzero exit")
    try:
        ntc._validate(obj)
    except (ntc.InvalidSample, TypeError) as exc:
        raise HarnessError("invalid collector sample") from exc
    if obj["endpoint_id"] != ENDPOINT or obj["boot_id"] != boot or [r["interface"] for r in obj["interfaces"]] != list(interfaces):
        raise HarnessError("collector synthetic identity mismatch")
    for record in obj["interfaces"]:
        for field in FIELDS:
            entry = record["counters"][field]
            if (not isinstance(entry, dict) or set(entry) != {"state", "value"}
                    or (entry["state"] == "ok" and ntc._uint64(entry["value"]) is None)
                    or (entry["state"] != "ok" and (entry["state"] not in {"missing", "invalid", "failed"} or entry["value"] is not None))):
                raise HarnessError("invalid collector counter")
    return obj


def expected_evaluation(name):
    """Independent, fixed oracle for the 15 controlled fixture scenarios."""
    if name not in COMPARISON_NAMES:
        raise ValueError("unknown comparison")
    t0, t1 = "2026-12-07T10:00:00Z", "2026-12-07T10:00:10Z"
    t3, t5 = "2026-12-07T10:00:03Z", "2026-12-07T10:00:05Z"
    global_reasons = {"first": "first_observation", "boot": "boot_changed",
                      "duplicate_sample": "duplicate_sample", "conflict": "conflicting_observation",
                      "overlap": "overlapping_windows", "reversed": "clock_discontinuity",
                      "error": "invalid_sample"}
    reason = global_reasons.get(name)
    status = ("unavailable" if name == "error" else
              "partial" if name in {"decrease", "missing", "invalid"} else
              "unknown" if reason is not None or name in {"ifindex", "duplicate_ifindex"} else
              "complete")
    eligibility = "unavailable" if name == "error" else "ineligible" if reason is not None else "eligible"
    interval = None
    if name not in {"first", "error"}:
        previous = {"started_at": t0, "finished_at": t5 if name == "overlap" else t0}
        current = {"started_at": t0 if name in {"duplicate_sample", "conflict"} else t3 if name == "overlap" else t1,
                   "finished_at": t0 if name in {"duplicate_sample", "conflict", "reversed"} else t1}
        interval = {"previous": previous, "current": current}
    records = []
    names = () if name == "error" else ("eth0", "eth1") if name == "duplicate_ifindex" else ("eth0",)
    counts = {"qualified_delta": 0, "unknown": 0, "unavailable": 0}
    for interface in names:
        interface_reason = ("interface_identity_changed" if name == "ifindex" else
                            "interface_identity_ambiguous" if name == "duplicate_ifindex" else reason)
        consistency = "mismatch" if name == "ifindex" else "observed_match" if interface_reason is None else "unknown"
        counters = {}
        for field in FIELDS:
            if interface_reason:
                state, counter_reason, delta = "unknown", interface_reason, None
            elif name == "decrease" and field == "rx_packets":
                state, counter_reason, delta = "unknown", "counter_decreased", None
            elif name in {"missing", "invalid"} and field == "rx_packets":
                state, counter_reason, delta = "unavailable", "counter_" + name, None
            else:
                state, counter_reason = "qualified_delta", None
                delta = ("10" if name == "increase" and field == "rx_packets" else
                         "18437736874454810622" if name == "uint64" and field == "rx_bytes" else "0")
            counters[field] = {"state": state, "reason": counter_reason, "delta": delta,
                               "average_rate": None,
                               "rate_reason": "unreliable_time_basis" if state == "qualified_delta" else None}
            counts[state] += 1
        records.append({"interface": interface, "identity_consistency": consistency,
                        "continuity": "unknown", "reason": interface_reason, "counters": counters})
    return {"schema_version": "ntc-02/v1", "status": status,
            "pair_eligibility": eligibility, "reason": reason,
            "delta_counts": counts, "observation_interval": interval, "interfaces": records}


def compare_evaluation(name, actual):
    expected = expected_evaluation(name)
    return {"case": name, "expected": expected, "actual": actual,
            "pass": same_typed(actual, expected)}


def same_typed(actual, expected):
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            same_typed(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            same_typed(left, right) for left, right in zip(actual, expected))
    return actual == expected


def controlled_date(base):
    bin_dir = base / "bin"
    bin_dir.mkdir()
    path = bin_dir / "date"
    path.write_text("#!/bin/sh\n[ \"$#\" -eq 2 ] || exit 2\n[ \"$1\" = -u ] || exit 2\n[ \"$2\" = '+%Y-%m-%dT%H:%M:%SZ' ] || exit 2\nif [ -e \"$NTC_DATE_MARKER\" ]; then printf '%s\\n' \"$NTC_FINISHED\"; else : > \"$NTC_DATE_MARKER\"; printf '%s\\n' \"$NTC_STARTED\"; fi\n", encoding="ascii")
    path.chmod(0o700)
    return str(bin_dir) + ":/usr/bin:/bin"


def run_collector(base, deadline, *, counters=None, boot=BOOT, timestamp=None, mutate=None,
                  interfaces=("eth0",), records=None):
    sysroot, procroot, digest = fixture(base, counters=counters, boot=boot)
    if mutate:
        mutate(sysroot, procroot)
        validate_tree(base, (sysroot, procroot))
        digest = fixture_hash(base, sysroot, procroot)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "HOME": str(base)}
    if timestamp:
        env["PATH"] = controlled_date(base)
        first, last = timestamp if isinstance(timestamp, tuple) else (timestamp, timestamp)
        env.update(NTC_STARTED=first, NTC_FINISHED=last, NTC_DATE_MARKER=str(base / "date-marker"))
    argv = ["/bin/sh", str(COLLECTOR), "--sys-root", str(sysroot), "--proc-root", str(procroot),
            "--endpoint-id", ENDPOINT]
    for interface in interfaces:
        argv.extend(("--interface", interface))
    result = supervise(argv, env, deadline)
    result["fixture_sha256"] = digest
    if records is not None:
        records.append(result)
    if not result["cleanup_ok"]:
        raise HarnessError("unresolved process group")
    if result["classification"] not in ("exit_zero", "nonzero_exit"):
        raise HarnessError(result["classification"])
    if result["stderr"]:
        raise HarnessError("collector stderr")
    obj = validate_collector_output(result["stdout"], result["exit_code"], boot=boot, interfaces=interfaces)
    if result["exit_code"] == 0:
        result["classification"] = obj["status"]
    else:
        result["classification"] = "expected_error_envelope"
    return result, obj


def expected_classification(kind, name):
    if kind == "benchmark":
        return "ok"
    if name not in SCENARIO_NAMES:
        raise ValueError("unknown scenario")
    if name == "error_envelope":
        return "expected_error_envelope"
    return "partial" if name in {"missing_counter", "invalid_counter"} else "ok"


def scenarios(invoke, comparisons):
    ntc = evaluator()
    def collect(name, **kwargs):
        result, sample = invoke("scenario", name, **kwargs)
        expected = expected_classification("scenario", name)
        if result["classification"] != expected:
            raise HarnessError(f"unexpected scenario {name} classification: {result['classification']} (expected {expected})")
        if name == "error_envelope" and sample != {
                "schema_version": "ntc-01/v1", "status": "error",
                "error": "missing_or_invalid_boot_identity"}:
            raise HarnessError("unexpected collector error reason: " + name)
        return sample
    t0, t1 = "2026-12-07T10:00:00Z", "2026-12-07T10:00:10Z"
    old = collect("baseline", timestamp=t0)
    inc = collect("increase", timestamp=t1, counters={"rx_packets": "110"})
    zero = collect("zero", timestamp=t1)
    low = collect("decrease", timestamp=t1, counters={"rx_packets": "1"})
    boot = collect("boot_change", timestamp=t1, boot="00000000-0000-0000-0000-000000000000")
    changed = collect("ifindex_change", timestamp=t1,
                      mutate=lambda s, p: write(s / "class/net/eth0/ifindex", "3"))
    missing = collect("missing_counter", timestamp=t1,
                      mutate=lambda s, p: (s / "class/net/eth0/statistics/rx_packets").unlink())
    invalid = collect("invalid_counter", timestamp=t1, counters={"rx_packets": "18446744073709551616"})
    high = collect("uint64_exact", timestamp=t1, counters={"rx_bytes": "18446744073709551615"})
    previous_high = collect("uint64_previous", timestamp=t0, counters={"rx_bytes": "9007199254740993"})
    error = collect("error_envelope", timestamp=t1, boot="bad-boot")
    duplicate_index = collect("duplicate_ifindex", timestamp=t1, interfaces=("eth0", "eth1"),
                              mutate=lambda s, p: shutil.copytree(s / "class/net/eth0", s / "class/net/eth1"))
    conflict = collect("conflicting_observation", timestamp=t0, counters={"rx_packets": "101"})
    old_window = collect("prior_window", timestamp=(t0, "2026-12-07T10:00:05Z"))
    overlap = collect("overlap_window", timestamp=("2026-12-07T10:00:03Z", t1))
    reversed_window = collect("reversed_window", timestamp=(t1, t0))
    checks = [
        ("increase", old, inc), ("zero", old, zero), ("first", None, inc),
        ("decrease", old, low), ("boot", old, boot), ("ifindex", old, changed),
        ("duplicate_ifindex", old, duplicate_index), ("duplicate_sample", old, old),
        ("conflict", old, conflict), ("overlap", old_window, overlap),
        ("reversed", old, reversed_window), ("missing", old, missing),
        ("invalid", old, invalid), ("uint64", previous_high, high),
        ("error", old, error),
    ]
    for name, previous, current in checks:
        actual = ntc.evaluate(previous, current)
        comparisons.append(compare_evaluation(name, actual))
    if not all(c["pass"] for c in comparisons):
        raise HarnessError("interoperability expectation mismatch: " + ", ".join(c["case"] for c in comparisons if not c["pass"]))
    return comparisons


def campaign(profile):
    if profile not in LIMITS:
        raise HarnessError("profile must be smoke or pilot")
    context_result = context()
    for utility in ("sh", "awk", "od", "date"):
        if shutil.which(utility, path="/usr/bin:/bin") is None:
            raise HarnessError("required utility missing: " + utility)
    if LIMITS[profile] + len(SCENARIO_NAMES) > MAX_CALLS:
        raise HarnessError("invocation budget invalid")
    started = time.monotonic()
    deadline = started + CAMPAIGN_SECONDS
    ledger = []
    comparisons = []
    source = None
    calibration_result = None
    abort = None
    try:
        with tempfile.TemporaryDirectory(prefix="ntc03b1-") as temp:
            base = Path(temp)
            os.chmod(base, 0o700)
            source = provenance(deadline)
            calibration_result = calibration(deadline)

            def invoke(kind, name, **kwargs):
                if len(ledger) >= MAX_CALLS:
                    raise HarnessError("invocation budget exceeded")
                entry = {"classification": "setup_failed", "outcome": "failed", "exit_code": None,
                         "wall_seconds": None, "stdout_bytes": None, "stderr_bytes": None,
                         "fixture_sha256": None, "cleanup_ok": None,
                         "user_cpu_seconds": None, "system_cpu_seconds": None,
                         "total_cpu_seconds": None, "max_rss_kib": None,
                         "aggregate_tree_rss_kib": None}
                if kind == "benchmark":
                    entry["sequence"] = len([r for r in ledger if "sequence" in r]) + 1
                else:
                    entry["case"] = name
                ledger.append(entry)
                raw_runs = []
                try:
                    with tempfile.TemporaryDirectory(prefix=kind + "-", dir=base) as child:
                        result, obj = run_collector(Path(child), deadline,
                                                    records=raw_runs, **kwargs)
                    entry["outcome"] = "completed"
                    return result, obj
                except (HarnessError, OSError, ValueError) as exc:
                    entry["failure_reason"] = str(exc)[:160]
                    raise
                finally:
                    if raw_runs:
                        result = raw_runs[0]
                        for key in ("classification", "exit_code", "wall_seconds", "stdout_bytes",
                                    "stderr_bytes", "fixture_sha256", "cleanup_ok"):
                            entry[key] = result[key]

            for _ in range(LIMITS[profile]):
                result, _ = invoke("benchmark", "benchmark")
                if result["classification"] != expected_classification("benchmark", "benchmark"):
                    raise HarnessError("unexpected benchmark outcome")
            scenarios(invoke, comparisons)
            if time.monotonic() > deadline:
                raise HarnessError("campaign deadline after scenarios")
    except (HarnessError, OSError, ValueError, subprocess.SubprocessError) as exc:
        abort = {"reason": str(exc)[:160], "cleanup_ok": ledger[-1]["cleanup_ok"] if ledger else getattr(exc, "cleanup_ok", None),
                 "stage": "scenario" if ledger and "case" in ledger[-1] else
                          "benchmark" if ledger else "preparation"}

    benchmark = [r for r in ledger if "sequence" in r]
    cases = [r for r in ledger if "case" in r]
    valid_benchmark = [r for r in benchmark if r["outcome"] == "completed" and r["classification"] == "ok"]
    failed = sum(r["outcome"] == "failed" for r in ledger)
    timed_out = sum(r["classification"] in {"timeout", "campaign_deadline"} for r in ledger)
    excluded = len(benchmark) - len(valid_benchmark)
    counts = {"attempted": len(ledger), "completed": len(ledger) - failed,
              "failed": failed, "timed_out": timed_out, "excluded": excluded}
    report = {"schema_version": "ntc03b1-evidence/v1", "mode": "offline_synthetic", "profile": profile,
              "status": "aborted" if abort else "complete", "abort": abort, "counts": counts,
              "campaign_id": "ntc03b1-" + profile + "-" + str(int(time.time())),
              "source": source,
              "configuration": {"benchmark_invocations": LIMITS[profile], "total_invocations": len(ledger),
                                "maximum_invocations": MAX_CALLS, "per_invocation_seconds": CALL_SECONDS,
                                "campaign_seconds": CAMPAIGN_SECONDS, "stdout_limit_bytes": OUT_LIMIT,
                                "stderr_limit_bytes": ERR_LIMIT, "artifact_limit_bytes": ARTIFACT_LIMIT,
                                "cleanup_allowance_seconds": CLEANUP_SECONDS},
              "inventory": {"python": sys.version.split()[0], "utilities": {u: shutil.which(u, path="/usr/bin:/bin") for u in ("sh", "awk", "od", "date")},
                            "privilege": context_result},
              "measurements": {"wall_seconds": "external monotonic clock, includes process launch, pipe drain and bounded cleanup",
                               "stdout_bytes": "bytes observed during supervised execution", "stderr_bytes": "bytes observed during supervised execution",
                               "user_cpu_seconds": "unavailable: no reliable process-tree attribution with standard-library observer",
                               "system_cpu_seconds": "unavailable: same limitation", "total_cpu_seconds": "unavailable: same limitation",
                               "max_rss_kib": "unavailable: wait4 maximum is not concurrent process-tree aggregate",
                               "aggregate_tree_rss_kib": "unavailable: short-lived descendants defeat sampled aggregation"},
              "benchmark": benchmark, "scenarios": cases, "comparisons": comparisons,
              "statistics": {"wall_seconds": quantiles([r["wall_seconds"] for r in valid_benchmark]),
                             "stdout_bytes": quantiles([r["stdout_bytes"] for r in valid_benchmark]),
                             "failed": failed, "partial": sum(r["classification"] == "partial" for r in benchmark),
                             "timed_out": timed_out, "excluded": excluded},
              "calibration": calibration_result,
              "limitations": ["Synthetic fixtures only; no native distribution support decision.",
                              "No reliable process-tree CPU or memory attribution in this standard-library harness.",
                              "No syscall trace, absolute continuity, rates, capture coverage or packet-loss evidence.",
                              "Small pilot nearest-rank p95/p99 can equal the maximum.",
                              "Trusted local source and utilities assumed; filesystem swap and detached descendant races remain; uninterruptible kernel I/O has no absolute termination bound.",
                              "NTC-03A gates B-G remain Unverified by this offline report."]}
    raw = json.dumps(report, allow_nan=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    strict_json(raw, ARTIFACT_LIMIT)
    if len(raw) > ARTIFACT_LIMIT or report["configuration"]["total_invocations"] > MAX_CALLS:
        raise HarnessError("artifact or invocation budget exceeded")
    try:
        validate_evidence(raw, profile, require_complete=False)
    except ValueError as exc:
        if abort is not None:
            raise HarnessError("inconsistent aborted evidence: " + str(exc)) from exc
        report["status"] = "aborted"
        report["abort"] = {"reason": "semantic evidence validation failed: " + str(exc)[:100],
                           "cleanup_ok": ledger[-1]["cleanup_ok"] if ledger else None,
                           "stage": "scenario" if cases else "benchmark" if benchmark else "preparation"}
        raw = json.dumps(report, allow_nan=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
        validate_evidence(raw, profile, require_complete=False)
    return raw


def validate_evidence(raw, profile, *, expected_head=None, require_complete=True):
    """Reject truncated, contradictory or fabricated-as-complete review reports."""
    report = strict_json(raw, ARTIFACT_LIMIT)
    if profile not in LIMITS:
        raise ValueError("evidence: unsupported profile")
    def require(condition, message):
        if not condition:
            raise ValueError("evidence: " + message)
    def keys(value, expected, message):
        require(isinstance(value, dict) and set(value) == set(expected), message)
    def natural(value):
        return type(value) is int and value >= 0
    def finite_nonnegative(value):
        try:
            return type(value) in (int, float) and math.isfinite(value) and value >= 0
        except OverflowError:
            return False
    fields = {"schema_version", "mode", "profile", "status", "abort", "counts",
              "campaign_id", "source", "configuration", "inventory", "measurements",
              "benchmark", "scenarios", "comparisons", "statistics", "calibration", "limitations"}
    keys(report, fields, "top-level fields")
    require(report["schema_version"] == "ntc03b1-evidence/v1" and
            report["mode"] == "offline_synthetic" and report["profile"] == profile,
            "version, mode or profile")
    require(isinstance(report["status"], str) and report["status"] in {"complete", "aborted"}, "status")
    complete = report["status"] == "complete"
    require(not require_complete or complete, "aborted campaign cannot be packaged")
    require(isinstance(report["campaign_id"], str) and
            re.fullmatch(r"ntc03b1-" + profile + r"-[0-9]{9,12}", report["campaign_id"]) is not None,
            "campaign ID")
    config = report["configuration"]
    keys(config, {"benchmark_invocations", "total_invocations", "maximum_invocations",
                  "per_invocation_seconds", "campaign_seconds", "stdout_limit_bytes",
                  "stderr_limit_bytes", "artifact_limit_bytes", "cleanup_allowance_seconds"}, "configuration")
    require(config == {"benchmark_invocations": LIMITS[profile],
                       "total_invocations": config["total_invocations"],
                       "maximum_invocations": MAX_CALLS, "per_invocation_seconds": CALL_SECONDS,
                       "campaign_seconds": CAMPAIGN_SECONDS, "stdout_limit_bytes": OUT_LIMIT,
                       "stderr_limit_bytes": ERR_LIMIT, "artifact_limit_bytes": ARTIFACT_LIMIT,
                       "cleanup_allowance_seconds": CLEANUP_SECONDS}, "safety limits")
    require(all(type(config[field]) is int for field in
                ("benchmark_invocations", "total_invocations", "maximum_invocations",
                 "stdout_limit_bytes", "stderr_limit_bytes", "artifact_limit_bytes")) and
            all(type(config[field]) is float for field in
                ("per_invocation_seconds", "campaign_seconds", "cleanup_allowance_seconds")),
            "safety limit types")
    require(natural(config["total_invocations"]) and config["total_invocations"] <= MAX_CALLS,
            "invocation count")
    source = report["source"]
    if complete or source is not None:
        keys(source, {"git_head", "collector_sha256", "evaluator_sha256",
                      "fixture_source_sha256"}, "source")
        require(isinstance(source["git_head"], str) and HEX40.fullmatch(source["git_head"]) is not None,
                "Git HEAD")
        if expected_head is not None:
            require(source["git_head"] == expected_head, "Git HEAD mismatch")
        for field, path in (("collector_sha256", COLLECTOR), ("evaluator_sha256", EVALUATOR),
                            ("fixture_source_sha256", FIXTURE)):
            require(source[field] == sha(path), "source hash mismatch: " + field)
    inventory = report["inventory"]
    keys(inventory, {"python", "utilities", "privilege"}, "inventory")
    require(isinstance(inventory["python"], str) and bool(inventory["python"]), "Python inventory")
    keys(inventory["utilities"], {"sh", "awk", "od", "date"}, "utility inventory")
    require(all(isinstance(value, str) and value.startswith(("/usr/bin/", "/bin/"))
                for value in inventory["utilities"].values()), "utility paths")
    keys(inventory["privilege"], {"unprivileged_euid", "effective_capabilities_zero"}, "privilege")
    require(inventory["privilege"]["unprivileged_euid"] is True and
            inventory["privilege"]["effective_capabilities_zero"] is True, "privilege result")
    measurement_fields = {"wall_seconds", "stdout_bytes", "stderr_bytes", "user_cpu_seconds",
                          "system_cpu_seconds", "total_cpu_seconds", "max_rss_kib",
                          "aggregate_tree_rss_kib"}
    keys(report["measurements"], measurement_fields, "measurement semantics")
    require(all(isinstance(v, str) and v for v in report["measurements"].values()),
            "measurement descriptions")
    require(isinstance(report["limitations"], list) and len(report["limitations"]) >= 6 and
            all(isinstance(v, str) and v for v in report["limitations"]), "limitations")
    benchmark, scenarios_list, comparisons = report["benchmark"], report["scenarios"], report["comparisons"]
    require(all(isinstance(v, list) for v in (benchmark, scenarios_list, comparisons)), "record lists")
    require(len(benchmark) <= LIMITS[profile] and len(scenarios_list) <= len(SCENARIO_NAMES),
            "record count limits")
    require([r.get("sequence") for r in benchmark if isinstance(r, dict)] == list(range(1, len(benchmark)+1)),
            "benchmark sequence")
    require(all(type(r["sequence"]) is int for r in benchmark if isinstance(r, dict)),
            "benchmark sequence type")
    require([r.get("case") for r in scenarios_list if isinstance(r, dict)] == list(SCENARIO_NAMES[:len(scenarios_list)]),
            "scenario inventory")
    record_fields = {"classification", "outcome", "exit_code", "wall_seconds",
                     "stdout_bytes", "stderr_bytes", "fixture_sha256", "cleanup_ok",
                     "user_cpu_seconds", "system_cpu_seconds", "total_cpu_seconds",
                     "max_rss_kib", "aggregate_tree_rss_kib"}
    for kind, records in (("benchmark", benchmark), ("scenario", scenarios_list)):
        for index, record in enumerate(records):
            require(isinstance(record, dict), "run record type")
            unexpected_class = False
            keys(record, record_fields | ({"sequence"} if kind == "benchmark" else {"case"}) |
                 ({"failure_reason"} if record.get("outcome") == "failed" else set()), "run record")
            require(isinstance(record["classification"], str), "run classification")
            require(isinstance(record["outcome"], str) and
                    record["outcome"] in {"completed", "failed"}, "run outcome")
            require(all(record[field] is None for field in ("user_cpu_seconds", "system_cpu_seconds",
                       "total_cpu_seconds", "max_rss_kib", "aggregate_tree_rss_kib")), "unavailable metrics")
            require(record["exit_code"] is None or type(record["exit_code"]) is int,
                    "exit code type")
            require(record["cleanup_ok"] is None or type(record["cleanup_ok"]) is bool,
                    "cleanup type")
            if record["outcome"] == "failed":
                require(record["classification"] in {"setup_failed", "nonzero_exit", "timeout",
                        "campaign_deadline", "stdout_limit", "stderr_limit", "exit_zero"},
                        "failed run classification")
                require(isinstance(record["failure_reason"], str) and record["failure_reason"],
                        "failure reason")
            if record["outcome"] == "completed":
                expected_class = expected_classification(kind, record.get("case"))
                is_last = (record is (scenarios_list or benchmark)[-1])
                unexpected_class = (not complete and is_last and record["classification"] != expected_class and
                                    record["classification"] in {"ok", "partial", "expected_error_envelope"})
                require((record["classification"] == expected_class or unexpected_class) and
                        type(record["exit_code"]) is int and
                        record["exit_code"] == (2 if record["classification"] == "expected_error_envelope" else 0) and
                        record["cleanup_ok"] is True, "completed run classification or cleanup")
            if record["classification"] != "setup_failed":
                overflow = record["classification"] in {"stdout_limit", "stderr_limit"} and record["outcome"] == "failed"
                fixture_name = "benchmark" if kind == "benchmark" else record["case"]
                expected_hashes = {expected_fixture_hash(fixture_name)}
                if unexpected_class and record["classification"] == "partial":
                    expected_hashes.update(expected_fixture_hash(fixture_name, missing_field=field)
                                           for field in FIELDS)
                if unexpected_class and record["classification"] == "expected_error_envelope":
                    expected_hashes.add(expected_fixture_hash(fixture_name, invalid_boot=True))
                require(finite_nonnegative(record["wall_seconds"]) and
                        record["wall_seconds"] <= CALL_SECONDS + CLEANUP_SECONDS + 1 and
                        natural(record["stdout_bytes"]) and record["stdout_bytes"] <= OUT_LIMIT + (overflow and record["classification"] == "stdout_limit") and
                        natural(record["stderr_bytes"]) and record["stderr_bytes"] <= ERR_LIMIT + (overflow and record["classification"] == "stderr_limit") and
                        record["fixture_sha256"] in expected_hashes,
                        "run bounds or fixture hash")
                if overflow:
                    field, limit = (("stdout_bytes", OUT_LIMIT) if record["classification"] == "stdout_limit"
                                    else ("stderr_bytes", ERR_LIMIT))
                    require(record[field] == limit + 1, "overflow observation")
            else:
                require(record["outcome"] == "failed" and all(record[field] is None for field in
                        ("exit_code", "wall_seconds", "stdout_bytes", "stderr_bytes", "fixture_sha256",
                         "cleanup_ok")), "setup failure fields")
            if record["outcome"] == "completed":
                require(record["stdout_bytes"] > 0 and record["stderr_bytes"] == 0,
                        "completed run output")
    counts = report["counts"]
    keys(counts, {"attempted", "completed", "failed", "timed_out", "excluded"}, "counts")
    require(all(natural(v) for v in counts.values()), "negative or noninteger counts")
    runs = benchmark + scenarios_list
    valid_benchmark = [r for r in benchmark if r["outcome"] == "completed" and r["classification"] == "ok"]
    require(counts == {"attempted": len(runs), "completed": sum(r["outcome"] == "completed" for r in runs),
                       "failed": sum(r["outcome"] == "failed" for r in runs),
                       "timed_out": sum(r["classification"] in {"timeout", "campaign_deadline"} for r in runs),
                       "excluded": len(benchmark) - len(valid_benchmark)} and
            config["total_invocations"] == len(runs), "cross-field counts")
    stats = report["statistics"]
    keys(stats, {"wall_seconds", "stdout_bytes", "failed", "partial", "timed_out", "excluded"}, "statistics")
    require(same_typed(stats["wall_seconds"], quantiles([r["wall_seconds"] for r in valid_benchmark])) and
            same_typed(stats["stdout_bytes"], quantiles([r["stdout_bytes"] for r in valid_benchmark])) and
            all(natural(stats[field]) for field in ("failed", "partial", "timed_out", "excluded")) and
            stats["failed"] == counts["failed"] and stats["timed_out"] == counts["timed_out"] and
            stats["excluded"] == counts["excluded"] and
            stats["partial"] == sum(r["classification"] == "partial" for r in benchmark),
            "statistics mismatch")
    require(len(comparisons) <= len(COMPARISON_NAMES) and
            [c.get("case") for c in comparisons if isinstance(c, dict)] == list(COMPARISON_NAMES[:len(comparisons)]),
            "comparison inventory")
    for comparison in comparisons:
        keys(comparison, {"case", "expected", "actual", "pass"}, "comparison fields")
        oracle = expected_evaluation(comparison["case"])
        require(same_typed(comparison["expected"], oracle) and
                type(comparison["pass"]) is bool and
                comparison["pass"] is same_typed(comparison["actual"], oracle),
                "comparison mismatch")
        if complete:
            require(comparison["pass"] is True, "complete comparison failure")
    calibration_result = report["calibration"]
    if calibration_result is not None:
        keys(calibration_result, {"procedure", "supervised_median_seconds", "direct_median_seconds",
                                  "estimated_observer_overhead_seconds", "limitation"}, "calibration")
        require(all(finite_nonnegative(calibration_result[k]) and calibration_result[k] <= CALL_SECONDS + CLEANUP_SECONDS + 1 for k in
                    ("supervised_median_seconds", "direct_median_seconds",
                     "estimated_observer_overhead_seconds")) and
                calibration_result["estimated_observer_overhead_seconds"] == max(
                    0.0, calibration_result["supervised_median_seconds"] -
                    calibration_result["direct_median_seconds"]) and
                all(isinstance(calibration_result[k], str) and calibration_result[k]
                    for k in ("procedure", "limitation")), "calibration values")
    if complete:
        require(report["abort"] is None and len(benchmark) == LIMITS[profile] and
                len(scenarios_list) == len(SCENARIO_NAMES) and
                counts == {"attempted": LIMITS[profile]+len(SCENARIO_NAMES),
                           "completed": LIMITS[profile]+len(SCENARIO_NAMES),
                           "failed": 0, "timed_out": 0, "excluded": 0}, "complete campaign inventory")
        require(len(comparisons) == len(COMPARISON_NAMES) and calibration_result is not None,
                "complete comparisons or calibration")
    else:
        keys(report["abort"], {"reason", "cleanup_ok", "stage"}, "abort record")
        require(isinstance(report["abort"]["reason"], str) and report["abort"]["reason"] and
                (report["abort"]["cleanup_ok"] is None or type(report["abort"]["cleanup_ok"]) is bool) and
                isinstance(report["abort"]["stage"], str) and
                report["abort"]["stage"] in {"preparation", "benchmark", "scenario"}, "abort values")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=tuple(LIMITS), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error("output must be a new file")
    try:
        raw = campaign(args.profile)
        report = strict_json(raw, ARTIFACT_LIMIT)
        with args.output.open("xb") as stream:
            os.chmod(args.output, 0o600)
            stream.write(raw)
        if report["status"] != "complete":
            parser.exit(1, "NTC-03B1 aborted; partial evidence: " + str(args.output) + "\n")
    except (HarnessError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, "NTC-03B1 aborted: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
