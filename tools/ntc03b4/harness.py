"""Offline-only NTC-03B4 accounting and mock lifecycle supervisor.

No systemd execution backend is present. Python is central laboratory tooling,
not an endpoint collection dependency.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys


SCHEMA = "ntc03b4-offline/v1"
UNIT_RE = re.compile(r"bg-ntc03b4-[0-9a-f]{16}\Z")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
MAX_U64 = 2**64 - 1
CAPS = {"stdout": 8192, "stderr": 16384, "diagnostics": 4096,
        "running_properties": 4096, "properties": 4096}
EVIDENCE_CAPS = {**CAPS, "metadata": 8192, "cleanup": 2048}
RUNNING_PROPERTIES = ("Id", "InvocationID", "ControlGroup", "ActiveState", "SubState", "MainPID")
PROPERTIES = ("Id", "InvocationID", "ControlGroup", "ActiveState", "SubState", "MainPID", "CPUUsageNSec", "MemoryPeak",
              "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
              "Result", "ExecMainCode", "ExecMainStatus")
ARTIFACTS = ("stdout", "stderr", "diagnostics", "running_properties", "properties", "metadata", "cleanup")
REPOSITORY = Path(__file__).resolve().parents[2]
INVOCATION_RE = re.compile(r"[0-9a-f]{32}\Z")
METRICS = ("CPUUsageNSec", "MemoryPeak", "MainLifetimeUSec")


class EvidenceError(ValueError):
    pass


def unit_path(uid, unit):
    if type(uid) is not int or uid <= 0 or uid > 4294967295 or not isinstance(unit, str) or not UNIT_RE.fullmatch(unit):
        raise EvidenceError("invalid user or transient unit")
    return f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}.service"


def decimal(value, *, sentinel=False):
    if not isinstance(value, str) or not DECIMAL.fullmatch(value):
        raise EvidenceError("invalid decimal property")
    number = int(value)
    if number > MAX_U64:
        raise EvidenceError("decimal property overflow")
    if sentinel and number == MAX_U64:
        return None
    return number


def property_lines(raw, expected):
    """Only printable ASCII property lines separated by LF are accepted."""
    if not isinstance(raw, bytes) or len(raw) > 4096 or not raw.endswith(b"\n"):
        raise EvidenceError("invalid property bytes")
    if any((byte < 32 and byte != 10) or byte == 127 for byte in raw):
        raise EvidenceError("unsupported property control character")
    try:
        lines = raw.decode("ascii").split("\n")[:-1]
    except UnicodeError as exc:
        raise EvidenceError("non-ASCII properties") from exc
    props = {}
    for line in lines:
        if not line or "=" not in line:
            raise EvidenceError("malformed property line")
        key, value = line.split("=", 1)
        if key not in expected or key in props:
            raise EvidenceError("unknown or duplicate property")
        props[key] = value
    if set(props) != set(expected):
        raise EvidenceError("missing property")
    return props


def parse_running_properties(raw, uid, unit):
    props = property_lines(raw, RUNNING_PROPERTIES)
    if (props["Id"] != unit + ".service" or
            props["ControlGroup"] != unit_path(uid, unit) or
            not INVOCATION_RE.fullmatch(props["InvocationID"]) or
            props["InvocationID"] == "0" * 32 or
            props["ActiveState"] != "active" or props["SubState"] != "running" or
            decimal(props["MainPID"]) == 0):
        raise EvidenceError("invalid running invocation identity")
    return props


def parse_properties(raw, uid, unit, running):
    """Correlate retained final accounting with validated running identity."""
    if not isinstance(running, dict) or not isinstance(running.get("InvocationID"), str):
        raise EvidenceError("missing validated running identity")
    props = property_lines(raw, PROPERTIES)
    if (props["Id"] != unit + ".service" or
            props["InvocationID"] != running["InvocationID"] or
            props["ControlGroup"] not in ("", unit_path(uid, unit)) or
            decimal(props["MainPID"]) != 0):
        raise EvidenceError("inconsistent final invocation identity")
    for key in ("Result", "ExecMainCode", "ExecMainStatus"):
        if not props[key]:
            raise EvidenceError("missing execution outcome")
    if props["Result"] not in ("success", "exit-code", "signal", "core-dump",
                               "timeout", "watchdog", "resources", "protocol"):
        raise EvidenceError("unsupported result")
    expected_state = ("active", "exited") if props["Result"] == "success" else ("failed", "failed")
    if (props["ActiveState"], props["SubState"]) != expected_state:
        raise EvidenceError("inconsistent final unit state")
    code = decimal(props["ExecMainCode"])
    status = decimal(props["ExecMainStatus"])
    if code not in (1, 2, 3) or status > 255:
        raise EvidenceError("invalid execution code or status")
    result = props["Result"]
    if ((result == "success" and (code != 1 or status != 0)) or
            (result == "exit-code" and (code != 1 or status == 0)) or
            (result == "signal" and code != 2) or
            (result == "core-dump" and code != 3) or
            (code in (2, 3) and not 1 <= status <= 64)):
        raise EvidenceError("inconsistent final execution outcome")
    values = {}
    for key in ("CPUUsageNSec", "MemoryPeak", "ExecMainStartTimestampMonotonic",
                "ExecMainExitTimestampMonotonic"):
        raw_value = props[key]
        values[key] = None if raw_value in ("", "[not set]", "n/a") else decimal(raw_value, sentinel=True)
    for key in ("ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic"):
        if values[key] == 0:
            values[key] = None
    start = values["ExecMainStartTimestampMonotonic"]
    end = values["ExecMainExitTimestampMonotonic"]
    if start is not None and end is not None and end < start:
        raise EvidenceError("reversed main-process timestamps")
    values["MainLifetimeUSec"] = None if start is None or end is None else end - start
    values["Result"] = props["Result"]
    values["ExecMainCode"] = code
    values["ExecMainStatus"] = status
    values["ControlGroup"] = props["ControlGroup"]
    return values


def bounded_write(path, chunks, cap):
    """Write at most cap bytes; detect cap+1 without retaining an unbounded stream."""
    count = 0
    overflow = False
    with path.open("xb") as stream:
        os.chmod(path, 0o600)
        for chunk in chunks:
            if not isinstance(chunk, bytes):
                raise EvidenceError("adapter returned non-byte output")
            remaining = cap - count
            stream.write(chunk[:remaining])
            count += min(len(chunk), remaining)
            if len(chunk) > remaining:
                overflow = True
                break
    return {"bytes": count, "truncated": overflow}


def read_bounded_regular(path, cap, *, private):
    """Reject special/oversized files before reading; inspect at most cap+1 bytes."""
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or (private and before.st_mode & 0o077):
        raise EvidenceError("unsafe file type or permissions")
    if before.st_size > cap:
        raise EvidenceError("file exceeds size cap")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise EvidenceError("unable to open regular file") from exc
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or (private and opened.st_mode & 0o077)
                or opened.st_size > cap or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
            raise EvidenceError("file changed or is unsafe")
        data = bytearray()
        while len(data) <= cap:
            chunk = os.read(fd, min(4096, cap + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > cap or os.fstat(fd).st_size != len(data):
            raise EvidenceError("file changed or exceeds size cap")
        return bytes(data)
    finally:
        os.close(fd)


def strict_json(raw):
    def bounded_int(token):
        # A JSON integer may be signed; all modeled integer magnitudes fit uint64.
        if len(token.lstrip("-")) > 20:
            raise EvidenceError("JSON integer overflow")
        number = int(token)
        if abs(number) > MAX_U64:
            raise EvidenceError("JSON integer overflow")
        return number

    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise EvidenceError("duplicate JSON key")
            obj[key] = value
        return obj
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_int=bounded_int,
                          parse_float=lambda value: finite_float(value),
                          parse_constant=lambda _: (_ for _ in ()).throw(EvidenceError("nonfinite JSON")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError("invalid JSON") from exc


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise EvidenceError("nonfinite JSON")
    return result


def write_json(path, obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    with path.open("xb") as stream:
        os.chmod(path, 0o600)
        stream.write(raw)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def classify(values, overflow, interrupted, lost, cleanup_ok, identity_ok=True):
    if not cleanup_ok:
        return "cleanup_failure"
    if overflow:
        return "output_overflow"
    if not identity_ok:
        return "identity_unavailable"
    if interrupted:
        return "interrupted"
    if lost:
        return "lost_unit"
    if values is None:
        return "unavailable"
    if values["Result"] == "timeout":
        return "timeout"
    if values["ExecMainCode"] in (2, 3) or values["Result"] in ("signal", "core-dump"):
        return "signal"
    if values["Result"] != "success" or values["ExecMainStatus"] != 0:
        return "nonzero_exit"
    return "success"


def accounting(raw_running, raw_final, uid, unit, lost, interrupted, bounds):
    """Reconstruct correlated identity and accounting from bounded raw bytes."""
    if lost and interrupted:
        raise EvidenceError("contradictory lost and interrupted states")
    if (lost or interrupted) and raw_final:
        raise EvidenceError("final accounting contradicts unavailable unit")
    running = None
    values = None
    error = None
    if not bounds["running_properties"]["truncated"]:
        try:
            running = parse_running_properties(raw_running, uid, unit)
        except EvidenceError as exc:
            error = str(exc)
    else:
        error = "truncated running identity"
    if running is not None and not lost and not interrupted:
        if not bounds["properties"]["truncated"]:
            try:
                values = parse_properties(raw_final, uid, unit, running)
            except EvidenceError as exc:
                error = str(exc)
        else:
            error = "truncated final properties"
    return running, values, error


def summarize(runs):
    outcomes = {}
    for run in runs:
        outcomes[run["outcome"]] = outcomes.get(run["outcome"], 0) + 1
    metrics = {}
    for name, unit in (("CPUUsageNSec", "ns"), ("MemoryPeak", "bytes"),
                       ("MainLifetimeUSec", "us")):
        values = sorted(run["metrics"][name] for run in runs
                        if run["outcome"] == "success" and run["metrics"].get(name) is not None)
        middle = None
        if values:
            if len(values) % 2:
                middle = values[len(values) // 2]
            else:
                total = values[len(values) // 2 - 1] + values[len(values) // 2]
                middle = total // 2 if total % 2 == 0 else str(total // 2) + ".5"
        metrics[name] = {"unit": unit, "available": len(values),
                         "unavailable_or_failed": len(runs) - len(values),
                         "min": values[0] if values else None,
                         "median": middle,
                         "p95": values[(95 * len(values) + 99) // 100 - 1] if values else None,
                         "p99": values[(99 * len(values) + 99) // 100 - 1] if values else None,
                         "max": values[-1] if values else None}
    return {"total": len(runs), "outcomes": outcomes, "metrics": metrics}


class FixtureAdapter:
    """Only executable backend. Fixtures describe command results, never commands."""

    def __init__(self, fixture):
        if not isinstance(fixture, dict) or set(fixture) != {"schema", "uid", "unit", "stdout", "stderr", "diagnostics",
                            "running_properties", "properties", "lost_unit", "cleanup_ok", "interrupted"} or fixture["schema"] != "ntc03b4-fixture/v2":
            raise EvidenceError("invalid fixture manifest")
        unit_path(fixture["uid"], fixture["unit"])
        for key in ("stdout", "stderr", "diagnostics", "running_properties", "properties"):
            if not isinstance(fixture[key], str):
                raise EvidenceError("invalid fixture output")
            try:
                fixture[key].encode("utf-8")
            except UnicodeError as exc:
                raise EvidenceError("invalid Unicode fixture output") from exc
        for key in ("lost_unit", "cleanup_ok", "interrupted"):
            if type(fixture[key]) is not bool:
                raise EvidenceError("invalid fixture lifecycle state")
        if (fixture["lost_unit"] and fixture["interrupted"]) or ((fixture["lost_unit"] or fixture["interrupted"]) and fixture["properties"]):
            raise EvidenceError("contradictory fixture lifecycle")
        self.fixture = fixture

    def start(self, unit, emit):
        if unit != self.fixture["unit"]:
            raise EvidenceError("unit mismatch")
        for key in ("stdout", "stderr", "diagnostics"):
            emit(key, [self.fixture[key].encode("utf-8")])
        emit("running_properties", [self.fixture["running_properties"].encode("utf-8")])
        if self.fixture["interrupted"]:
            raise KeyboardInterrupt

    def final_properties(self, emit):
        if self.fixture["lost_unit"]:
            return False
        emit("properties", [self.fixture["properties"].encode("utf-8")])
        return True

    def stop(self, unit):
        if unit != self.fixture["unit"]:
            raise EvidenceError("cleanup target mismatch")
        return self.fixture["cleanup_ok"]


def supervise(adapter, output):
    """One mock run; final accounting precedes targeted cleanup even on failure."""
    fixture = adapter.fixture
    uid, unit = fixture["uid"], fixture["unit"]
    unit_path(uid, unit)
    output = Path(output)
    if output.resolve(strict=False).is_relative_to(REPOSITORY):
        raise EvidenceError("evidence output must be outside Git repository")
    output.mkdir(mode=0o700)
    mode = output.lstat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise EvidenceError("evidence directory is not private")
    bounds = {}
    interrupted = False
    lost = False
    cleanup_ok = False

    def emit(key, chunks):
        bounds[key] = bounded_write(output / key, chunks, CAPS[key])

    try:
        adapter.start(unit, emit)
        lost = not adapter.final_properties(emit)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        cleanup_ok = adapter.stop(unit)
        write_json(output / "cleanup", {"target": unit + ".service", "stop_succeeded": cleanup_ok,
                                        "unit_absent_after_stop": cleanup_ok})
    for key in CAPS:
        if key not in bounds:
            emit(key, [])
    raw_running = read_bounded_regular(output / "running_properties", CAPS["running_properties"], private=True)
    raw_final = read_bounded_regular(output / "properties", CAPS["properties"], private=True)
    running, values, error = accounting(raw_running, raw_final, uid, unit, lost, interrupted, bounds)
    outcome = classify(values, any(bounds[k]["truncated"] for k in bounds),
                       interrupted, lost, cleanup_ok, running is not None)
    metrics = {k: values[k] if values else None for k in METRICS}
    meta = {"schema": SCHEMA, "uid": uid, "unit": unit, "cgroup": unit_path(uid, unit),
            "backend": "fixture", "outcome": outcome, "metrics": metrics,
            "invocation_id": running["InvocationID"] if running else None,
            "running_identity_ok": running is not None,
            "final_control_group": values["ControlGroup"] if values else None,
            "result": values["Result"] if values else None,
            "exec_main_code": values["ExecMainCode"] if values else None,
            "exec_main_status": values["ExecMainStatus"] if values else None,
            "error": error, "lost_unit": lost, "interrupted": interrupted,
            "bounds": bounds}
    write_json(output / "metadata", meta)
    artifact_entries = {}
    for key in ARTIFACTS:
        raw = read_bounded_regular(output / key, EVIDENCE_CAPS[key], private=True)
        artifact_entries[key] = {"sha256": digest(raw), "bytes": len(raw)}
    manifest = {"schema": SCHEMA, "artifacts": artifact_entries}
    write_json(output / "manifest.json", manifest)
    validate_evidence(output)
    return meta


def validate_evidence(directory):
    directory = Path(directory)
    directory_mode = directory.lstat().st_mode
    if not stat.S_ISDIR(directory_mode) or directory_mode & 0o077:
        raise EvidenceError("evidence directory permissions")
    manifest = strict_json(read_bounded_regular(directory / "manifest.json", 8192, private=True))
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "artifacts"} or manifest["schema"] != SCHEMA or not isinstance(manifest["artifacts"], dict) or set(manifest["artifacts"]) != set(ARTIFACTS):
        raise EvidenceError("invalid evidence manifest")
    raw_artifacts = {}
    for key in ARTIFACTS:
        path = directory / key
        entry = manifest["artifacts"][key]
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "bytes"} or
                not isinstance(entry["sha256"], str) or not HEX.fullmatch(entry["sha256"]) or
                type(entry["bytes"]) is not int or not 0 <= entry["bytes"] <= EVIDENCE_CAPS[key]):
            raise EvidenceError("invalid artifact declaration")
        if path.lstat().st_size != entry["bytes"]:
            raise EvidenceError("artifact declared size mismatch")
        raw = read_bounded_regular(path, EVIDENCE_CAPS[key], private=True)
        if len(raw) != entry["bytes"] or digest(raw) != entry["sha256"]:
            raise EvidenceError("artifact integrity mismatch")
        raw_artifacts[key] = raw
    meta = strict_json(raw_artifacts["metadata"])
    cleanup = strict_json(raw_artifacts["cleanup"])
    expected_meta = {"schema", "uid", "unit", "cgroup", "backend", "outcome", "metrics",
                     "result", "exec_main_code", "exec_main_status", "error", "lost_unit",
                     "interrupted", "bounds", "invocation_id", "running_identity_ok",
                     "final_control_group"}
    if not isinstance(meta, dict) or set(meta) != expected_meta or meta.get("schema") != SCHEMA or meta.get("backend") != "fixture":
        raise EvidenceError("invalid execution metadata")
    uid, unit = meta.get("uid"), meta.get("unit")
    if meta.get("cgroup") != unit_path(uid, unit):
        raise EvidenceError("invalid metadata cgroup")
    if (not isinstance(cleanup, dict) or set(cleanup) != {"target", "stop_succeeded", "unit_absent_after_stop"} or
            type(cleanup["stop_succeeded"]) is not bool or type(cleanup["unit_absent_after_stop"]) is not bool or
            cleanup["unit_absent_after_stop"] != cleanup["stop_succeeded"] or cleanup["target"] != unit + ".service"):
        raise EvidenceError("invalid cleanup state")
    bounds = meta.get("bounds")
    if not isinstance(bounds, dict) or set(bounds) != set(CAPS):
        raise EvidenceError("invalid output bounds")
    for key in CAPS:
        bound = bounds[key]
        if (not isinstance(bound, dict) or set(bound) != {"bytes", "truncated"} or
                type(bound["bytes"]) is not int or type(bound["truncated"]) is not bool or
                bound["bytes"] != len(raw_artifacts[key]) or
                (bound["bytes"] != CAPS[key] if bound["truncated"] else bound["bytes"] > CAPS[key])):
            raise EvidenceError("invalid output bound record")
    if (type(meta.get("lost_unit")) is not bool or type(meta.get("interrupted")) is not bool or
            type(meta.get("running_identity_ok")) is not bool):
        raise EvidenceError("invalid lifecycle metadata")
    metrics = meta.get("metrics")
    if (not isinstance(metrics, dict) or set(metrics) != set(METRICS) or
            any(value is not None and (type(value) is not int or not 0 <= value <= MAX_U64)
                for value in metrics.values())):
        raise EvidenceError("invalid metric type")
    if (meta["result"] is not None and type(meta["result"]) is not str or
            meta["exec_main_code"] is not None and type(meta["exec_main_code"]) is not int or
            meta["exec_main_status"] is not None and type(meta["exec_main_status"]) is not int or
            meta["error"] is not None and type(meta["error"]) is not str or
            meta["invocation_id"] is not None and type(meta["invocation_id"]) is not str or
            meta["final_control_group"] is not None and type(meta["final_control_group"]) is not str):
        raise EvidenceError("invalid metadata field type")
    running, values, error = accounting(raw_artifacts["running_properties"], raw_artifacts["properties"],
                                        uid, unit, meta["lost_unit"], meta["interrupted"], bounds)
    outcome = classify(values, any(bounds[k]["truncated"] for k in bounds),
                       meta["interrupted"], meta["lost_unit"], cleanup["stop_succeeded"], running is not None)
    if (meta["outcome"] != outcome or meta["error"] != error or
            meta["running_identity_ok"] != (running is not None) or
            meta["invocation_id"] != (running["InvocationID"] if running else None) or
            meta["final_control_group"] != (values["ControlGroup"] if values else None) or
            metrics != {k: values[k] if values else None for k in METRICS} or
            meta["result"] != (values["Result"] if values else None) or
            meta["exec_main_code"] != (values["ExecMainCode"] if values else None) or
            meta["exec_main_status"] != (values["ExecMainStatus"] if values else None)):
        raise EvidenceError("execution metadata mismatch")
    return meta


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline fixture-only NTC-03B4 harness")
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validate", type=Path)
    args = parser.parse_args(argv)
    if args.validate:
        if args.fixture or args.output:
            parser.error("--validate is exclusive")
        print(json.dumps(validate_evidence(args.validate), sort_keys=True))
    else:
        if not args.fixture or not args.output:
            parser.error("--fixture and --output are required")
        fixture = strict_json(read_bounded_regular(args.fixture, 32768, private=False))
        meta = supervise(FixtureAdapter(fixture), args.output)
        print(json.dumps({"outcome": meta["outcome"], "summary": summarize([meta])}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (EvidenceError, OSError) as exc:
        print(f"NTC-03B4 offline error: {exc}", file=sys.stderr)
        sys.exit(2)
