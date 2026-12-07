"""Pure, offline NTC-01 counter comparison; no endpoint or HTTP integration."""

import json
import re
from datetime import datetime, timezone


SCHEMA = "ntc-02/v1"
COUNTERS = (
    "rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
    "rx_dropped", "tx_dropped", "rx_errors", "tx_errors",
)
UINT64_MAX = 18446744073709551615
MAX_JSON_BYTES = 16384
MAX_GAP_SECONDS = 3600
_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_BOOT = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
_INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
_OPERSTATES = {"up", "down", "unknown", "dormant", "lowerlayerdown", "notpresent", "testing"}
_OBS_STATES = {"ok", "missing", "invalid", "failed"}
_IDENTITY_REASONS = {"missing", "invalid", "failed", "changed"}


class InvalidSample(ValueError):
    """The observation does not have the NTC-01/v1 sample structure."""


def load_sample(raw):
    """Parse bounded JSON without duplicate keys; retain uint64 as strings."""
    if not isinstance(raw, bytes) or len(raw) > MAX_JSON_BYTES:
        raise InvalidSample("invalid_sample")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InvalidSample("invalid_sample")
            result[key] = value
        return result

    def reject_number(_value):
        raise InvalidSample("invalid_sample")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_int=reject_number, parse_float=reject_number,
                          parse_constant=reject_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InvalidSample("invalid_sample") from exc


def _uint64(value):
    if not isinstance(value, str) or not _DECIMAL.fullmatch(value):
        return None
    number = int(value)
    return number if number <= UINT64_MAX else None


def _timestamp(value):
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        raise InvalidSample("invalid_sample")
    try:
        instant = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise InvalidSample("invalid_sample") from exc
    if instant.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise InvalidSample("invalid_sample")
    return instant


def _counter(entry):
    if not isinstance(entry, dict) or set(entry) != {"state", "value"}:
        return "invalid", None
    state, value = entry["state"], entry["value"]
    if state == "ok":
        number = _uint64(value)
        return ("ok", number) if number is not None else ("invalid", None)
    if isinstance(state, str) and state in _OBS_STATES - {"ok"} and value is None:
        return state, None
    return "invalid", None


def _validate(sample):
    if not isinstance(sample, dict) or set(sample) != {
        "schema_version", "status", "endpoint_id", "boot_id",
        "started_at", "finished_at", "interfaces",
    } or sample["schema_version"] != "ntc-01/v1":
        raise InvalidSample("invalid_sample")
    endpoint = sample["endpoint_id"]
    if (not isinstance(endpoint, str) or not 1 <= len(endpoint) <= 64
            or any(not 32 <= ord(char) <= 126 for char in endpoint)):
        raise InvalidSample("invalid_sample")
    if not isinstance(sample["boot_id"], str) or not _BOOT.fullmatch(sample["boot_id"]):
        raise InvalidSample("invalid_sample")
    started, finished = _timestamp(sample["started_at"]), _timestamp(sample["finished_at"])
    records = sample["interfaces"]
    if not isinstance(records, list) or not 1 <= len(records) <= 4:
        raise InvalidSample("invalid_sample")
    interfaces = {}
    indices = {}
    collisions = set()
    partial = False
    for record in records:
        if not isinstance(record, dict) or set(record) != {
            "interface", "identity", "operstate", "operstate_state", "counters",
        }:
            raise InvalidSample("invalid_sample")
        name, identity = record["interface"], record["identity"]
        if (not isinstance(name, str) or not _INTERFACE.fullmatch(name)
                or name in {".", ".."} or name in interfaces
                or not isinstance(identity, dict)
                or set(identity) != {"state", "reason", "ifindex", "iflink"}):
            raise InvalidSample("invalid_sample")
        if identity["state"] == "stable":
            if (identity["reason"] is not None or _uint64(identity["ifindex"]) is None
                    or _uint64(identity["iflink"]) is None):
                raise InvalidSample("invalid_sample")
        elif identity["state"] == "ambiguous":
            if (identity["reason"] not in _IDENTITY_REASONS
                    or identity["ifindex"] is not None or identity["iflink"] is not None):
                raise InvalidSample("invalid_sample")
            partial = True
        else:
            raise InvalidSample("invalid_sample")
        state, oper = record["operstate_state"], record["operstate"]
        if (state == "ok" and oper not in _OPERSTATES) or (state in _OBS_STATES - {"ok"} and oper is not None) or state not in _OBS_STATES:
            raise InvalidSample("invalid_sample")
        partial |= state != "ok"
        values = record["counters"]
        if not isinstance(values, dict) or set(values) != set(COUNTERS):
            raise InvalidSample("invalid_sample")
        parsed = {field: _counter(values[field]) for field in COUNTERS}
        partial |= any(value[0] != "ok" for value in parsed.values())
        interfaces[name] = (identity, parsed)
        if identity["state"] == "stable":
            other_name = indices.get(identity["ifindex"])
            if other_name is not None:
                collisions.update((other_name, name))
            else:
                indices[identity["ifindex"]] = name
    if sample["status"] != ("partial" if partial else "ok"):
        raise InvalidSample("invalid_sample")
    return started, finished, interfaces, collisions


def _result(state, reason=None, delta=None):
    return {"state": state, "reason": reason, "delta": delta,
            "average_rate": None,
            "rate_reason": "unreliable_time_basis" if state == "qualified_delta" else None}


def evaluate(previous, current):
    """Compare two complete NTC-01 samples; never assert proven continuity."""
    counts = {"qualified_delta": 0, "unknown": 0, "unavailable": 0}
    result = {"schema_version": SCHEMA, "status": "unknown",
              "pair_eligibility": "ineligible", "reason": None,
              "delta_counts": counts, "observation_interval": None, "interfaces": []}
    try:
        now_start, now_end, current_interfaces, current_collisions = _validate(current)
        old = _validate(previous) if previous is not None else None
    except (InvalidSample, TypeError):
        result.update(status="unavailable", pair_eligibility="unavailable",
                      reason="invalid_sample")
        return result
    global_reason = None
    if old is None:
        global_reason = "first_observation"
    else:
        old_start, old_end, old_interfaces, old_collisions = old
        if previous["endpoint_id"] != current["endpoint_id"]:
            global_reason = "endpoint_changed"
        elif previous["boot_id"] != current["boot_id"]:
            global_reason = "boot_changed"
        elif old_end < old_start or now_end < now_start:
            global_reason = "clock_discontinuity"
        elif old_start == now_start and old_end == now_end:
            global_reason = "duplicate_sample" if previous == current else "conflicting_observation"
        elif now_start < old_start or now_end < old_end:
            global_reason = "out_of_order"
        elif now_start < old_end:
            global_reason = "overlapping_windows"
        elif now_end == old_end:
            global_reason = "identical_timestamp"
        elif (now_start - old_end).total_seconds() > MAX_GAP_SECONDS:
            global_reason = "interval_too_long"
        result["observation_interval"] = {
            "previous": {"started_at": previous["started_at"], "finished_at": previous["finished_at"]},
            "current": {"started_at": current["started_at"], "finished_at": current["finished_at"]},
        }
    if old is None and now_end < now_start:
        global_reason = "clock_discontinuity"
    if (global_reason is None or global_reason == "first_observation") and (
        (now_end - now_start).total_seconds() > MAX_GAP_SECONDS
        or (old is not None and (old_end - old_start).total_seconds() > MAX_GAP_SECONDS)
    ):
        global_reason = "interval_too_long"
    result["reason"] = global_reason
    if global_reason is None:
        result["pair_eligibility"] = "eligible"
    for name in sorted(current_interfaces.keys() | (old_interfaces.keys() if old else set())):
        new = current_interfaces.get(name)
        prior = old_interfaces.get(name) if old else None
        identity_consistency = "unknown"
        reason = global_reason
        if reason is None:
            if name in current_collisions or name in old_collisions:
                reason = "interface_identity_ambiguous"
            elif new is None or prior is None:
                reason = "interface_missing"
            elif new[0]["state"] != "stable" or prior[0]["state"] != "stable":
                reason = "interface_identity_ambiguous"
            elif (new[0]["ifindex"], new[0]["iflink"]) != (prior[0]["ifindex"], prior[0]["iflink"]):
                identity_consistency, reason = "mismatch", "interface_identity_changed"
            else:
                identity_consistency = "observed_match"
        counters = {}
        for field in COUNTERS:
            if reason is not None:
                counters[field] = _result("unknown", reason)
                counts["unknown"] += 1
                continue
            before_state, before = prior[1][field]
            after_state, after = new[1][field]
            bad = next((state for state in (before_state, after_state) if state != "ok"), None)
            if bad is not None:
                counters[field] = _result("unavailable", "counter_" + bad)
            elif after < before:
                counters[field] = _result("unknown", "counter_decreased")
            else:
                counters[field] = _result("qualified_delta", delta=str(after - before))
            counts[counters[field]["state"]] += 1
        result["interfaces"].append({"interface": name, "identity_consistency": identity_consistency,
                                     "continuity": "unknown", "reason": reason, "counters": counters})
    if global_reason is None:
        if counts["qualified_delta"] == sum(counts.values()):
            result["status"] = "complete"
        elif counts["qualified_delta"] > 0:
            result["status"] = "partial"
        elif counts["unknown"] > 0:
            result["status"] = "unknown"
        else:
            result["status"] = "unavailable"
    return result


def dumps(result):
    """Stable JSON serialization with decimal-string deltas."""
    return json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
