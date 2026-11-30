"""Strict bounded JSON and scalar rules shared by the offline domain models."""

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from .errors import ContractError

MAX_DOCUMENT_BYTES = 65_536
MAX_JSON_DEPTH = 16
MAX_JSON_ARRAY = 100
MAX_JSON_STRING_BYTES = 2048
MAX_NUMERIC_LITERAL = 128

_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,6}))?(Z|[+-]\d{2}:?\d{2})$", re.ASCII
)
_PORT = re.compile(r"^(?:0|[1-9][0-9]{0,4})$", re.ASCII)
_CANONICAL_TIME = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$", re.ASCII
)


def validate_text(value: object, limit: int, *, max_chars: int | None = None,
                  ascii_only: bool = False) -> str:
    if (type(value) is not str or not value or len(value) > limit or
            (max_chars is not None and len(value) > max_chars) or
            value != value.strip()):
        raise ContractError("invalid_required_field")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeError as exc:
        raise ContractError("invalid_required_field") from None
    if len(encoded) > limit or (max_chars is not None and len(value) > max_chars):
        raise ContractError("invalid_required_field")
    if ascii_only and not value.isascii():
        raise ContractError("invalid_required_field")
    if any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
        raise ContractError("invalid_required_field")
    return value


def _parse_int(token: str) -> int:
    if len(token) > MAX_NUMERIC_LITERAL:
        raise ContractError("invalid_json_number")
    try:
        return int(token)
    except ValueError:
        raise ContractError("invalid_json_number") from None


def _parse_float(token: str) -> Decimal:
    if len(token) > MAX_NUMERIC_LITERAL:
        raise ContractError("invalid_json_number")
    try:
        value = Decimal(token)
    except Exception:
        raise ContractError("invalid_json_number") from None
    if not value.is_finite():
        raise ContractError("invalid_json_number")
    return value


def _reject_constant(_token: str):
    raise ContractError("invalid_json_number")


def _object_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("invalid_json_structure")
        result[key] = value
    return result


def _check_structure(value: object, depth: int = 0) -> None:
    if isinstance(value, dict):
        if depth + 1 > MAX_JSON_DEPTH:
            raise ContractError("invalid_json_structure")
        for key, child in value.items():
            _check_string(key)
            _check_structure(child, depth + 1)
    elif isinstance(value, list):
        if depth + 1 > MAX_JSON_DEPTH or len(value) > MAX_JSON_ARRAY:
            raise ContractError("invalid_json_structure")
        for child in value:
            _check_structure(child, depth + 1)
    elif isinstance(value, str):
        _check_string(value)


def _check_string(value: str) -> None:
    try:
        length = len(value.encode("utf-8", "strict"))
    except UnicodeError:
        raise ContractError("invalid_json_string") from None
    if length > MAX_JSON_STRING_BYTES:
        raise ContractError("invalid_json_string")


def parse_bounded_json(raw: bytes) -> dict:
    """Count bytes first, then parse and reject dangerous JSON structures."""
    if type(raw) is not bytes:
        raise ContractError("invalid_json")
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ContractError("oversized_document")
    try:
        decoded = raw.decode("utf-8", "strict")
        value = json.loads(
            decoded, object_pairs_hook=_object_pairs, parse_int=_parse_int,
            parse_float=_parse_float, parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ContractError("invalid_json") from None
    _check_structure(value)
    if type(value) is not dict:
        raise ContractError("invalid_json_structure")
    return value


def parse_timestamp(value: object) -> datetime:
    if type(value) is not str or len(value) > 40 or not value.isascii():
        raise ContractError("invalid_timestamp")
    match = _TIME.fullmatch(value)
    if match is None:
        raise ContractError("invalid_timestamp")
    year, month, day, hour, minute, second = map(int, match.group(1, 2, 3, 4, 5, 6))
    fraction = (match.group(7) or "").ljust(6, "0")
    offset = match.group(8)
    if offset == "Z":
        tz = timezone.utc
    else:
        sign = 1 if offset[0] == "+" else -1
        digits = offset[1:].replace(":", "")
        offset_hour, offset_minute = int(digits[:2]), int(digits[2:])
        if (offset_hour > 14 or offset_minute > 59 or
                (offset_hour == 14 and offset_minute != 0) or
                (sign < 0 and offset_hour == offset_minute == 0)):
            raise ContractError("invalid_timestamp")
        tz = timezone(sign * timedelta(hours=offset_hour, minutes=offset_minute))
    try:
        parsed = datetime(year, month, day, hour, minute, second,
                          int(fraction or "0"), tzinfo=tz)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ContractError("invalid_timestamp") from None


def format_timestamp(value: datetime) -> str:
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
        raise ContractError("invalid_timestamp")
    try:
        utc = value.astimezone(timezone.utc)
        return (f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T"
                f"{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}."
                f"{utc.microsecond:06d}Z")
    except (ValueError, OverflowError):
        raise ContractError("invalid_timestamp") from None


def canonical_timestamp(value: object) -> datetime:
    if type(value) is not str or _CANONICAL_TIME.fullmatch(value) is None:
        raise ContractError("invalid_timestamp")
    parsed = parse_timestamp(value)
    if format_timestamp(parsed) != value:
        raise ContractError("invalid_timestamp")
    return parsed


def source_ip(value: object) -> str:
    if type(value) is not str or not value.isascii() or len(value) > 45 or "%" in value:
        raise ContractError("invalid_required_field")
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            mapped = int(address.ipv4_mapped)
            return f"::ffff:{mapped >> 16:x}:{mapped & 0xffff:x}"
        return str(address)
    except ValueError:
        raise ContractError("invalid_required_field") from None


def canonical_ip(value: object) -> str:
    canonical = source_ip(value)
    if value != canonical:
        raise ContractError("invalid_required_field")
    return canonical


def source_port(value: object) -> int:
    if type(value) is int:
        port = value
    elif type(value) is str and _PORT.fullmatch(value) is not None:
        port = int(value)
    else:
        raise ContractError("invalid_required_field")
    if port < 0 or port > 65535:
        raise ContractError("invalid_required_field")
    return port


def canonical_port(value: object) -> int:
    if type(value) is not int:
        raise ContractError("invalid_required_field")
    return source_port(value)


def source_protocol(value: object) -> str:
    if (type(value) is not str or len(value) > 4 or not value.isascii() or
            value.lower() not in {"tcp", "udp", "icmp"}):
        raise ContractError("invalid_required_field")
    return value.lower()


def canonical_protocol(value: object) -> str:
    result = source_protocol(value)
    if result != value:
        raise ContractError("invalid_required_field")
    return result


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError):
        raise ContractError("invalid_canonical_envelope") from None
