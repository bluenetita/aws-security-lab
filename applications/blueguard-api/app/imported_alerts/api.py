"""Private, read-only imported-alert API over one immutable state per request."""

import base64
import binascii
import hashlib
import re
from datetime import timedelta
from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, HTTPException, Request

from .errors import ContractError
from .generation import Generation, _generation_id
from .models import IDENTITY_PATTERN, _instance
from .provider import get_evaluation_time, get_imported_state
from .state import ReferenceState
from .wire import (
    canonical_json, canonical_timestamp, format_timestamp, parse_bounded_json,
    parse_timestamp, validate_text,
)

router = APIRouter(tags=["imported-alerts"])

_QUERY_KEYS = frozenset({
    "source_instance_id", "severity", "rule_id", "from_utc", "to_utc",
    "limit", "page_token",
})
_SEVERITIES = frozenset({"unknown", "low", "medium", "high", "critical"})
_LIMIT = re.compile(r"^(?:[1-9][0-9]?|100)$", re.ASCII)
_TOKEN = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_HEX = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$", re.ASCII)
_TOKEN_KEYS = frozenset({
    "v", "generation_id", "content_digest", "filter_sha256", "limit",
    "last_event_at_utc", "last_canonical_event_id",
})
_MAX_TOKEN_CHARS = 1024
_MAX_TOKEN_BYTES = 768
_MAX_QUERY_BYTES = 8192
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)


def _fail(status: int, code: str):
    raise HTTPException(status_code=status, detail=code)


def _state_or_503(state: ReferenceState | None) -> ReferenceState:
    if state is None:
        _fail(503, "source_unconfigured")
    if type(state) is not ReferenceState:
        _fail(503, "invalid_generation")
    return state


def _readable(state: ReferenceState, evaluated_at) -> Generation:
    publication = state.source_state_at(format_timestamp(evaluated_at))
    if publication["publication_freshness"] == "unavailable":
        _fail(503, publication["publication_reason"])
    return state.generation


def _decode_query_string(raw: bytes) -> list[tuple[str, str]]:
    if type(raw) is not bytes or len(raw) > _MAX_QUERY_BYTES:
        _fail(422, "invalid_query")
    try:
        query = raw.decode("ascii", "strict")
        if _BAD_PERCENT.search(query):
            _fail(422, "invalid_query")
        return parse_qsl(query, keep_blank_values=True, strict_parsing=True,
                         encoding="utf-8", errors="strict",
                         max_num_fields=len(_QUERY_KEYS), separator="&")
    except (UnicodeError, ValueError):
        _fail(422, "invalid_query")


def _query_values(request: Request) -> dict[str, str]:
    values = {}
    for key, value in _decode_query_string(request.scope.get("query_string", b"")):
        if key not in _QUERY_KEYS or key in values:
            _fail(422, "invalid_query")
        if len(value) > _MAX_TOKEN_CHARS:
            _fail(422, "invalid_page_token" if key == "page_token" else "invalid_query")
        values[key] = value
    return values


def _reject_query(request: Request) -> None:
    if request.scope.get("query_string", b""):
        _fail(422, "invalid_query")


def _filters(values: dict[str, str], generation: Generation) -> tuple[dict, int]:
    source = values.get("source_instance_id", generation.scope.source_instance_id)
    try:
        _instance(source)
        if source != generation.scope.source_instance_id:
            _fail(422, "invalid_query")
        severity = values.get("severity")
        if severity is not None and severity not in _SEVERITIES:
            _fail(422, "invalid_query")
        rule_id = values.get("rule_id")
        if rule_id is not None:
            validate_text(rule_id, 80)
        from_input = values.get("from_utc")
        to_input = values.get("to_utc")
        if (from_input is None) != (to_input is None):
            _fail(422, "invalid_query")
        if from_input is None:
            end = canonical_timestamp(generation.published_at_utc)
            try:
                start = end - timedelta(seconds=86_400)
            except OverflowError:
                _fail(503, "invalid_generation")
        else:
            start, end = parse_timestamp(from_input), parse_timestamp(to_input)
            if start >= end or end - start > timedelta(seconds=86_400):
                _fail(422, "invalid_query")
        raw_limit = values.get("limit", "20")
        if _LIMIT.fullmatch(raw_limit) is None:
            _fail(422, "invalid_query")
        limit = int(raw_limit)
    except ContractError:
        _fail(422, "invalid_query")
    return {
        "source_instance_id": source,
        "severity": severity,
        "rule_id": rule_id,
        "from_utc": format_timestamp(start),
        "to_utc": format_timestamp(end),
    }, limit


def _filter_digest(filters: dict) -> str:
    return hashlib.sha256(canonical_json(filters)).hexdigest()


def _decode_token(raw: str) -> dict:
    if (type(raw) is not str or not 1 <= len(raw) <= _MAX_TOKEN_CHARS or
            _TOKEN.fullmatch(raw) is None or len(raw) % 4 == 1):
        _fail(422, "invalid_page_token")
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if (len(decoded) > _MAX_TOKEN_BYTES or
                base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != raw):
            _fail(422, "invalid_page_token")
        value = parse_bounded_json(decoded)
        if set(value) != _TOKEN_KEYS or canonical_json(value) != decoded:
            _fail(422, "invalid_page_token")
        if (type(value["v"]) is not int or value["v"] != 1 or
                type(value["limit"]) is not int or not 1 <= value["limit"] <= 100 or
                type(value["content_digest"]) is not str or
                _DIGEST.fullmatch(value["content_digest"]) is None or
                type(value["filter_sha256"]) is not str or
                _HEX.fullmatch(value["filter_sha256"]) is None or
                type(value["last_canonical_event_id"]) is not str or
                IDENTITY_PATTERN.fullmatch(value["last_canonical_event_id"]) is None):
            _fail(422, "invalid_page_token")
        _generation_id(value["generation_id"])
        canonical_timestamp(value["last_event_at_utc"])
    except (ContractError, ValueError, UnicodeError, binascii.Error):
        _fail(422, "invalid_page_token")
    return value


def _encode_token(generation: Generation, filters: dict, limit: int, last) -> str:
    body = {
        "v": 1,
        "generation_id": generation.generation_id,
        "content_digest": generation.content_digest,
        "filter_sha256": _filter_digest(filters),
        "limit": limit,
        "last_event_at_utc": last.event_at_utc,
        "last_canonical_event_id": last.canonical_event_id,
    }
    encoded = canonical_json(body)
    if len(encoded) > _MAX_TOKEN_BYTES:
        _fail(503, "invalid_generation")
    token = base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")
    if len(token) > _MAX_TOKEN_CHARS:
        _fail(503, "invalid_generation")
    return token


def _eligible(generation: Generation, filters: dict):
    return [alert for alert in generation.alerts
            if (filters["severity"] is None or alert.normalized_severity == filters["severity"])
            and (filters["rule_id"] is None or alert.rule_id == filters["rule_id"])
            and filters["from_utc"] <= alert.event_at_utc < filters["to_utc"]]


@router.get("/api/v1/imported-alerts")
def list_imported_alerts(request: Request,
                         state: ReferenceState | None = Depends(get_imported_state),
                         evaluated_at=Depends(get_evaluation_time)):
    generation = _readable(_state_or_503(state), evaluated_at)
    values = _query_values(request)
    token = _decode_token(values["page_token"]) if "page_token" in values else None
    if token is not None and (token["generation_id"] != generation.generation_id or
                              token["content_digest"] != generation.content_digest):
        _fail(409, "stale_generation")
    filters, limit = _filters(values, generation)
    eligible = _eligible(generation, filters)
    start = 0
    if token is not None:
        if token["limit"] != limit or token["filter_sha256"] != _filter_digest(filters):
            _fail(422, "invalid_page_token")
        boundary = (token["last_event_at_utc"], token["last_canonical_event_id"])
        for index, alert in enumerate(eligible):
            if (alert.event_at_utc, alert.canonical_event_id) == boundary:
                start = index + 1
                break
        else:
            _fail(422, "invalid_page_token")
    page = eligible[start:start + limit]
    next_token = (_encode_token(generation, filters, limit, page[-1])
                  if page and start + limit < len(eligible) else None)
    return {
        "schema_version": 1,
        "generation_id": generation.generation_id,
        "content_digest": generation.content_digest,
        "published_at_utc": generation.published_at_utc,
        "filters": filters,
        "items": [alert.to_dict() for alert in page],
        "next_page_token": next_token,
    }


@router.get("/api/v1/imported-alerts/{canonical_event_id}")
def get_imported_alert(canonical_event_id: str,
                       request: Request,
                       state: ReferenceState | None = Depends(get_imported_state),
                       evaluated_at=Depends(get_evaluation_time)):
    generation = _readable(_state_or_503(state), evaluated_at)
    _reject_query(request)
    if IDENTITY_PATTERN.fullmatch(canonical_event_id) is None:
        _fail(422, "invalid_canonical_event_id")
    for alert in generation.alerts:
        if alert.canonical_event_id == canonical_event_id:
            return alert.to_dict()
    _fail(404, "alert_not_found")


@router.get("/api/v1/imported-alert-sources/current/state")
def imported_source_state(request: Request,
                          state: ReferenceState | None = Depends(get_imported_state),
                          evaluated_at=Depends(get_evaluation_time)):
    configured = _state_or_503(state)
    _reject_query(request)
    return configured.source_state_at(format_timestamp(evaluated_at))
