"""Explicit loopback-only imported-alert fixture preview; never used by the normal app."""

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from .imported_alerts import (
    AcquiredDocument, QueryScope, ReferenceState, TrustedAcquisitionContext,
    TrustedCompletenessEvidence, process_attempt,
)
from .imported_alerts.provider import get_imported_state
from .imported_alerts.wire import format_timestamp
from .main import app, get_ui_mode

_SCOPE = QueryScope("wazuh_indexer", "blueguard-offline-fixture", "offline-fixture-preview")
_SAMPLES = (
    ("Suspicious command execution sample", "BG-1007", 15, "WS-DEV-014"),
    ("Multiple failed logon attempts sample", "BG-1019", 11, "WS-DEV-020"),
    ("Outbound connection sample", "BG-1042", 10, "FW-LAB-01"),
    ("Potential lateral movement sample", "BG-1076", 7, "WS-DEV-028"),
    ("Malware signature match sample", "BG-1055", 16, "IDS-LAB-01"),
    ("Suspicious process chain sample", "BG-1088", 12, "WS-DEV-030"),
    ("Possible data transfer sample", "BG-1094", 8, "FW-LAB-02"),
    ("Unusual service installation sample", "BG-1102", 4, "WS-DEV-025"),
    ("Periodic outbound behavior sample", "BG-1110", 6, "IDS-LAB-02"),
)


def _fixture_state() -> ReferenceState:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    now_wire = format_timestamp(now)
    documents = []
    for index, (summary, rule, level, agent) in enumerate(_SAMPLES):
        event_at = format_timestamp(now - timedelta(minutes=3 + index * 7))
        raw = json.dumps({
            "timestamp": event_at,
            "rule": {"id": rule, "level": level, "description": summary},
            "agent": {"id": agent},
        }, separators=(",", ":")).encode("utf-8")
        context = TrustedAcquisitionContext(
            _SCOPE.source_type, _SCOPE.source_instance_id,
            f"offline-sample-{index + 1}", now, "imported",
        )
        documents.append(AcquiredDocument(raw, context))
    evidence = TrustedCompletenessEvidence(
        _SCOPE, format_timestamp(now - timedelta(hours=1)), now_wire,
        1, True, True, True, False,
    )
    state = process_attempt(
        ReferenceState(_SCOPE), [documents], evidence,
        attempted_at_utc=now_wire, published_at_utc=now_wire,
        generation_id=str(uuid.uuid4()),
    )
    if state.generation is None:
        raise RuntimeError("Offline fixture publication failed")
    return state


_STATE = _fixture_state()
app.dependency_overrides[get_imported_state] = lambda: _STATE
app.dependency_overrides[get_ui_mode] = lambda: "offline_fixture"


@app.middleware("http")
async def loopback_preview_only(request: Request, call_next):
    host = request.headers.get("host", "").split(":", 1)[0].lower()
    client = request.client.host if request.client else ""
    if host not in {"127.0.0.1", "localhost", "[::1]"} or client not in {"127.0.0.1", "::1"}:
        return JSONResponse({"detail": "loopback_only"}, status_code=403)
    return await call_next(request)
