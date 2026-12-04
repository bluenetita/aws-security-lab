"""F-02 route and isolated preview integration checks."""

import subprocess
import sys

from fastapi.testclient import TestClient

from app.main import app


def test_imported_workspace_is_served_with_existing_private_headers():
    with TestClient(app) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert 'id="imported-alerts"' in page.text
        assert 'id="imported-detail"' in page.text
        assert 'id="zeek-connections"' in page.text
        assert client.get("/static/imported-alerts.js").status_code == 200
        assert client.get("/static/blueguard-ui.css").status_code == 200
        assert client.get("/api/v1/imported-alert-sources/current/state").json() == {
            "detail": "source_unconfigured"
        }
        mode = client.get("/api/v1/offline-preview")
        assert mode.json() == {
            "schema_version": 1, "mode": "normal"
        }
        assert mode.headers["Cache-Control"] == "no-store"
        assert "connect-src 'self'" in mode.headers["Content-Security-Policy"]
        assert "script-src 'self'" in page.headers["Content-Security-Policy"]
        assert page.headers["X-Frame-Options"] == "DENY"


def test_explicit_preview_serves_bounded_fixture_through_m4_contract():
    # Import the preview module in a child process: its app override must not
    # affect any test or the normal runtime in this process.
    script = r'''
import asyncio
import httpx
from app.offline_preview import app

async def check():
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 12345))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        mode = await client.get("/api/v1/offline-preview")
        assert mode.status_code == 200 and mode.json() == {"schema_version": 1, "mode": "offline_fixture"}
        state = (await client.get("/api/v1/imported-alert-sources/current/state")).json()
        assert state["acquisition_outcome"] == "success_nonempty"
        assert state["publication_freshness"] == "current"
        assert state["source_health"] == "unknown"
        first = (await client.get("/api/v1/imported-alerts?limit=5")).json()
        assert len(first["items"]) == 5 and first["next_page_token"]
        assert all(item["provenance"] == "imported" for item in first["items"])
        second = (await client.get("/api/v1/imported-alerts", params={"limit": "5", "page_token": first["next_page_token"]})).json()
        assert len(second["items"]) == 4 and second["next_page_token"] is None
        assert {item["canonical_event_id"] for item in first["items"]}.isdisjoint({item["canonical_event_id"] for item in second["items"]})
        alert = (await client.get("/api/v1/imported-alerts/" + first["items"][0]["canonical_event_id"])).json()
        assert alert == first["items"][0] and "raw" not in alert
        filtered = (await client.get("/api/v1/imported-alerts?severity=critical")).json()
        assert len(filtered["items"]) == 2
    remote = httpx.ASGITransport(app=app, client=("192.0.2.1", 12345))
    async with httpx.AsyncClient(transport=remote, base_url="http://127.0.0.1") as client:
        assert (await client.get("/api/v1/imported-alerts")).status_code == 403

asyncio.run(check())
'''
    result = subprocess.run(
        [sys.executable, "-B", "-c", script], capture_output=True,
        text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr
