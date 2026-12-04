# BlueGuard API v0.5.0-rc4 — consolidated source baseline

This directory contains the recovered **v0.5.0-rc4** FastAPI application and regression suite. The version is declared in `app/main.py`.

## Contents

- `app/main.py`: REST endpoints and entrypoint.
- `app/schemas.py`, `app/store.py`: Pydantic models and synthetic-alert loader.
- `app/zeek.py`, `app/zeek_api.py`: Zeek snapshot models and API.
- `app/static/`: HTML/CSS/JavaScript dashboard, imported-alert workspace and Zeek connection view.
- `app/telemetry_health.py`: snapshot health assessment.
- `app/publisher_health.py`: publisher heartbeat assessment.
- `app/ingestion_health.py`: ingestion health assessment.
- `app/telemetry_quality.py`: Telemetry Quality Gate.
- `app/imported_alerts/`: offline canonical alert contract, logical generation/source state and read-only API.
- `demo/alerts.json`: synthetic alert examples.
- `Dockerfile`, `Dockerfile.test`, dependency manifests: runtime and QA build definitions.
- `tests/`: recovered regression suite, including backend and UI tests.
- `k8s/`: v0.5.0-rc4 Kustomize lab baseline and historical v0.2.0 manifest.

## Local testing (repository baseline only)

From this directory with Python 3.12 or later, use a separate environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The original rc4 release passed 54 tests on AWS. Separately, the project owner reports that BlueGuard CI run #3 validated the consolidated application baseline at `caa8ce1`: 54 tests passed with one `StarletteDeprecationWarning` concerning `httpx` and `TestClient`; the QA and application container builds and Kustomize checks succeeded. This CI result does not validate subsequent documentation changes or fresh end-to-end AWS behavior. Running the API requires an appropriate approved Zeek snapshot or fixture as configured by `BLUEGUARD_ZEEK_FILE`; a missing snapshot can make readiness fail. For an authorized lab-only preview, run `uvicorn app.main:app --host 127.0.0.1 --port 8080`. No public exposure: the application lacks end-user authentication and authorization.

At committed M4 implementation `4da1fef`, the application also registers
`GET /api/v1/imported-alerts`, `GET /api/v1/imported-alerts/{canonical_event_id}`
and `GET /api/v1/imported-alert-sources/current/state`. They are read-only and
return `503 source_unconfigured` by default; tests inject synthetic immutable
publications through dependency overrides. The legacy rc4 routes and seven
synthetic dashboard alerts retain their meanings. There is no live Wazuh
client, filesystem publisher, imported-alert UI or crash recovery. Owner-provided
BlueGuard CI #9 logs for `4da1fef` report 141 application tests and 87 subtests,
one existing warning, successful QA/application builds and Kustomize checks.
Documentation closeout was committed at `174e345`, and the owner formally
closed M4 on 30 November 2026. This does not authorize live integration. See the
[imported-alert contract](../../docs/product/IMPORTED_ALERT_CONTRACT.md) and
[project state](../../docs/PROJECT_STATE.md).

**Do not apply the historical manifests to replace the deployed rc4 environment.** See [source inventory](../../docs/source-availability.md) and [rc4 quality policy](../../docs/telemetry-quality.md).

The 2 December 2026 M5.1 documentation direction prioritizes an independent
Source Connector for one named Wazuh Manager, forward only from an explicit
activation boundary. It does not change this application's M4 offline
`wazuh_indexer` contract, canonical identity algorithm, routes or tests. A
future connector must prove physical-record identity and continuity, durably
commit before acknowledging delivery, and publish a separate read revision.
No live source is configured. See [decisions](../../docs/decisions.md) and
[project state](../../docs/PROJECT_STATE.md).

## F-02 local UI preview

The imported-alert workspace is the default view. It reads the existing M4
source-state, list and detail routes. The normal application remains
unconfigured: it shows an unavailable state and no imported rows. The legacy
synthetic overview, Zeek connections and Telemetry Quality views remain in
the navigation. The workspace shows acquisition outcome, publication freshness
and independently observed source health separately. It supports the M4
source, severity, exact rule and bounded UTC time filters, manual refresh and
opaque-token pagination. All details are read-only and use supported envelope
fields; raw source documents are never rendered.

The refined workspace uses a compact 1/6/24-hour toolbar; **More filters**
contains custom UTC boundaries, the fixed configured source and page size.
Time presets use the published generation time and the API's half-open UTC
window. The severity icon represents normalized severity, not an inferred
detection category. The panel groups event context and both severity values;
technical identifiers are expandable. At narrower widths it opens as a
scrollable drawer with close, backdrop and Escape interactions.

`GET /api/v1/offline-preview` is a narrow same-origin UI provenance marker:
`{"schema_version":1,"mode":"normal"}` in the normal app and
`{"schema_version":1,"mode":"offline_fixture"}` in the explicit preview.
It is not part of the M4 alert contract. The UI requires a valid positive
marker on every list refresh before showing any alert. A missing, malformed,
failed or timed-out marker leaves provenance unverified and shows no rows.
Failed source-state or list requests clear current assurance, count,
generation, selection and pagination; successful empty pages stay distinct.

From `applications/blueguard-api/`, with WSL Python 3.12+ and the existing
`requirements-dev.txt` installed in a local `.venv` (`python3 -m venv .venv`,
then `.venv/bin/python -m pip install -r requirements-dev.txt` in an authorized
package environment):

```bash
.venv/bin/python -B -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/`. The imported view should say **Source
unconfigured**; the separate legacy synthetic and Zeek views remain accessible.
Stop with Ctrl+C. To activate the controlled, isolated fixture preview,
stop that process and run instead:

```bash
.venv/bin/python -B -m uvicorn app.offline_preview:app --host 127.0.0.1 --port 8080
```

Open the same URL. The preview creates nine invented imported-contract samples
at process startup and labels the entire workspace and every row **Offline
Fixture**. It uses documentation-only identities and no Wazuh connection.
The source-health observation stays **Unknown**. Open **More filters** and
choose page size 5 to exercise next/previous pagination; select a row for the
investigation panel, then try
severity or exact rule filters. The preview module rejects non-loopback
requests and is not imported by the normal application or container command.
Stop with Ctrl+C. A restart creates a new fixture generation and timestamps.

### Manual browser acceptance

The owner reports completing this checklist and accepting the refined desktop
design on 4 December 2026. The checks remain useful for future UI changes;
the agent's fresh automated validation used a simulated DOM, not a browser.

With the preview running, inspect at 1920×1080 and 1440×900. Confirm the
reference-inspired sidebar, mesh lighting, compact toolbar and wide panel;
roughly seven to nine rows should fit in the initial desktop view when the
panel is open, depending on browser fonts and scaling. Select a row by mouse
and Enter/Space; check the supported summary, source, UTC time, original and
normalized severity, provenance and expandable identifiers. Test severity,
exact rule, 1/6/24-hour and custom UTC filters, page size 5 and next/previous.
At a narrow viewport, open and dismiss the detail drawer by Close, backdrop
and Escape, and open the navigation menu. In browser developer tools, block
`/api/v1/offline-preview`, then refresh: no rows or current indicators may
remain. Unblock it and refresh to recover. Repeat with the imported-alert list
request blocked to check failed-refresh invalidation. Do not treat the
fixture's successful acquisition or empty filtered results as source health.
