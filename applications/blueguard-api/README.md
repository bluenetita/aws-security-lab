# BlueGuard API v0.5.0-rc4 — consolidated source baseline

This directory contains the recovered **v0.5.0-rc4** FastAPI application and regression suite. The version is declared in `app/main.py`.

## Contents

- `app/main.py`: REST endpoints and entrypoint.
- `app/schemas.py`, `app/store.py`: Pydantic models and synthetic-alert loader.
- `app/zeek.py`, `app/zeek_api.py`: Zeek snapshot models and API.
- `app/static/`: HTML/CSS/JavaScript dashboard and Zeek connection view.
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
