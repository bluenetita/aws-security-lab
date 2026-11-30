"""Read-only imported-alert HTTP contract with isolated synthetic publications."""

import base64
import hashlib
import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.imported_alerts import (
    AcquiredDocument, QueryScope, ReferenceState, TrustedAcquisitionContext,
    TrustedCompletenessEvidence, process_attempt,
)
from app.imported_alerts.provider import get_evaluation_time, get_imported_state
from app.imported_alerts.api import _decode_query_string
from app.imported_alerts.wire import canonical_json
from app.main import app

SCOPE = QueryScope("wazuh_indexer", "wazuh-api-test", "api-test-scope")
T0 = "2026-11-26T10:00:00.000000Z"
T1 = "2026-11-26T10:15:00.000000Z"
ID1 = "123e4567-e89b-42d3-a456-426614174000"
ID2 = "123e4567-e89b-42d3-a456-426614174001"
EVAL = datetime(2026, 11, 26, 10, 0, tzinfo=timezone.utc)
LIST = "/api/v1/imported-alerts"
STATE = "/api/v1/imported-alert-sources/current/state"


def publication(events=(), *, generation_id=ID1, published=T0):
    """Build an imported test publication without touching application state."""
    documents = []
    for source_id, event_time, level, rule_id in events:
        raw = json.dumps({"timestamp": event_time,
                          "rule": {"id": rule_id, "level": level}},
                         separators=(",", ":")).encode("utf-8")
        context = TrustedAcquisitionContext(
            "wazuh_indexer", SCOPE.source_instance_id, source_id, EVAL, "imported")
        documents.append(AcquiredDocument(raw, context))
    pages = [documents[offset:offset + 100] for offset in range(0, len(documents), 100)]
    evidence = TrustedCompletenessEvidence(
        SCOPE, T0, T0, len(pages), True, True, True, False)
    state = process_attempt(ReferenceState(SCOPE), pages, evidence,
                            attempted_at_utc=T0, published_at_utc=published,
                            generation_id=generation_id)
    assert state.generation is not None
    return state


@contextmanager
def served(state, *, evaluated=EVAL, provider=None):
    previous = dict(app.dependency_overrides)
    app.dependency_overrides[get_imported_state] = provider or (lambda: state)
    app.dependency_overrides[get_evaluation_time] = lambda: evaluated
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)


def token_payload(token):
    return json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))


def token_with(token, **changes):
    payload = token_payload(token)
    payload.update(changes)
    return base64.urlsafe_b64encode(canonical_json(payload)).decode("ascii").rstrip("=")


def assert_error(response, status, code):
    assert response.status_code == status
    assert response.json() == {"detail": code}


def test_default_runtime_is_unconfigured_and_legacy_routes_stay_synthetic():
    with TestClient(app) as client:
        for path in (LIST, f"{LIST}/bgid1_{'0' * 64}", STATE):
            assert_error(client.get(path), 503, "source_unconfigured")
            assert_error(client.get(path + "?rule_id=%FF"), 503, "source_unconfigured")
        assert_error(client.get(STATE, params={"source_instance_id": "forged"}), 503,
                     "source_unconfigured")
        assert client.get("/api/v1/alerts").status_code == 200
        assert client.get("/api/v1/status").json()["wazuh_connected"] is False
        assert client.get("/api/v1/summary").json()["data_mode"] == "synthetic_fixture"


def test_configured_state_without_publication_and_valid_empty_publication():
    with served(ReferenceState(SCOPE)) as client:
        state = client.get(STATE)
        assert state.status_code == 200
        assert state.json()["publication_freshness"] == "unavailable"
        assert state.json()["publication_reason"] == "no_generation"
        assert state.json()["source_health"] == "unknown"
        assert_error(client.get(LIST), 503, "no_generation")
        assert_error(client.get(f"{LIST}/bgid1_{'0' * 64}"), 503, "no_generation")
        assert_error(client.get(LIST + "?rule_id=%FF"), 503, "no_generation")
    with served(publication()) as client:
        response = client.get(LIST)
        assert response.status_code == 200
        assert response.json()["items"] == []
        assert response.json()["next_page_token"] is None
        assert response.json()["filters"]["source_instance_id"] == SCOPE.source_instance_id


def test_nonempty_list_detail_and_state_preserve_contract_fields():
    state = publication([("one", "2026-11-26T09:59:00Z", 8, "R-1")])
    alert = state.generation.alerts[0]
    with served(state) as client:
        result = client.get(LIST)
        assert result.status_code == 200
        body = result.json()
        assert set(body) == {"schema_version", "generation_id", "content_digest",
                             "published_at_utc", "filters", "items", "next_page_token"}
        assert body["items"] == [alert.to_dict()]
        assert body["items"][0]["provenance"] == "imported"
        assert body["items"][0]["original_severity"] == {"scale": "wazuh_rule_level", "value": 8}
        assert body["items"][0]["normalized_severity"] == "medium"
        assert client.get(f"{LIST}/{alert.canonical_event_id}").json() == alert.to_dict()
        source = client.get(STATE).json()
        assert source["acquisition_outcome"] == "success_nonempty"
        assert source["publication_freshness"] == "current"
        assert source["source_health"] == "unknown"
        assert source["generation_id"] == body["generation_id"]


def test_detail_validation_unknown_id_and_route_separation():
    with served(publication([("one", "2026-11-26T09:59:00Z", 8, "R-1")])) as client:
        assert_error(client.get(f"{LIST}/bad-id"), 422, "invalid_canonical_event_id")
        assert_error(client.get(f"{LIST}/bgid1_{'0' * 64}"), 404, "alert_not_found")
        assert_error(client.get(f"{LIST}/current"), 422, "invalid_canonical_event_id")
        assert client.get(STATE).status_code == 200


def test_filters_ordering_and_half_open_intervals():
    state = publication([
        ("a", "2026-11-26T09:00:00Z", 5, "R-A"),
        ("b", "2026-11-26T09:30:00Z", 8, "R-B"),
        ("c", "2026-11-26T09:59:00Z", 15, "R-A"),
        ("upper", "2026-11-26T10:00:00Z", 8, "R-A"),
    ])
    with served(state) as client:
        default = client.get(LIST).json()
        assert [item["source_event_id"] for item in default["items"]] == ["c", "b", "a"]
        assert default["filters"]["from_utc"] == "2026-11-25T10:00:00.000000Z"
        assert default["filters"]["to_utc"] == T0
        assert [item["source_event_id"] for item in client.get(LIST, params={"severity": "low"}).json()["items"]] == ["a"]
        assert [item["source_event_id"] for item in client.get(LIST, params={"rule_id": "R-A"}).json()["items"]] == ["c", "a"]
        assert len(client.get(LIST, params={"source_instance_id": SCOPE.source_instance_id}).json()["items"]) == 3
        window = client.get(LIST, params={"from_utc": "2026-11-26T10:30:00+01:00",
                                          "to_utc": "2026-11-26T11:00:00+01:00"}).json()
        assert [item["source_event_id"] for item in window["items"]] == ["c", "b"]
        assert window["filters"]["from_utc"] == "2026-11-26T09:30:00.000000Z"
        assert window["filters"]["to_utc"] == T0
        inclusive = client.get(LIST, params={"from_utc": "2026-11-26T09:00:00Z",
                                             "to_utc": "2026-11-26T09:30:00Z"}).json()
        assert [item["source_event_id"] for item in inclusive["items"]] == ["a"]


def test_equal_event_timestamps_use_descending_canonical_id():
    state = publication([(f"tie-{index}", "2026-11-26T09:59:00Z", 8, "R") for index in range(6)])
    with served(state) as client:
        ids = [item["canonical_event_id"] for item in client.get(LIST).json()["items"]]
        assert ids == sorted(ids, reverse=True)


def test_invalid_ambiguous_and_duplicate_queries_return_safe_errors():
    with served(publication()) as client:
        invalid = [
            {"unknown": "secret-value"}, {"source_instance_id": "other"},
            {"severity": "HIGH"}, {"rule_id": " "}, {"limit": "0"},
            {"limit": "101"}, {"limit": "01"}, {"limit": "1.0"},
            {"from_utc": T0}, {"to_utc": T0},
            {"from_utc": T0, "to_utc": T0},
            {"from_utc": "invalid-secret", "to_utc": T0},
        ]
        for params in invalid:
            assert_error(client.get(LIST, params=params), 422, "invalid_query")
        assert_error(client.get(LIST, params=[("severity", "low"), ("severity", "low")]), 422, "invalid_query")
        assert_error(client.get(LIST, params=[("limit", "1"), ("limit", "2")]), 422, "invalid_query")
        assert_error(client.get(STATE, params={"source_instance_id": "other"}), 422, "invalid_query")
        assert_error(client.get(f"{LIST}/bad-id", params={"unexpected": "secret"}), 422, "invalid_query")


@pytest.mark.parametrize("raw", ("rule_id=%FF", "rule_id=%C0%AF", "rule_id=%ZZ", "rule_id=%"))
def test_raw_query_rejects_invalid_utf8_and_percent_escapes(raw):
    state = publication([("one", "2026-11-26T09:59:00Z", 8, "\ufffd")])
    with served(state) as client:
        response = client.get(f"{LIST}?{raw}")
        assert_error(response, 422, "invalid_query")
        assert raw not in response.text


def test_encoded_duplicate_parameter_name_is_rejected():
    with served(publication()) as client:
        assert_error(client.get(f"{LIST}?rule_id=R&%72ule_id=R"), 422, "invalid_query")


def test_strict_query_accepts_encoded_unicode_and_literal_symbols():
    state = publication([("unicode", "2026-11-26T09:59:00Z", 8, "caf\u00e9"),
                         ("symbols", "2026-11-26T09:58:00Z", 8, "R+%"),
                         ("space", "2026-11-26T09:57:00Z", 8, "R %")])
    with served(state) as client:
        for query, expected in (("caf%C3%A9", "unicode"), ("R%2B%25", "symbols"),
                                ("R+%25", "space")):
            response = client.get(f"{LIST}?rule_id={query}")
            assert response.status_code == 200
            assert [item["source_event_id"] for item in response.json()["items"]] == [expected]


def test_raw_query_byte_limit_and_nonascii_transport():
    assert _decode_query_string(b"rule_id=" + b"x" * (8192 - 8)) == [
        ("rule_id", "x" * (8192 - 8))]
    for raw in (b"rule_id=" + b"x" * (8193 - 8), b"rule_id=\xff"):
        with pytest.raises(HTTPException) as caught:
            _decode_query_string(raw)
        assert (caught.value.status_code, caught.value.detail) == (422, "invalid_query")


def test_query_field_count_structure_and_raw_queries_on_singleton_routes():
    with served(publication()) as client:
        for raw in ("rule_id", "rule_id=R&&limit=1", "&rule_id=R",
                    "limit=1&limit=1&limit=1&limit=1&limit=1&limit=1&limit=1&limit=1"):
            assert_error(client.get(f"{LIST}?{raw}"), 422, "invalid_query")
        for path in (STATE, f"{LIST}/bgid1_{'0' * 64}"):
            for raw in ("?%", "?unknown=secret"):
                assert_error(client.get(path + raw), 422, "invalid_query")


def test_explicit_span_exact_day_and_first_excess():
    with served(publication()) as client:
        equal = client.get(LIST, params={"from_utc": "2026-11-25T10:00:00Z", "to_utc": "2026-11-26T10:00:00Z"})
        assert equal.status_code == 200
        excess = client.get(LIST, params={"from_utc": "2026-11-25T09:59:59.999999Z", "to_utc": "2026-11-26T10:00:00Z"})
        assert_error(excess, 422, "invalid_query")


def test_page_size_boundaries_and_complete_traversal():
    events = [(f"item-{index:03d}", "2026-11-26T09:59:00Z", 8, "R") for index in range(105)]
    state = publication(events)
    expected = [alert.canonical_event_id for alert in state.generation.alerts]
    with served(state) as client:
        assert len(client.get(LIST, params={"limit": "100"}).json()["items"]) == 100
        assert len(client.get(LIST, params={"limit": "1"}).json()["items"]) == 1
        ids, token = [], None
        while True:
            params = {"limit": "17"}
            if token is not None:
                params["page_token"] = token
            response = client.get(LIST, params=params)
            assert response.status_code == 200
            body = response.json()
            ids.extend(item["canonical_event_id"] for item in body["items"])
            token = body["next_page_token"]
            if token is None:
                break
        assert ids == expected
        assert len(ids) == len(set(ids)) == 105
        assert len(body["items"]) == 3


def test_token_shape_size_and_canonical_encoding():
    state = publication([(f"item-{index}", "2026-11-26T09:59:00Z", 8, "R") for index in range(3)])
    with served(state) as client:
        token = client.get(LIST, params={"limit": "1"}).json()["next_page_token"]
        assert token is not None
        malformed = ["!secret", "A" * 1025, token + "=", token[:-1] + "+",
                     token_with(token, v=2), token_with(token, content_digest="bad"),
                     token_with(token, generation_id="bad"),
                     token_with(token, limit=True),
                     token_with(token, unexpected="extra"),
                     token_with(token, last_event_at_utc="2026-11-26T09:59:00Z")]
        missing = token_payload(token)
        del missing["content_digest"]
        malformed.append(base64.urlsafe_b64encode(canonical_json(missing)).decode().rstrip("="))
        duplicate_json = b'{"v":1,"v":1}'
        malformed.append(base64.urlsafe_b64encode(duplicate_json).decode().rstrip("="))
        pretty = json.dumps(token_payload(token), indent=2).encode()
        malformed.append(base64.urlsafe_b64encode(pretty).decode().rstrip("="))
        for candidate in malformed:
            response = client.get(LIST, params={"limit": "1", "page_token": candidate})
            assert_error(response, 422, "invalid_page_token")
            assert candidate not in response.text


def test_tokens_bind_filters_limit_and_eligible_boundary():
    state = publication([(f"item-{index}", "2026-11-26T09:59:00Z", 8, "R") for index in range(4)])
    with served(state) as client:
        token = client.get(LIST, params={"limit": "1"}).json()["next_page_token"]
        assert_error(client.get(LIST, params={"limit": "2", "page_token": token}), 422, "invalid_page_token")
        assert_error(client.get(LIST, params={"limit": "1", "severity": "medium", "page_token": token}), 422, "invalid_page_token")
        assert_error(client.get(LIST, params={"limit": "1", "page_token": token_with(token, filter_sha256="0" * 64)}),
                     422, "invalid_page_token")
        assert_error(client.get(LIST, params={"limit": "1", "page_token": token_with(token,
                     last_canonical_event_id="bgid1_" + "0" * 64)}), 422, "invalid_page_token")
        assert_error(client.get(LIST, params={"limit": "1", "page_token": token_with(token,
                     last_event_at_utc="2026-11-26T09:58:00.000000Z")}), 422, "invalid_page_token")


def test_unsigned_token_can_be_reconstructed_within_server_constraints():
    state = publication([(f"item-{index}", "2026-11-26T09:59:00Z", 8, "R")
                         for index in range(4)])
    with served(state) as client:
        original = client.get(LIST, params={"limit": "1"}).json()["next_page_token"]
        target = client.get(LIST, params={"severity": "medium", "limit": "2"}).json()
        first = target["items"][0]
        forged = token_with(
            original,
            filter_sha256=hashlib.sha256(canonical_json(target["filters"])).hexdigest(),
            limit=2,
            last_event_at_utc=first["event_at_utc"],
            last_canonical_event_id=first["canonical_event_id"],
        )
        params = {"severity": "medium", "limit": "2", "page_token": forged}
        response = client.get(LIST, params=params)
        assert response.status_code == 200
        assert [item["canonical_event_id"] for item in response.json()["items"]] == [
            item.canonical_event_id for item in state.generation.alerts[1:3]]
        assert_error(client.get(LIST, params={**params, "source_instance_id": "other"}),
                     422, "invalid_query")
        assert_error(client.get(LIST, params={**params, "limit": "101"}), 422,
                     "invalid_query")
        assert_error(client.get(LIST, params={**params,
                     "from_utc": "2026-11-25T09:59:59Z", "to_utc": T0}),
                     422, "invalid_query")
        assert_error(client.get(LIST, params={**params, "page_token": token_with(
                     forged, last_canonical_event_id="bgid1_" + "0" * 64)}),
                     422, "invalid_page_token")


def test_equivalent_utc_filter_forms_share_a_token():
    state = publication([(f"item-{index}", "2026-11-26T09:59:00Z", 8, "R") for index in range(3)])
    with served(state) as client:
        first = client.get(LIST, params={
            "limit": "1", "from_utc": "2026-11-26T10:00:00+01:00",
            "to_utc": "2026-11-26T11:00:00+01:00"}).json()
        second = client.get(LIST, params={
            "limit": "1", "from_utc": "2026-11-26T09:00:00Z",
            "to_utc": "2026-11-26T10:00:00Z",
            "page_token": first["next_page_token"]})
        assert second.status_code == 200
        assert second.json()["items"][0]["canonical_event_id"] != first["items"][0]["canonical_event_id"]


def test_imported_routes_reject_writes():
    with served(publication()) as client:
        for path in (LIST, f"{LIST}/bgid1_{'0' * 64}", STATE):
            assert client.post(path, json={"generation_id": "forged"}).status_code == 405


def test_tokens_reject_changed_uuid_or_digest_even_if_uuid_reused():
    first = publication([("one", "2026-11-26T09:59:00Z", 8, "R"),
                         ("two", "2026-11-26T09:58:00Z", 8, "R")])
    with served(first) as client:
        token = client.get(LIST, params={"limit": "1"}).json()["next_page_token"]
    different_id = publication([("one", "2026-11-26T09:59:00Z", 8, "R"),
                                ("two", "2026-11-26T09:58:00Z", 8, "R")], generation_id=ID2)
    with served(different_id) as client:
        assert_error(client.get(LIST, params={"limit": "1", "page_token": token}), 409, "stale_generation")
        assert_error(client.get(LIST, params={"limit": "0", "page_token": token}), 409, "stale_generation")
    same_id_changed_content = publication([("one", "2026-11-26T09:59:00Z", 8, "R"),
                                           ("three", "2026-11-26T09:58:00Z", 8, "R")], generation_id=ID1)
    assert same_id_changed_content.generation.content_digest != first.generation.content_digest
    with served(same_id_changed_content) as client:
        assert_error(client.get(LIST, params={"limit": "1", "page_token": token}), 409, "stale_generation")


def test_publication_freshness_boundaries_and_stale_reads():
    state = publication([("one", "2026-11-26T09:59:00Z", 8, "R")])
    cases = [(-61, "unavailable", "publication_clock_skew", 503),
             (-60, "current", "none", 200),
             (900, "current", "none", 200),
             (901, "stale", "stale_publication", 200)]
    for seconds, freshness, reason, list_status in cases:
        with served(state, evaluated=EVAL + timedelta(seconds=seconds)) as client:
            source = client.get(STATE).json()
            assert (source["publication_freshness"], source["publication_reason"]) == (freshness, reason)
            response = client.get(LIST)
            assert response.status_code == list_status
            if list_status == 503:
                assert response.json() == {"detail": reason}


def test_acquisition_failure_and_publication_failure_remain_independent():
    first = publication([("one", "2026-11-26T09:59:00Z", 8, "R")])
    proof = TrustedCompletenessEvidence(SCOPE, "2026-11-26T09:45:00.000000Z",
                                        T1, 0, True, True, True, False)
    failed = process_attempt(first, [], proof, attempted_at_utc=T1,
                             published_at_utc=T1, generation_id=ID2,
                             fail_before_commit=True)
    with served(failed, evaluated=EVAL + timedelta(seconds=901)) as client:
        state = client.get(STATE).json()
        assert state["acquisition_outcome"] == "publication_error"
        assert state["acquisition_failure_reason"] == "publication_error"
        assert state["publication_freshness"] == "stale"
        assert state["publication_reason"] == "stale_publication"
        assert state["source_health"] == "unknown"
        assert state["last_successful_query_at_utc"] == T1
        assert state["last_publication_at_utc"] == T0
        assert client.get(LIST).status_code == 200
    transport_failed = process_attempt(first, [], None, attempted_at_utc=T1,
                                       published_at_utc=T1, generation_id=ID2,
                                       source_failure="transport_error")
    with served(transport_failed) as client:
        state = client.get(STATE).json()
        assert state["acquisition_outcome"] == "transport_error"
        assert state["acquisition_failure_reason"] == "transport_error"
        assert state["last_successful_query_at_utc"] == T0
        assert state["publication_freshness"] == "current"
        assert state["publication_reason"] == "none"
        assert state["generation_id"] == first.generation.generation_id


def test_provider_is_read_once_per_request_and_never_mutates_state():
    state = publication([("one", "2026-11-26T09:59:00Z", 8, "R")])
    calls = []
    def provider():
        calls.append(1)
        return state
    with served(state, provider=provider) as client:
        assert client.get(LIST).status_code == 200
        assert len(calls) == 1
        assert client.get(STATE).status_code == 200
        assert len(calls) == 2
    assert len(state.generation.alerts) == 1
    with TestClient(app) as client:
        assert_error(client.get(LIST), 503, "source_unconfigured")
