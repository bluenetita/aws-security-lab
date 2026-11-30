"""Independent offline contract fixtures; no live Wazuh or API imports."""

import copy
import json
import unittest
from datetime import datetime, timedelta, timezone

from app.imported_alerts import (
    CanonicalAlert, ContractError, TrustedAcquisitionContext,
    canonical_event_id, identity_bytes, normalize_wazuh_fixture,
    parse_bounded_json,
)


ACQUIRED = datetime(2026, 11, 26, 10, 0, 5, tzinfo=timezone.utc)
FULL = {
    "timestamp": "2026-11-26T10:00:00Z",
    "rule": {"id": "TEST-1001", "level": 8,
             "description": "Synthetic contract test event"},
    "agent": {"id": "test-agent-01"},
    "data": {"src_ip": "192.0.2.10", "dest_ip": "198.51.100.20",
             "dest_port": "443", "dest_proto": "TCP"},
}
FIRST_ID = "bgid1_65c67da8c1651e2ca825e09b4a39432f5278a175d2f14daaef5decf93d83ec7e"
FIRST_BYTES = bytes.fromhex(
    "426c7565477561726400496d706f72746564416c6572744964656e74697479000103"
    "0000000d77617a75685f696e6465786572"
    "0000000d77617a75682d746573742d3031"
    "00000011666978747572652d616c6572742d303031"
)


def context(event_id="fixture-alert-001", *, provenance="replayed_fixture",
            acquired=ACQUIRED, instance="wazuh-test-01"):
    return TrustedAcquisitionContext("wazuh_indexer", instance, event_id,
                                     acquired, provenance)


def fixture(document=FULL, *, ctx=None):
    raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return normalize_wazuh_fixture(raw, ctx or context())


class TestImportedAlertContract(unittest.TestCase):
    def assert_code(self, expected, call):
        with self.assertRaises(ContractError) as caught:
            call()
        self.assertEqual(caught.exception.code, expected)
        self.assertEqual(str(caught.exception), expected)

    def test_minimal_fixture_and_null_serialization(self):
        alert = fixture({"timestamp": "2026-11-26T10:00:00Z",
                         "rule": {"id": "TEST-1001"}})
        result = alert.to_dict()
        self.assertIsNone(result["original_severity"])
        self.assertIsNone(result["summary"])
        self.assertIsNone(result["agent_id"])
        self.assertIsNone(result["network"])
        self.assertEqual(result["normalization_reasons"], ["missing_original_severity"])
        self.assertEqual(result["normalized_severity"], "unknown")
        self.assertEqual(result["source_ingested_at_utc"], None)
        self.assertEqual(result["provenance"], "replayed_fixture")

    def test_complete_example_and_semantic_vector(self):
        alert = fixture()
        result = alert.to_dict()
        self.assertEqual(result["canonical_event_id"], FIRST_ID)
        self.assertEqual(result["event_at_utc"], "2026-11-26T10:00:00.000000Z")
        self.assertEqual(result["normalized_severity"], "medium")
        self.assertEqual(result["network"], {
            "source_ip": "192.0.2.10", "destination_ip": "198.51.100.20",
            "destination_port": 443, "protocol": "tcp",
        })
        self.assertEqual(len(alert.semantic_json()), 306)
        self.assertEqual(alert.semantic_fingerprint(),
                         "3fb06e0a1092f0e5976554893a3d9f91eaf26033cbe631c571fc6a47836b1369")

    def test_all_independent_identity_vectors(self):
        expected = {
            "fixture-alert-001": "65c67da8c1651e2ca825e09b4a39432f5278a175d2f14daaef5decf93d83ec7e",
            "a|b": "9ef63671001fc35eaf6f3c246f2596f1d6c9cd29f9927383261c4f08f97daa6f",
            "café": "ad19925b4df696dd4a0892f5dd41ca7b67451233c6a2cfff013c57b91113331a",
            "cafe\u0301": "0be9f6b090ea27c7b5a196746c2201a5f103d8e05cf91d5450f104fff479f7aa",
        }
        for event_id, suffix in expected.items():
            with self.subTest(event_id=event_id):
                self.assertEqual(canonical_event_id("wazuh_indexer", "wazuh-test-01", event_id),
                                 "bgid1_" + suffix)
        self.assertNotEqual(expected["café"], expected["cafe\u0301"])

    def test_complete_identity_bytes(self):
        self.assertEqual(identity_bytes("wazuh_indexer", "wazuh-test-01",
                                        "fixture-alert-001"), FIRST_BYTES)
        self.assertEqual(len(FIRST_BYTES), 89)

    def test_semantic_fingerprint_excludes_mutable_metadata(self):
        first = fixture(FULL, ctx=context(provenance="imported"))
        altered = first.to_dict()
        altered["acquired_at_utc"] = "2026-11-26T10:30:00.000000Z"
        altered["source_ingested_at_utc"] = "2026-11-26T10:00:03.000000Z"
        altered["provenance"] = "replayed_fixture"
        altered["normalization_reasons"] = []
        second = CanonicalAlert.from_mapping(altered, context(
            provenance="replayed_fixture", acquired=ACQUIRED + timedelta(minutes=29, seconds=55)))
        self.assertEqual(first.semantic_fingerprint(), second.semantic_fingerprint())
        self.assertEqual(first.canonical_event_id, second.canonical_event_id)

    def test_semantic_content_changes_fingerprint_not_identity(self):
        first = fixture()
        changed = copy.deepcopy(FULL)
        changed["rule"]["description"] = "Different synthetic summary"
        second = fixture(changed)
        self.assertEqual(first.canonical_event_id, second.canonical_event_id)
        self.assertNotEqual(first.semantic_fingerprint(), second.semantic_fingerprint())

    def test_canonical_round_trip_and_strict_fields(self):
        alert = fixture()
        data = alert.to_dict()
        self.assertEqual(CanonicalAlert.from_mapping(data, context()), alert)
        for mutation in (
            lambda d: d.update({"extra": 1}),
            lambda d: d.pop("summary"),
            lambda d: d.update({"schema_version": True}),
            lambda d: d.update({"confidence": 0}),
            lambda d: d.update({"quality_ref": "test"}),
            lambda d: d.update({"source_ref": "test"}),
        ):
            with self.subTest(mutation=mutation):
                bad = copy.deepcopy(data)
                mutation(bad)
                self.assert_code("invalid_canonical_envelope",
                                 lambda: CanonicalAlert.from_mapping(bad, context()))

    def test_canonical_rejects_derived_and_identity_mismatch(self):
        data = fixture().to_dict()
        for name, value, code in (
            ("canonical_event_id", "bgid1_" + "0" * 64, "invalid_identity"),
            ("normalized_severity", "critical", "invalid_normalization"),
            ("normalization_policy_version", "unknown", "invalid_normalization"),
        ):
            with self.subTest(name=name):
                bad = copy.deepcopy(data)
                bad[name] = value
                self.assert_code(code, lambda: CanonicalAlert.from_mapping(bad, context()))

    def test_canonical_rejects_coercion_and_optional_omission(self):
        data = fixture().to_dict()
        bad = copy.deepcopy(data)
        bad["original_severity"]["value"] = 8.0
        self.assert_code("invalid_canonical_envelope",
                         lambda: CanonicalAlert.from_mapping(bad, context()))
        bad = copy.deepcopy(data)
        bad["network"]["destination_port"] = "443"
        self.assert_code("invalid_required_field",
                         lambda: CanonicalAlert.from_mapping(bad, context()))
        bad = copy.deepcopy(data)
        bad["network"]["source_ip"] = "192.0.2.011"
        self.assert_code("invalid_required_field",
                         lambda: CanonicalAlert.from_mapping(bad, context()))

    def test_canonical_rejects_inconsistent_optional_reasons(self):
        data = fixture().to_dict()
        for reason in ("invalid_summary", "invalid_agent_id",
                       "invalid_network_source_ip"):
            with self.subTest(reason=reason):
                bad = copy.deepcopy(data)
                bad["normalization_reasons"] = [reason]
                self.assert_code("invalid_normalization",
                                 lambda: CanonicalAlert.from_mapping(bad, context()))
        bad = copy.deepcopy(data)
        bad["network"]["source_ip"] = None
        self.assert_code("invalid_canonical_envelope",
                         lambda: CanonicalAlert.from_mapping(bad, context()))
        bad = copy.deepcopy(data)
        bad["normalization_reasons"] = ["invalid_summary", "invalid_agent_id"]
        self.assert_code("invalid_normalization",
                         lambda: CanonicalAlert.from_mapping(bad, context()))

    def test_canonical_optional_source_ingestion_time(self):
        data = fixture().to_dict()
        data["source_ingested_at_utc"] = "2026-11-26T10:00:02.000000Z"
        self.assertEqual(CanonicalAlert.from_mapping(data, context()).source_ingested_at_utc,
                         data["source_ingested_at_utc"])
        data["normalization_reasons"] = ["invalid_source_ingested_time"]
        self.assert_code("invalid_normalization",
                         lambda: CanonicalAlert.from_mapping(data, context()))
        data["normalization_reasons"] = []
        data["source_ingested_at_utc"] = "2026-11-26T10:05:05.000001Z"
        self.assert_code("invalid_canonical_envelope",
                         lambda: CanonicalAlert.from_mapping(data, context()))

    def test_trusted_context_cannot_be_overridden(self):
        for field, value in (
            ("source_instance_id", "other"), ("source_type", "other"),
            ("source_event_id", "other"), ("provenance", "imported"),
            ("acquired_at_utc", "2026-11-26T10:00:00Z"),
        ):
            with self.subTest(field=field):
                bad = copy.deepcopy(FULL)
                bad[field] = value
                self.assert_code("source_override", lambda: fixture(bad))
        bad = copy.deepcopy(FULL)
        bad["data"]["provenance"] = "imported"
        self.assert_code("source_override", lambda: fixture(bad))
        data = fixture().to_dict()
        data["provenance"] = "imported"
        self.assert_code("invalid_trusted_context",
                         lambda: CanonicalAlert.from_mapping(data, context()))

    def test_even_matching_source_claims_are_rejected(self):
        bad = copy.deepcopy(FULL)
        bad["source_instance_id"] = "wazuh-test-01"
        self.assert_code("source_override", lambda: fixture(bad))

    def test_invalid_trusted_context(self):
        for args in (
            ("other", "wazuh-test-01", "fixture-alert-001", ACQUIRED, "imported"),
            ("wazuh_indexer", "BAD INSTANCE", "fixture-alert-001", ACQUIRED, "imported"),
            ("wazuh_indexer", "wazuh-test-01", "fixture-alert-001", ACQUIRED.replace(tzinfo=None), "imported"),
            ("wazuh_indexer", "wazuh-test-01", "fixture-alert-001", ACQUIRED, "unknown"),
        ):
            with self.subTest(args=args):
                self.assert_code("invalid_trusted_context",
                                 lambda: TrustedAcquisitionContext(*args))

    def test_opaque_identifier_byte_and_control_limits(self):
        context("a" * 256)
        self.assert_code("invalid_trusted_context", lambda: context("a" * 257))
        self.assert_code("invalid_trusted_context", lambda: context("line\nbreak"))
        self.assert_code("invalid_trusted_context", lambda: context(" café "))
        self.assert_code("invalid_identity",
                         lambda: identity_bytes("wazuh_indexer", "BAD INSTANCE", "event"))

    def test_timestamp_equivalent_explicit_offsets(self):
        for timestamp in ("2026-11-26T10:00:00Z", "2026-11-26T10:00:00+00:00",
                          "2026-11-26T10:00:00+0000", "2026-11-26T11:00:00+01:00",
                          "2026-11-26T05:00:00-0500",
                          "2026-11-27T00:00:00+14:00"):
            with self.subTest(timestamp=timestamp):
                document = copy.deepcopy(FULL)
                document["timestamp"] = timestamp
                self.assertEqual(fixture(document).event_at_utc,
                                 "2026-11-26T10:00:00.000000Z")

    def test_timestamp_microseconds_and_future_boundary(self):
        document = copy.deepcopy(FULL)
        document["timestamp"] = "2026-11-26T10:05:05.000000Z"
        self.assertEqual(fixture(document).event_at_utc,
                         "2026-11-26T10:05:05.000000Z")
        document["timestamp"] = "2026-11-26T10:05:05.000001Z"
        self.assert_code("future_event_time", lambda: fixture(document))
        document["timestamp"] = "2026-11-26T10:00:00.123456Z"
        self.assertEqual(fixture(document).event_at_utc,
                         "2026-11-26T10:00:00.123456Z")

    def test_invalid_time_forms_and_utc_overflow(self):
        invalid = (
            "2026-11-26T10:00:00", "2026-11-26T10:00:00-00:00",
            "2026-11-26T10:00:00-0000", "2026-11-26T10:00:60Z",
            "2026-02-30T10:00:00Z", "2026-11-26T10:00:00.1234567Z",
            "2026-11-26T10:00:00+14:01", "2026-11-26T10:00:00+00:60",
            "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00",
        )
        for timestamp in invalid:
            with self.subTest(timestamp=timestamp):
                document = copy.deepcopy(FULL)
                document["timestamp"] = timestamp
                self.assert_code("invalid_source_document", lambda: fixture(document))
        data = fixture().to_dict()
        data["event_at_utc"] = "2026-11-26T10:00:00+00:00"
        self.assert_code("invalid_timestamp",
                         lambda: CanonicalAlert.from_mapping(data, context()))

    def test_severity_mapping_all_boundaries(self):
        for level, expected in ((0, "low"), (5, "low"), (6, "medium"),
                                (9, "medium"), (10, "high"), (14, "high"),
                                (15, "critical"), (16, "critical")):
            with self.subTest(level=level):
                document = copy.deepcopy(FULL)
                document["rule"]["level"] = level
                alert = fixture(document)
                self.assertEqual(alert.normalized_severity, expected)
                self.assertEqual(alert.original_severity.value, level)

    def test_invalid_severity_forms(self):
        for value in (True, 8.0, "8", -1, 17):
            with self.subTest(value=value):
                document = copy.deepcopy(FULL)
                document["rule"]["level"] = value
                alert = fixture(document)
                self.assertIsNone(alert.original_severity)
                self.assertEqual(alert.normalized_severity, "unknown")
                self.assertEqual(alert.normalization_reasons, ("invalid_original_severity",))
        document = copy.deepcopy(FULL)
        document["rule"]["level"] = None
        self.assertEqual(fixture(document).normalization_reasons,
                         ("missing_original_severity",))

    def test_optional_absence_null_and_invalid_warnings(self):
        document = {"timestamp": "2026-11-26T10:00:00Z",
                    "rule": {"id": "TEST-1001", "level": 8}}
        self.assertEqual(fixture(document).normalization_reasons, ())
        document.update({"agent": {"id": None}, "data": {"src_ip": None}})
        document["rule"]["description"] = None
        self.assertEqual(fixture(document).normalization_reasons, ())
        document["rule"]["description"] = "x" * 513
        document["agent"]["id"] = "x" * 81
        document["data"]["src_ip"] = "not-an-ip"
        self.assertEqual(fixture(document).normalization_reasons, (
            "invalid_agent_id", "invalid_network_source_ip", "invalid_summary"))

    def test_optional_agent_and_data_containers(self):
        base = {"timestamp": "2026-11-26T10:00:00Z",
                "rule": {"id": "TEST-1001", "level": 8}}
        for changes in ({}, {"agent": None, "data": None}):
            with self.subTest(changes=changes):
                alert = fixture({**base, **changes})
                self.assertIsNone(alert.agent_id)
                self.assertIsNone(alert.network)
                self.assertEqual(alert.normalization_reasons, ())
        alert = fixture({**base, "agent": ["bad"]})
        self.assertIsNone(alert.agent_id)
        self.assertEqual(alert.normalization_reasons, ("invalid_agent_id",))
        self.assert_code("invalid_source_document",
                         lambda: fixture({**base, "data": ["bad"]}))

    def test_network_ip_canonicalization_and_zone_rejection(self):
        document = copy.deepcopy(FULL)
        document["data"]["src_ip"] = "::ffff:192.0.2.10"
        document["data"]["dest_ip"] = "fe80::1%eth0"
        alert = fixture(document)
        self.assertEqual(alert.network.source_ip, "::ffff:c000:20a")
        self.assertIsNone(alert.network.destination_ip)
        self.assertEqual(alert.normalization_reasons, ("invalid_network_destination_ip",))

    def test_mapped_ipv6_equivalent_forms_and_fingerprints(self):
        forms = ("::ffff:c000:20a", "::ffff:192.0.2.10",
                 "0:0:0:0:0:FFFF:C000:020A", "::FFFF:192.0.2.10")
        alerts = []
        for form in forms:
            with self.subTest(form=form):
                document = copy.deepcopy(FULL)
                document["data"]["src_ip"] = form
                alert = fixture(document)
                self.assertEqual(alert.network.source_ip, "::ffff:c000:20a")
                self.assertEqual(CanonicalAlert.from_mapping(alert.to_dict(), context()), alert)
                alerts.append(alert)
        self.assertEqual({alert.semantic_fingerprint() for alert in alerts},
                         {alerts[0].semantic_fingerprint()})

    def test_mapped_ipv6_zero_and_maximum(self):
        for source, expected in (("::ffff:0.0.0.0", "::ffff:0:0"),
                                 ("::ffff:255.255.255.255", "::ffff:ffff:ffff")):
            with self.subTest(source=source):
                document = copy.deepcopy(FULL)
                document["data"]["src_ip"] = source
                self.assertEqual(fixture(document).network.source_ip, expected)

    def test_canonical_mapped_ipv6_requires_hexadecimal_notation(self):
        data = fixture().to_dict()
        data["network"]["source_ip"] = "::ffff:192.0.2.10"
        self.assert_code("invalid_required_field",
                         lambda: CanonicalAlert.from_mapping(data, context()))

    def test_network_port_normalization_and_strict_types(self):
        for source, expected in ((0, 0), (65535, 65535), ("0", 0), ("65535", 65535)):
            with self.subTest(source=source):
                document = copy.deepcopy(FULL)
                document["data"]["src_port"] = source
                self.assertEqual(fixture(document).network.source_port, expected)
        for source in (True, 1.0, "01", "+1", "65536", -1):
            with self.subTest(source=source):
                document = copy.deepcopy(FULL)
                document["data"]["src_port"] = source
                alert = fixture(document)
                self.assertIsNone(alert.network.source_port)
                self.assertEqual(alert.normalization_reasons,
                                 ("invalid_network_source_port",))

    def test_required_source_fields_are_blocking(self):
        for document in ({"rule": {"id": "TEST-1001"}},
                         {"timestamp": "2026-11-26T10:00:00Z"},
                         {"timestamp": "2026-11-26T10:00:00Z", "rule": {"id": 1}},
                         {"timestamp": "2026-11-26T10:00:00Z", "rule": "bad"}):
            with self.subTest(document=document):
                self.assert_code("invalid_source_document", lambda: fixture(document))

    def test_parser_byte_boundary(self):
        base = b'{"x":1}'
        self.assertEqual(parse_bounded_json(base + b" " * (65536 - len(base))), {"x": 1})
        self.assert_code("oversized_document",
                         lambda: parse_bounded_json(base + b" " * (65537 - len(base))))

    def test_parser_depth_array_and_string_bounds(self):
        def nested(depth):
            result = "0"
            for _ in range(depth):
                result = '{"x":' + result + "}"
            return result.encode()
        parse_bounded_json(nested(16))
        self.assert_code("invalid_json_structure", lambda: parse_bounded_json(nested(17)))
        parse_bounded_json(json.dumps({"x": [0] * 100}).encode())
        self.assert_code("invalid_json_structure",
                         lambda: parse_bounded_json(json.dumps({"x": [0] * 101}).encode()))
        parse_bounded_json(json.dumps({"x": "a" * 2048}).encode())
        self.assert_code("invalid_json_string",
                         lambda: parse_bounded_json(json.dumps({"x": "a" * 2049}).encode()))

    def test_parser_limit_precedes_optional_normalization(self):
        document = copy.deepcopy(FULL)
        document["rule"]["description"] = "x" * 2049
        self.assert_code("invalid_json_string", lambda: fixture(document))

    def test_parser_rejects_duplicate_nonfinite_and_malformed(self):
        cases = (
            (b'{"x":1,"x":2}', "invalid_json_structure"),
            (b'{"x":NaN}', "invalid_json_number"),
            (b'{"x":Infinity}', "invalid_json_number"),
            (b'{"x":"\\ud800"}', "invalid_json_string"),
            (b'{"x":"\xff"}', "invalid_json"),
            (b'{', "invalid_json"),
            (b'[]', "invalid_json_structure"),
            (b'{"x":' + b"9" * 129 + b'}', "invalid_json_number"),
            (b'{"x":' + b"1." + b"9" * 127 + b'}', "invalid_json_number"),
        )
        for raw, code in cases:
            with self.subTest(code=code, length=len(raw)):
                self.assert_code(code, lambda: parse_bounded_json(raw))

    def test_errors_do_not_echo_payload_values(self):
        raw = b'{"timestamp":"SECRET-TOKEN","rule":{"id":"TEST-1001"}}'
        with self.assertRaises(ContractError) as caught:
            normalize_wazuh_fixture(raw, context())
        self.assertEqual(str(caught.exception), "invalid_source_document")
        self.assertNotIn("SECRET-TOKEN", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
