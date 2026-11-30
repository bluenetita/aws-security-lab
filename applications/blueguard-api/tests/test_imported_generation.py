"""Offline logical publication tests using invented, deterministic source records."""

import hashlib
import json
import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from unittest.mock import patch

from app.imported_alerts import (
    AcquiredDocument, AttemptCounters, AttemptRecord, ContractError, Generation,
    HealthObservation, QueryScope, ReferenceState, TrustedAcquisitionContext,
    TrustedCompletenessEvidence, canonical_event_id, process_attempt,
)
from app.imported_alerts.wire import canonical_json

SCOPE = QueryScope("wazuh_indexer", "wazuh-test-01", "scope-01")
T0 = "2026-11-26T10:00:00.000000Z"
T1 = "2026-11-26T10:15:00.000000Z"
T2 = "2026-11-26T10:30:00.000000Z"
ID1 = "123e4567-e89b-42d3-a456-426614174000"
ID2 = "123e4567-e89b-42d3-a456-426614174001"


def document(event_id="one", *, level=8, provenance="imported", instance="wazuh-test-01", event_time="2026-11-26T09:59:00Z", padding=0):
    raw = json.dumps({"timestamp": event_time, "rule": {"id": "T-1", "level": level}}, separators=(",", ":")).encode()
    raw += b" " * padding
    context = TrustedAcquisitionContext(
        "wazuh_indexer", instance, event_id,
        datetime(2026, 11, 26, 10, 0, tzinfo=timezone.utc), provenance,
    )
    return AcquiredDocument(raw, context)


def proof(*, start=T0, complete=T0, pages=1, scope=SCOPE, **overrides):
    fields = dict(scope=scope, query_started_at_utc=start,
                  complete_through_utc=complete, expected_pages=pages,
                  all_pages_received=True, stable_view=True,
                  ordering_verified=True, retention_gap=False)
    fields.update(overrides)
    return TrustedCompletenessEvidence(**fields)


def attempt(state=None, pages=None, evidence=None, *, attempted=T0, published=T0, generation_id=ID1, **options):
    return process_attempt(state or ReferenceState(SCOPE),
                           pages if pages is not None else [[document()]],
                           evidence if evidence is not None else proof(),
                           attempted_at_utc=attempted, published_at_utc=published,
                           generation_id=generation_id, **options)


class GenerationTests(unittest.TestCase):
    def assert_reason(self, reason, call):
        with self.assertRaises(ContractError) as caught:
            call()
        self.assertEqual(caught.exception.code, reason)
        self.assertEqual(str(caught.exception), reason)

    def test_initial_state_and_health_independence(self):
        state = ReferenceState(SCOPE)
        wire = state.source_state_at(T0)
        self.assertEqual((wire["publication_freshness"], wire["publication_reason"]), ("unavailable", "no_generation"))
        self.assertEqual((wire["acquisition_outcome"], wire["source_health"]), ("never_attempted", "unknown"))
        self.assertIsNone(wire["generation_id"])
        self.assertEqual(wire["processed_count"], 0)
        self.assertEqual(set(wire), {
            "schema_version", "source_type", "source_instance_id", "query_scope_id",
            "acquisition_outcome", "acquisition_failure_reason", "last_attempt_at_utc",
            "last_successful_query_at_utc", "last_publication_at_utc", "generation_id",
            "committed_complete_through_utc", "replay_overlap_seconds",
            "accepted_count", "rejected_count", "duplicate_count", "conflict_count",
            "processed_count", "pages_received", "raw_bytes", "publication_freshness",
            "publication_reason", "source_health", "source_health_observed_at_utc",
            "source_health_scope_id", "source_health_method",
        })
        observed = state.with_health(HealthObservation("available", T0, "scope-01", "synthetic-probe"))
        self.assertEqual(observed.source_state_at(T0)["source_health"], "available")
        self.assertEqual(state.source_state_at(T0)["source_health"], "unknown")
        self.assert_reason("invalid_trusted_context", lambda: state.with_health(HealthObservation("available", T0, "wrong", "probe")))

    def test_generation_digest_and_deep_immutability(self):
        state = attempt()
        generation = state.generation
        self.assertEqual(state.committed_cursor, generation.cursor_candidate)
        self.assertEqual(generation.to_dict()["record_count"], 1)
        self.assertEqual(generation.content_digest, "sha256:" + hashlib.sha256(canonical_json(generation.body_dict())).hexdigest())
        wire = generation.to_dict()
        wire["alerts"][0]["normalization_reasons"].append("invalid_summary")
        wire["cursor_candidate"]["query_scope_id"] = "other"
        self.assertEqual(generation.to_dict()["alerts"][0]["normalization_reasons"], [])
        self.assertEqual(generation.cursor_candidate.scope, SCOPE)
        with self.assertRaises(FrozenInstanceError):
            generation.alerts = ()
        self.assert_reason("invalid_generation", lambda: Generation(
            generation.generation_id, SCOPE, T0, generation.cursor_candidate,
            generation.alerts, "sha256:" + "0" * 64))

    def test_duplicate_within_and_across_attempts(self):
        first = attempt(pages=[[document(), document()]])
        wire = first.source_state_at(T0)
        self.assertEqual((wire["accepted_count"], wire["duplicate_count"], wire["processed_count"]), (1, 1, 2))
        second = attempt(first, [[document()]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2)
        wire = second.source_state_at(T1)
        self.assertEqual((wire["acquisition_outcome"], wire["accepted_count"], wire["duplicate_count"]),
                         ("success_nonempty", 0, 1))
        self.assertEqual(len(second.generation.alerts), 1)
        self.assertEqual(second.committed_cursor.complete_through_utc, T1)
        self.assertEqual(wire["source_health"], "unknown")

    def test_conflict_preserves_pair_and_counts_rejection(self):
        first = attempt()
        changed = attempt(first, [[document(level=9)]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                          attempted=T1, published=T1, generation_id=ID2)
        self.assertIs(changed.generation, first.generation)
        self.assertIs(changed.committed_cursor, first.committed_cursor)
        wire = changed.source_state_at(T1)
        self.assertEqual((wire["acquisition_failure_reason"], wire["rejected_count"], wire["conflict_count"], wire["processed_count"]),
                         ("identity_conflict", 1, 1, 1))
        self.assertEqual(wire["last_successful_query_at_utc"], T0)

    def test_empty_incremental_query_retains_alert(self):
        first = attempt()
        second = attempt(first, [[]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2)
        self.assertEqual(second.source_state_at(T1)["acquisition_outcome"], "success_empty")
        self.assertEqual(second.generation.alerts, first.generation.alerts)
        self.assertEqual(second.committed_cursor.complete_through_utc, T1)

    def test_empty_initial_query(self):
        state = attempt(pages=[], evidence=proof(pages=0))
        self.assertEqual(state.generation.alerts, ())
        self.assertEqual(state.source_state_at(T0)["acquisition_outcome"], "success_empty")

    def test_scope_provenance_optional_and_malformed(self):
        for bad in (document(provenance="synthetic"), document(provenance="replayed_fixture"), document(instance="other")):
            result = attempt(pages=[[bad]])
            self.assertIsNone(result.generation)
            self.assertEqual(result.latest_attempt.failure_reason, "malformed_document")
        warning = document(level=20)
        result = attempt(pages=[[warning]])
        self.assertEqual(result.generation.alerts[0].normalization_reasons, ("invalid_original_severity",))
        malformed = AcquiredDocument(b'{"timestamp":null,"rule":{}}', document().context)
        self.assertEqual(attempt(pages=[[malformed]]).latest_attempt.failure_reason, "malformed_document")

    def test_completeness_and_retention(self):
        first = attempt()
        for evidence in (None, proof(pages=2), proof(stable_view=False), proof(scope=QueryScope("wazuh_indexer", "wazuh-test-01", "other")),
                         proof(start="2026-11-26T09:46:00.000000Z", complete=T1),
                         proof(start="2026-11-26T09:45:00.000000Z", complete="2026-11-26T09:59:59.000000Z")):
            result = process_attempt(first, [[]], evidence, attempted_at_utc=T1,
                                     published_at_utc=T1, generation_id=ID2)
            self.assertIs(result.generation, first.generation)
            self.assertIn(result.latest_attempt.outcome, {"cursor_unverifiable", "retention_gap"})
            self.assertEqual(result.last_successful_query_at_utc, T0)
        gap = process_attempt(first, [[]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1, retention_gap=True),
                              attempted_at_utc=T1, published_at_utc=T1, generation_id=ID2)
        self.assertEqual(gap.latest_attempt.failure_reason, "retention_gap")
        late = document("late", event_time="2026-11-26T09:44:59Z")
        result = attempt(first, [[late]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2)
        self.assertEqual(result.latest_attempt.outcome, "success_nonempty")
        self.assertEqual(result.committed_cursor.complete_through_utc, T1)
        self.assertEqual(len(result.generation.alerts), 2)

    def test_publication_failure_and_attempt_independence(self):
        first = attempt()
        failed = attempt(first, [[document("two")]], proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2, fail_before_commit=True)
        wire = failed.source_state_at(T1)
        self.assertEqual((wire["acquisition_outcome"], wire["acquisition_failure_reason"]), ("publication_error", "publication_error"))
        self.assertEqual(wire["accepted_count"], 1)
        self.assertEqual(wire["last_successful_query_at_utc"], T1)
        self.assertEqual(wire["last_publication_at_utc"], T0)
        self.assertIs(failed.generation, first.generation)
        self.assertIs(failed.committed_cursor, first.committed_cursor)
        for failure in ("authorization_error", "transport_error"):
            result = attempt(first, [], proof(pages=0), attempted=T1, published=T1,
                             generation_id=ID2, source_failure=failure)
            self.assertEqual(result.latest_attempt.failure_reason, failure)
            self.assertEqual(result.last_successful_query_at_utc, T0)
            self.assertIs(result.generation, first.generation)

    def test_freshness_boundaries(self):
        state = attempt()
        cases = [
            ("2026-11-26T09:58:59.999999Z", "unavailable", "publication_clock_skew"),
            ("2026-11-26T09:59:00.000000Z", "current", "none"),
            (T1, "current", "none"),
            ("2026-11-26T10:15:00.000001Z", "stale", "stale_publication"),
        ]
        for instant, freshness, reason in cases:
            wire = state.source_state_at(instant)
            self.assertEqual((wire["publication_freshness"], wire["publication_reason"]), (freshness, reason))

    def test_page_and_document_bounds_are_lazy(self):
        def pages(count):
            for _ in range(count):
                yield [document()]
        equal = attempt(pages=pages(100), evidence=proof(pages=100))
        self.assertEqual(equal.latest_attempt.counters.pages_received, 100)
        excess = attempt(pages=pages(101), evidence=proof(pages=100))
        self.assertEqual(excess.latest_attempt.failure_reason, "capacity_exceeded")
        self.assertEqual(excess.latest_attempt.counters.pages_received, 100)
        equal = attempt(pages=[[document() for _ in range(100)]])
        self.assertEqual(equal.latest_attempt.counters.processed_count, 100)
        excess = attempt(pages=[[document() for _ in range(101)]])
        self.assertEqual(excess.latest_attempt.failure_reason, "capacity_exceeded")
        self.assertEqual(excess.latest_attempt.counters.processed_count, 100)
        def poison():
            yield [document() for _ in range(101)]
            raise AssertionError("excess input was consumed")
        self.assertEqual(attempt(pages=poison()).latest_attempt.failure_reason, "capacity_exceeded")

    def test_document_byte_equality_and_excess(self):
        base = document()
        equal = AcquiredDocument(base.raw + b" " * (65_536 - len(base.raw)), base.context)
        self.assertEqual(attempt(pages=[[equal]]).latest_attempt.outcome, "success_nonempty")
        excess = AcquiredDocument(equal.raw + b" ", base.context)
        result = attempt(pages=[[excess]])
        self.assertEqual(result.latest_attempt.failure_reason, "oversized_document")
        self.assertEqual(result.latest_attempt.counters.raw_bytes, 0)

    def test_aggregate_document_and_byte_boundaries(self):
        base = document()
        small = AcquiredDocument(base.raw + b" " * (1048 - len(base.raw)), base.context)
        large = AcquiredDocument(base.raw + b" " * (1049 - len(base.raw)), base.context)
        def full_pages(extra=False):
            for page in range(100):
                yield [large if page * 100 + offset < 5760 else small for offset in range(100)]
            if extra:
                yield [small]
        equal = attempt(pages=full_pages(), evidence=proof(pages=100))
        self.assertEqual(equal.latest_attempt.counters.processed_count, 10_000)
        self.assertEqual(equal.latest_attempt.counters.raw_bytes, 10_485_760)
        self.assertEqual(equal.latest_attempt.outcome, "success_nonempty")
        excess = attempt(pages=full_pages(extra=True), evidence=proof(pages=100))
        self.assertEqual(excess.latest_attempt.failure_reason, "capacity_exceeded")
        self.assertEqual(excess.latest_attempt.counters.processed_count, 10_000)
        self.assertEqual(excess.latest_attempt.counters.raw_bytes, 10_485_760)
        # A single extra byte at the final document trips the cumulative cap first.
        def byte_excess_pages():
            for page in range(100):
                yield [AcquiredDocument(large.raw + b" ", large.context) if page == 99 and offset == 99 else
                       (large if page * 100 + offset < 5760 else small) for offset in range(100)]
        result = attempt(pages=byte_excess_pages(), evidence=proof(pages=100))
        self.assertEqual(result.latest_attempt.failure_reason, "capacity_exceeded")

    def test_generation_size_equality_and_excess(self):
        state = attempt()
        generation = state.generation
        size = len(canonical_json(generation.to_dict()))
        from app.imported_alerts import generation as generation_module
        with patch.object(generation_module, "MAX_GENERATION_BYTES", size):
            self.assertEqual(Generation.create(ID1, SCOPE, T0, generation.cursor_candidate, generation.alerts).content_digest,
                             generation.content_digest)
        with patch.object(generation_module, "MAX_GENERATION_BYTES", size - 1):
            self.assert_reason("capacity_exceeded", lambda: Generation.create(ID1, SCOPE, T0, generation.cursor_candidate, generation.alerts))
        self.assert_reason("capacity_exceeded", lambda: Generation.create(
            ID1, SCOPE, T0, generation.cursor_candidate, generation.alerts * 10_001))

    def test_actual_generation_record_count_boundary(self):
        base = attempt().generation
        prototype = base.alerts[0]
        alerts = []
        for index in range(10_000):
            source_id = f"record-{index:05d}"
            alerts.append(replace(prototype, source_event_id=source_id,
                                  canonical_event_id=canonical_event_id("wazuh_indexer", "wazuh-test-01", source_id)))
        ordered = tuple(sorted(alerts, key=lambda alert: (alert.event_at_utc, alert.canonical_event_id), reverse=True))
        equal = Generation.create(ID1, SCOPE, T0, base.cursor_candidate, ordered)
        self.assertEqual(equal.to_dict()["record_count"], 10_000)
        self.assert_reason("capacity_exceeded", lambda: Generation.create(
            ID1, SCOPE, T0, base.cursor_candidate, ordered + (prototype,)))

    def test_counter_validation_and_safe_error(self):
        self.assert_reason("capacity_exceeded", lambda: AttemptCounters(accepted_count=1))
        self.assert_reason("capacity_exceeded", lambda: AttemptCounters(rejected_count=0, conflict_count=1))
        self.assert_reason("capacity_exceeded", lambda: AttemptCounters(raw_bytes=10_485_761))
        self.assert_reason("invalid_trusted_context", lambda: AttemptRecord(
            "success_empty", "none", T0, AttemptCounters(accepted_count=1, processed_count=1)))
        secret = b'{"timestamp":"secret","rule":{}}'
        result = attempt(pages=[[AcquiredDocument(secret, document().context)]])
        self.assertNotIn("secret", str(result.latest_attempt.failure_reason))

    def test_reused_generation_id_blocks_publication(self):
        first = attempt()
        second = attempt(first, [[document("two")]],
                         proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID1)
        self.assertIs(second.generation, first.generation)
        self.assertIs(second.committed_cursor, first.committed_cursor)
        self.assertEqual(second.latest_attempt.failure_reason, "publication_error")
        self.assertEqual(second.last_successful_query_at_utc, T1)

    def test_direct_state_rejects_wrong_scope_health(self):
        wrong = HealthObservation("available", T0, "another-scope", "probe")
        self.assert_reason("invalid_trusted_context", lambda: ReferenceState(SCOPE, health_observation=wrong))
        self.assert_reason("invalid_trusted_context", lambda: ReferenceState(SCOPE).with_health(wrong))

    def test_success_record_rejects_rejected_documents(self):
        counts = AttemptCounters(rejected_count=1, processed_count=1)
        self.assert_reason("invalid_trusted_context", lambda: AttemptRecord("success_nonempty", "none", T0, counts))

    def test_unhashable_public_state_scalars_are_bounded_errors(self):
        self.assert_reason("invalid_trusted_context", lambda: AttemptRecord([], "none", T0))
        self.assert_reason("invalid_trusted_context", lambda: AttemptRecord("success_empty", {}, T0))
        self.assert_reason("invalid_trusted_context", lambda: HealthObservation([], T0, "scope-01", "probe"))
        self.assert_reason("invalid_trusted_context", lambda: process_attempt(
            ReferenceState(SCOPE), [], proof(pages=0), attempted_at_utc=T0,
            published_at_utc=T0, generation_id=ID1, source_failure=[]))

    def test_operational_iterator_interruption_preserves_pair(self):
        first = attempt()
        def interrupted():
            yield [document("two")]
            raise OSError("sensitive endpoint detail")
        result = attempt(first, interrupted(),
                         proof(start="2026-11-26T09:45:00.000000Z", complete=T1, pages=2),
                         attempted=T1, published=T1, generation_id=ID2)
        self.assertIs(result.generation, first.generation)
        self.assertIs(result.committed_cursor, first.committed_cursor)
        self.assertEqual(result.latest_attempt.failure_reason, "transport_error")
        self.assertEqual(result.latest_attempt.counters.accepted_count, 1)
        self.assertEqual(result.latest_attempt.counters.pages_received, 1)
        self.assertEqual(result.last_successful_query_at_utc, T0)
        self.assertNotIn("sensitive", str(result.latest_attempt.failure_reason))

    def test_document_iterator_eof_is_transport_failure(self):
        first = attempt()
        def interrupted_page():
            yield document("two")
            raise EOFError("private pagination detail")
        result = attempt(first, [interrupted_page()],
                         proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2)
        self.assertEqual(result.latest_attempt.failure_reason, "transport_error")
        self.assertEqual(result.latest_attempt.counters.processed_count, 1)
        self.assertIs(result.generation, first.generation)
        self.assertEqual(result.last_successful_query_at_utc, T0)

    def test_programming_iterator_error_is_not_masked(self):
        def broken_pages():
            raise RuntimeError("programming failure")
            yield []
        with self.assertRaises(RuntimeError):
            attempt(pages=broken_pages())

    def test_programming_iterator_type_and_value_errors_are_not_masked(self):
        for error_type in (TypeError, ValueError):
            def broken_pages():
                yield [document()]
                raise error_type("programming failure")
            with self.subTest(error_type=error_type), self.assertRaises(error_type):
                attempt(pages=broken_pages())

    def test_structurally_invalid_iterables_are_bounded(self):
        self.assertEqual(attempt(pages=42).latest_attempt.failure_reason, "malformed_document")
        self.assertEqual(attempt(pages=[None]).latest_attempt.failure_reason, "malformed_document")

    def test_fresh_generation_id_publishes_new_content(self):
        first = attempt()
        second = attempt(first, [[document("two")]],
                         proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                         attempted=T1, published=T1, generation_id=ID2)
        self.assertEqual(second.generation.generation_id, ID2)
        self.assertNotEqual(second.generation.content_digest, first.generation.content_digest)
        self.assertEqual(len(second.generation.alerts), 2)
        self.assertEqual(second.committed_cursor, second.generation.cursor_candidate)

    def test_event_time_is_not_abstract_completion_boundary(self):
        future_event = document("future", event_time="2026-11-26T10:04:00Z")
        state = attempt(pages=[[future_event]])
        self.assertEqual(state.latest_attempt.outcome, "success_nonempty")
        self.assertEqual(state.generation.alerts[0].event_at_utc, "2026-11-26T10:04:00.000000Z")
        self.assertEqual(state.committed_cursor.complete_through_utc, T0)

    def test_temporal_input_and_publication_regressions(self):
        first = attempt()
        self.assert_reason("invalid_trusted_context", lambda: attempt(
            first, [[]], proof(start="2026-11-26T09:45:00.000000Z", complete=T0),
            attempted="2026-11-26T09:59:59.000000Z", published=T0, generation_id=ID2))
        before_attempt = attempt(first, [[document("two")]],
                                 proof(start="2026-11-26T09:45:00.000000Z", complete=T1),
                                 attempted=T1, published=T0, generation_id=ID2)
        self.assertEqual(before_attempt.latest_attempt.failure_reason, "publication_error")
        self.assertIs(before_attempt.generation, first.generation)
        self.assertEqual(before_attempt.last_successful_query_at_utc, T1)
        prior_future_publication = attempt(published=T1)
        regressed = attempt(prior_future_publication, [[document("two")]],
                            proof(start="2026-11-26T09:45:00.000000Z", complete=T0),
                            attempted=T0, published=T0, generation_id=ID2)
        self.assertEqual(regressed.latest_attempt.failure_reason, "publication_error")
        self.assertIs(regressed.generation, prior_future_publication.generation)
        future_acquired = AcquiredDocument(document("late-acquisition").raw,
            TrustedAcquisitionContext("wazuh_indexer", "wazuh-test-01", "late-acquisition",
                                      datetime(2026, 11, 26, 10, 0, 1, tzinfo=timezone.utc), "imported"))
        rejected = attempt(pages=[[future_acquired]])
        self.assertEqual(rejected.latest_attempt.failure_reason, "malformed_document")
        self.assertIsNone(rejected.generation)
        incomplete = attempt(pages=[[]], evidence=proof(start=T1, complete=T0))
        self.assertEqual(incomplete.latest_attempt.failure_reason, "cursor_unverifiable")


if __name__ == "__main__":
    unittest.main()
