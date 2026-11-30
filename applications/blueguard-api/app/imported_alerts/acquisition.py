"""Bounded, pure logical acquisition and publication transition."""

from collections.abc import Iterable
from dataclasses import dataclass

from .errors import ContractError
from .generation import Cursor, Generation, QueryScope, MAX_GENERATION_RECORDS
from .models import TrustedAcquisitionContext
from .normalize import normalize_wazuh_fixture
from .state import AttemptCounters, AttemptRecord, ReferenceState
from .wire import canonical_timestamp

MAX_PAGES = 100
MAX_DOCUMENTS_PER_PAGE = 100
MAX_DOCUMENTS = 10_000
MAX_RAW_BYTES = 10_485_760
MAX_DOCUMENT_BYTES = 65_536


@dataclass(frozen=True)
class AcquiredDocument:
    raw: bytes
    context: TrustedAcquisitionContext

    def __post_init__(self):
        if type(self.raw) is not bytes or type(self.context) is not TrustedAcquisitionContext:
            raise ContractError("invalid_trusted_context")


@dataclass(frozen=True)
class TrustedCompletenessEvidence:
    scope: QueryScope
    query_started_at_utc: str
    complete_through_utc: str
    expected_pages: int
    all_pages_received: bool
    stable_view: bool
    ordering_verified: bool
    retention_gap: bool

    def __post_init__(self):
        if (type(self.scope) is not QueryScope or type(self.expected_pages) is not int or
                not 0 <= self.expected_pages <= MAX_PAGES or
                any(type(getattr(self, name)) is not bool for name in (
                    "all_pages_received", "stable_view", "ordering_verified", "retention_gap"))):
            raise ContractError("cursor_unverifiable")
        canonical_timestamp(self.query_started_at_utc)
        canonical_timestamp(self.complete_through_utc)


def process_attempt(state: ReferenceState, pages: Iterable[Iterable[AcquiredDocument]],
                    evidence: TrustedCompletenessEvidence | None, *,
                    attempted_at_utc: str, published_at_utc: str,
                    generation_id: str, fail_before_commit: bool = False,
                    source_failure: str | None = None) -> ReferenceState:
    """Return one immutable state; no external IO or persistent commit is performed."""
    if type(state) is not ReferenceState:
        raise ContractError("invalid_trusted_context")
    attempted = canonical_timestamp(attempted_at_utc)
    published = canonical_timestamp(published_at_utc)
    if (type(fail_before_commit) is not bool or
            (source_failure is not None and
             (type(source_failure) is not str or source_failure not in {"authorization_error", "transport_error"}))):
        raise ContractError("invalid_trusted_context")
    if ((state.latest_attempt.attempted_at_utc is not None and
         attempted < canonical_timestamp(state.latest_attempt.attempted_at_utc)) or
            (state.last_successful_query_at_utc is not None and
             attempted < canonical_timestamp(state.last_successful_query_at_utc))):
        raise ContractError("invalid_trusted_context")
    accepted = rejected = duplicate = conflicts = processed = page_count = raw_bytes = 0
    seen = {alert.canonical_event_id: alert for alert in state.generation.alerts} if state.generation else {}

    def counters():
        return AttemptCounters(accepted, rejected, duplicate, conflicts, processed, page_count, raw_bytes)

    def return_failure(outcome, reason, *, complete=False):
        return ReferenceState(
            state.scope, state.generation, state.committed_cursor,
            AttemptRecord(outcome, reason, attempted_at_utc, counters()),
            attempted_at_utc if complete else state.last_successful_query_at_utc,
            state.health_observation,
        )

    if source_failure is not None:
        return return_failure(source_failure, source_failure)
    if not isinstance(pages, Iterable):
        return return_failure("invalid_data", "malformed_document")

    try:
        for page in pages:
            if page_count >= MAX_PAGES:
                return return_failure("capacity_exceeded", "capacity_exceeded")
            page_count += 1
            if not isinstance(page, Iterable):
                return return_failure("invalid_data", "malformed_document")
            page_documents = 0
            for document in page:
                if page_documents >= MAX_DOCUMENTS_PER_PAGE or processed >= MAX_DOCUMENTS:
                    return return_failure("capacity_exceeded", "capacity_exceeded")
                page_documents += 1
                if type(document) is not AcquiredDocument:
                    rejected += 1
                    processed += 1
                    return return_failure("invalid_data", "malformed_document")
                if len(document.raw) > MAX_DOCUMENT_BYTES:
                    rejected += 1
                    processed += 1
                    return return_failure("invalid_data", "oversized_document")
                if raw_bytes + len(document.raw) > MAX_RAW_BYTES:
                    return return_failure("capacity_exceeded", "capacity_exceeded")
                raw_bytes += len(document.raw)
                context = document.context
                if canonical_timestamp(context.acquired_wire) > attempted:
                    rejected += 1
                    processed += 1
                    return return_failure("invalid_data", "malformed_document")
                if (context.provenance != "imported" or context.source_type != state.scope.source_type or
                        context.source_instance_id != state.scope.source_instance_id):
                    rejected += 1
                    processed += 1
                    return return_failure("invalid_data", "malformed_document")
                try:
                    alert = normalize_wazuh_fixture(document.raw, context)
                except ContractError as error:
                    rejected += 1
                    processed += 1
                    reason = "oversized_document" if error.code == "oversized_document" else "malformed_document"
                    return return_failure("invalid_data", reason)
                prior = seen.get(alert.canonical_event_id)
                if prior is not None:
                    processed += 1
                    if prior.semantic_fingerprint() == alert.semantic_fingerprint():
                        duplicate += 1
                        continue
                    rejected += 1
                    conflicts += 1
                    return return_failure("invalid_data", "identity_conflict")
                if len(seen) >= MAX_GENERATION_RECORDS:
                    return return_failure("capacity_exceeded", "capacity_exceeded")
                seen[alert.canonical_event_id] = alert
                accepted += 1
                processed += 1
    except (OSError, EOFError):
        return return_failure("transport_error", "transport_error")

    if type(evidence) is not TrustedCompletenessEvidence or evidence.scope != state.scope:
        return return_failure("cursor_unverifiable", "cursor_unverifiable")
    if evidence.retention_gap:
        return return_failure("retention_gap", "retention_gap")
    if (not evidence.all_pages_received or not evidence.stable_view or
            not evidence.ordering_verified or evidence.expected_pages != page_count):
        return return_failure("cursor_unverifiable", "cursor_unverifiable")
    start = canonical_timestamp(evidence.query_started_at_utc)
    complete_through = canonical_timestamp(evidence.complete_through_utc)
    if start > complete_through or complete_through > attempted:
        return return_failure("cursor_unverifiable", "cursor_unverifiable")
    if state.committed_cursor is not None:
        if start > canonical_timestamp(state.committed_cursor.replay_from_utc):
            return return_failure("retention_gap", "retention_gap")
        if complete_through < canonical_timestamp(state.committed_cursor.complete_through_utc):
            return return_failure("cursor_unverifiable", "cursor_unverifiable")

    outcome = "success_nonempty" if processed else "success_empty"
    if ((state.generation is not None and generation_id == state.generation.generation_id) or
            published < attempted or
            (state.generation is not None and
             published < canonical_timestamp(state.generation.published_at_utc))):
        return return_failure("publication_error", "publication_error", complete=True)
    try:
        candidate_cursor = Cursor.from_complete_boundary(state.scope, evidence.complete_through_utc)
        alerts = tuple(sorted(seen.values(), key=lambda alert: (alert.event_at_utc, alert.canonical_event_id), reverse=True))
        candidate = Generation.create(generation_id, state.scope, published_at_utc, candidate_cursor, alerts)
    except ContractError as error:
        reason = "capacity_exceeded" if error.code == "capacity_exceeded" else "publication_error"
        outcome_error = "capacity_exceeded" if reason == "capacity_exceeded" else "publication_error"
        return return_failure(outcome_error, reason, complete=True)
    if fail_before_commit:
        return return_failure("publication_error", "publication_error", complete=True)
    return ReferenceState(
        state.scope, candidate, candidate_cursor,
        AttemptRecord(outcome, "none", attempted_at_utc, counters()),
        attempted_at_utc, state.health_observation,
    )
