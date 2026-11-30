"""Immutable latest-attempt and publication views for the offline model."""

from dataclasses import dataclass

from .errors import ContractError
from .generation import Cursor, Generation, QueryScope, REPLAY_OVERLAP_SECONDS
from .models import _instance
from .wire import canonical_timestamp

OUTCOMES = frozenset({"never_attempted", "success_empty", "success_nonempty", "authorization_error", "transport_error", "invalid_data", "unsupported_schema", "capacity_exceeded", "retention_gap", "cursor_unverifiable", "publication_error"})
FAILURES = frozenset({"none", "authorization_error", "transport_error", "malformed_document", "oversized_document", "identity_conflict", "capacity_exceeded", "retention_gap", "cursor_unverifiable", "publication_error"})
OUTCOME_REASONS = {
    "never_attempted": frozenset({"none"}),
    "success_empty": frozenset({"none"}),
    "success_nonempty": frozenset({"none"}),
    "authorization_error": frozenset({"authorization_error"}),
    "transport_error": frozenset({"transport_error"}),
    "invalid_data": frozenset({"malformed_document", "oversized_document", "identity_conflict"}),
    "unsupported_schema": frozenset({"malformed_document"}),
    "capacity_exceeded": frozenset({"capacity_exceeded"}),
    "retention_gap": frozenset({"retention_gap"}),
    "cursor_unverifiable": frozenset({"cursor_unverifiable"}),
    "publication_error": frozenset({"publication_error"}),
}


@dataclass(frozen=True)
class AttemptCounters:
    accepted_count: int = 0
    rejected_count: int = 0
    duplicate_count: int = 0
    conflict_count: int = 0
    processed_count: int = 0
    pages_received: int = 0
    raw_bytes: int = 0

    def __post_init__(self):
        fields = (self.accepted_count, self.rejected_count, self.duplicate_count,
                  self.conflict_count, self.processed_count, self.pages_received, self.raw_bytes)
        if (any(type(value) is not int or value < 0 for value in fields) or
                self.processed_count != self.accepted_count + self.rejected_count + self.duplicate_count or
                self.conflict_count > self.rejected_count or self.processed_count > 10_000 or
                self.pages_received > 100 or self.raw_bytes > 10_485_760):
            raise ContractError("capacity_exceeded")

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class AttemptRecord:
    outcome: str = "never_attempted"
    failure_reason: str = "none"
    attempted_at_utc: str | None = None
    counters: AttemptCounters = AttemptCounters()

    def __post_init__(self):
        if (type(self.outcome) is not str or type(self.failure_reason) is not str or
                self.outcome not in OUTCOMES or self.failure_reason not in FAILURES or
                self.failure_reason not in OUTCOME_REASONS[self.outcome] or
                type(self.counters) is not AttemptCounters or
                (self.outcome == "never_attempted") != (self.attempted_at_utc is None) or
                (self.outcome == "never_attempted" and self.counters != AttemptCounters()) or
                (self.outcome == "success_empty" and self.counters.processed_count != 0) or
                (self.outcome == "success_nonempty" and
                 (self.counters.processed_count == 0 or self.counters.accepted_count + self.counters.duplicate_count == 0)) or
                (self.outcome in {"success_empty", "success_nonempty"} and
                 (self.counters.rejected_count != 0 or self.counters.conflict_count != 0))):
            raise ContractError("invalid_trusted_context")
        if self.attempted_at_utc is not None:
            canonical_timestamp(self.attempted_at_utc)


@dataclass(frozen=True)
class HealthObservation:
    value: str
    observed_at_utc: str
    scope_id: str
    method: str

    def __post_init__(self):
        if type(self.value) is not str or self.value not in {"available", "unavailable"}:
            raise ContractError("invalid_trusted_context")
        try:
            _instance(self.scope_id)
            _instance(self.method)
        except ContractError:
            raise ContractError("invalid_trusted_context") from None
        canonical_timestamp(self.observed_at_utc)


@dataclass(frozen=True)
class ReferenceState:
    scope: QueryScope
    generation: Generation | None = None
    committed_cursor: Cursor | None = None
    latest_attempt: AttemptRecord = AttemptRecord()
    last_successful_query_at_utc: str | None = None
    health_observation: HealthObservation | None = None

    def __post_init__(self):
        if type(self.scope) is not QueryScope or type(self.latest_attempt) is not AttemptRecord:
            raise ContractError("invalid_generation")
        if (self.generation is None) != (self.committed_cursor is None):
            raise ContractError("invalid_generation")
        if self.generation is not None:
            if (type(self.generation) is not Generation or type(self.committed_cursor) is not Cursor or
                    self.generation.scope != self.scope or self.generation.cursor_candidate != self.committed_cursor):
                raise ContractError("invalid_generation")
        if self.last_successful_query_at_utc is not None:
            canonical_timestamp(self.last_successful_query_at_utc)
        if (self.health_observation is not None and
                (type(self.health_observation) is not HealthObservation or
                 self.health_observation.scope_id != self.scope.query_scope_id)):
            raise ContractError("invalid_trusted_context")

    def with_health(self, observation: HealthObservation):
        if type(observation) is not HealthObservation or observation.scope_id != self.scope.query_scope_id:
            raise ContractError("invalid_trusted_context")
        return ReferenceState(self.scope, self.generation, self.committed_cursor,
                              self.latest_attempt, self.last_successful_query_at_utc, observation)

    def source_state_at(self, evaluated_at_utc: str) -> dict:
        evaluated = canonical_timestamp(evaluated_at_utc)
        if self.generation is None:
            freshness, publication_reason = "unavailable", "no_generation"
        else:
            age = (evaluated - canonical_timestamp(self.generation.published_at_utc)).total_seconds()
            if age < -60:
                freshness, publication_reason = "unavailable", "publication_clock_skew"
            elif age <= 900:
                freshness, publication_reason = "current", "none"
            else:
                freshness, publication_reason = "stale", "stale_publication"
        health = self.health_observation
        return {
            "schema_version": 1, **self.scope.to_dict(),
            "acquisition_outcome": self.latest_attempt.outcome,
            "acquisition_failure_reason": self.latest_attempt.failure_reason,
            "last_attempt_at_utc": self.latest_attempt.attempted_at_utc,
            "last_successful_query_at_utc": self.last_successful_query_at_utc,
            "last_publication_at_utc": self.generation.published_at_utc if self.generation else None,
            "generation_id": self.generation.generation_id if self.generation else None,
            "committed_complete_through_utc": self.committed_cursor.complete_through_utc if self.committed_cursor else None,
            "replay_overlap_seconds": REPLAY_OVERLAP_SECONDS,
            **self.latest_attempt.counters.to_dict(),
            "publication_freshness": freshness,
            "publication_reason": publication_reason,
            "source_health": health.value if health else "unknown",
            "source_health_observed_at_utc": health.observed_at_utc if health else None,
            "source_health_scope_id": health.scope_id if health else None,
            "source_health_method": health.method if health else None,
        }
