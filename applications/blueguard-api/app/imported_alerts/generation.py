"""Immutable, bounded generation and abstract complete-window cursor."""

import hashlib
import uuid
from dataclasses import dataclass
from datetime import timedelta

from .errors import ContractError
from .models import CanonicalAlert, _instance
from .wire import canonical_json, canonical_timestamp, format_timestamp

MAX_GENERATION_BYTES = 10_485_760
MAX_GENERATION_RECORDS = 10_000
REPLAY_OVERLAP_SECONDS = 900


@dataclass(frozen=True)
class QueryScope:
    source_type: str
    source_instance_id: str
    query_scope_id: str

    def __post_init__(self):
        if type(self.source_type) is not str or self.source_type != "wazuh_indexer":
            raise ContractError("invalid_trusted_context")
        try:
            _instance(self.source_instance_id)
            _instance(self.query_scope_id)
        except ContractError:
            raise ContractError("invalid_trusted_context") from None

    def to_dict(self) -> dict:
        return {
            "source_type": self.source_type,
            "source_instance_id": self.source_instance_id,
            "query_scope_id": self.query_scope_id,
        }


@dataclass(frozen=True)
class Cursor:
    scope: QueryScope
    complete_through_utc: str
    replay_from_utc: str

    def __post_init__(self):
        if type(self.scope) is not QueryScope:
            raise ContractError("cursor_unverifiable")
        complete = canonical_timestamp(self.complete_through_utc)
        replay = canonical_timestamp(self.replay_from_utc)
        if complete - replay != timedelta(seconds=REPLAY_OVERLAP_SECONDS):
            raise ContractError("cursor_unverifiable")

    @classmethod
    def from_complete_boundary(cls, scope: QueryScope, complete_through_utc: str):
        complete = canonical_timestamp(complete_through_utc)
        try:
            replay = complete - timedelta(seconds=REPLAY_OVERLAP_SECONDS)
        except OverflowError:
            raise ContractError("cursor_unverifiable") from None
        return cls(scope, complete_through_utc, format_timestamp(replay))

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            **self.scope.to_dict(),
            "complete_through_utc": self.complete_through_utc,
            "replay_from_utc": self.replay_from_utc,
        }


def _generation_id(value: object) -> str:
    if type(value) is not str or len(value) != 36:
        raise ContractError("invalid_generation")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise ContractError("invalid_generation") from None
    if parsed.version != 4 or str(parsed) != value:
        raise ContractError("invalid_generation")
    return value


@dataclass(frozen=True)
class Generation:
    generation_id: str
    scope: QueryScope
    published_at_utc: str
    cursor_candidate: Cursor
    alerts: tuple[CanonicalAlert, ...]
    content_digest: str

    def __post_init__(self):
        _generation_id(self.generation_id)
        if type(self.scope) is not QueryScope or type(self.cursor_candidate) is not Cursor:
            raise ContractError("invalid_generation")
        if self.cursor_candidate.scope != self.scope:
            raise ContractError("invalid_generation")
        canonical_timestamp(self.published_at_utc)
        if type(self.alerts) is not tuple or len(self.alerts) > MAX_GENERATION_RECORDS:
            raise ContractError("capacity_exceeded")
        ids = set()
        prior_key = None
        for alert in self.alerts:
            if type(alert) is not CanonicalAlert or alert.provenance != "imported":
                raise ContractError("invalid_generation")
            if (alert.source_type != self.scope.source_type or
                    alert.source_instance_id != self.scope.source_instance_id or
                    alert.canonical_event_id in ids):
                raise ContractError("invalid_generation")
            ids.add(alert.canonical_event_id)
            key = (alert.event_at_utc, alert.canonical_event_id)
            if prior_key is not None and key > prior_key:
                raise ContractError("invalid_generation")
            prior_key = key
        expected = "sha256:" + hashlib.sha256(canonical_json(self.body_dict())).hexdigest()
        if type(self.content_digest) is not str or self.content_digest != expected:
            raise ContractError("invalid_generation")
        if len(canonical_json(self.to_dict())) > MAX_GENERATION_BYTES:
            raise ContractError("capacity_exceeded")

    @classmethod
    def create(cls, generation_id: str, scope: QueryScope, published_at_utc: str,
               cursor_candidate: Cursor, alerts: tuple[CanonicalAlert, ...]):
        _generation_id(generation_id)
        if (type(scope) is not QueryScope or type(cursor_candidate) is not Cursor or
                cursor_candidate.scope != scope or type(alerts) is not tuple):
            raise ContractError("invalid_generation")
        canonical_timestamp(published_at_utc)
        if len(alerts) > MAX_GENERATION_RECORDS:
            raise ContractError("capacity_exceeded")
        if any(type(alert) is not CanonicalAlert for alert in alerts):
            raise ContractError("invalid_generation")
        body = {
            "schema_version": 1,
            "generation_id": generation_id,
            **scope.to_dict(),
            "published_at_utc": published_at_utc,
            "record_count": len(alerts),
            "cursor_candidate": cursor_candidate.to_dict(),
            "alerts": [alert.to_dict() for alert in alerts],
        }
        digest = "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()
        return cls(generation_id, scope, published_at_utc, cursor_candidate,
                   alerts, digest)

    def body_dict(self) -> dict:
        return {
            "schema_version": 1,
            "generation_id": self.generation_id,
            **self.scope.to_dict(),
            "published_at_utc": self.published_at_utc,
            "record_count": len(self.alerts),
            "cursor_candidate": self.cursor_candidate.to_dict(),
            "alerts": [alert.to_dict() for alert in self.alerts],
        }

    def to_dict(self) -> dict:
        return {**self.body_dict(), "content_digest": self.content_digest}
