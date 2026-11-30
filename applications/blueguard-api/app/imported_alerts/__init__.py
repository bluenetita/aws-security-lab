"""Offline imported-alert contract; no route, storage, or live client."""

from .errors import ContractError
from .acquisition import AcquiredDocument, TrustedCompletenessEvidence, process_attempt
from .generation import Cursor, Generation, QueryScope
from .identity import canonical_event_id, identity_bytes
from .models import CanonicalAlert, TrustedAcquisitionContext
from .normalize import normalize_wazuh_fixture
from .state import AttemptCounters, AttemptRecord, HealthObservation, ReferenceState
from .wire import parse_bounded_json

__all__ = [
    "AcquiredDocument", "AttemptCounters", "AttemptRecord", "CanonicalAlert",
    "ContractError", "Cursor", "Generation", "HealthObservation", "QueryScope",
    "ReferenceState", "TrustedAcquisitionContext", "TrustedCompletenessEvidence",
    "canonical_event_id", "identity_bytes", "normalize_wazuh_fixture",
    "parse_bounded_json", "process_attempt",
]
