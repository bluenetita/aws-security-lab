"""Bounded, value-free failures for offline imported-alert validation."""

from typing import Literal

ErrorCode = Literal[
    "oversized_document", "invalid_json", "invalid_json_number",
    "invalid_json_string", "invalid_json_structure", "source_override",
    "invalid_source_document", "invalid_trusted_context",
    "invalid_canonical_envelope", "invalid_required_field",
    "invalid_timestamp", "future_event_time", "invalid_identity",
    "invalid_normalization",
    "invalid_generation", "capacity_exceeded", "identity_conflict",
    "retention_gap", "cursor_unverifiable", "publication_error",
]

ERROR_CODES = frozenset({
    "oversized_document", "invalid_json", "invalid_json_number",
    "invalid_json_string", "invalid_json_structure", "source_override",
    "invalid_source_document", "invalid_trusted_context",
    "invalid_canonical_envelope", "invalid_required_field",
    "invalid_timestamp", "future_event_time", "invalid_identity",
    "invalid_normalization",
    "invalid_generation", "capacity_exceeded", "identity_conflict",
    "retention_gap", "cursor_unverifiable", "publication_error",
})


class ContractError(ValueError):
    """A safe code without source values or exception details."""

    def __init__(self, code: ErrorCode):
        if code not in ERROR_CODES:
            raise ValueError("Unknown contract error code")
        self.code = code
        super().__init__(code)
