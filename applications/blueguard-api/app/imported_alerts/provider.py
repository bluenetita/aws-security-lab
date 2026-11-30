"""Read-only HTTP dependency boundary; runtime has no imported source configured."""

from datetime import datetime, timezone

from .state import ReferenceState


def get_imported_state() -> ReferenceState | None:
    """Return one immutable state for a request; no runtime publisher exists."""
    return None


def get_evaluation_time() -> datetime:
    """Supply a trusted evaluation clock, overridable by offline API tests."""
    return datetime.now(timezone.utc)
