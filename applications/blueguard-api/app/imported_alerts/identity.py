"""Source-independent v1 identity and accepted-content fingerprinting."""

import hashlib
import re

from .errors import ContractError
from .wire import canonical_json, validate_text

IDENTITY_DOMAIN = b"BlueGuard\x00ImportedAlertIdentity\x00"
SEMANTIC_DOMAIN = b"BlueGuard\x00ImportedAlertSemantic\x00"
_INSTANCE = re.compile(r"^[a-z0-9][a-z0-9._-]*$", re.ASCII)


def identity_bytes(source_type: str, source_instance_id: str,
                   source_event_id: str) -> bytes:
    if source_type != "wazuh_indexer":
        raise ContractError("invalid_identity")
    validate_text(source_type, 64, ascii_only=True)
    validate_text(source_instance_id, 64, ascii_only=True)
    if _INSTANCE.fullmatch(source_instance_id) is None:
        raise ContractError("invalid_identity")
    validate_text(source_event_id, 256)
    result = bytearray(IDENTITY_DOMAIN + b"\x01\x03")
    for value in (source_type, source_instance_id, source_event_id):
        encoded = value.encode("utf-8", "strict")
        result.extend(len(encoded).to_bytes(4, "big"))
        result.extend(encoded)
    return bytes(result)


def canonical_event_id(source_type: str, source_instance_id: str,
                       source_event_id: str) -> str:
    return "bgid1_" + hashlib.sha256(identity_bytes(
        source_type, source_instance_id, source_event_id
    )).hexdigest()


def semantic_fingerprint(semantic_projection: dict) -> str:
    return hashlib.sha256(
        SEMANTIC_DOMAIN + b"\x01" + canonical_json(semantic_projection)
    ).hexdigest()
