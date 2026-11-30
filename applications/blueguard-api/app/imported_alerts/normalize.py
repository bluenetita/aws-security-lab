"""Offline normalization of independently authored Wazuh-shaped fixtures."""

from .errors import ContractError
from .identity import canonical_event_id
from .models import CanonicalAlert, TrustedAcquisitionContext, _severity
from .wire import (
    format_timestamp, parse_bounded_json, parse_timestamp, source_ip,
    source_port, source_protocol, validate_text,
)

_TRUSTED_KEYS = frozenset({
    "schema_version", "source_type", "source_instance_id", "source_event_id",
    "canonical_event_id", "acquired_at_utc", "provenance",
    "normalization_policy_version", "normalized_severity", "quality_ref",
})
_NETWORK_INPUTS = {
    "src_ip": ("source_ip", source_ip, "invalid_network_source_ip"),
    "dest_ip": ("destination_ip", source_ip, "invalid_network_destination_ip"),
    "src_port": ("source_port", source_port, "invalid_network_source_port"),
    "dest_port": ("destination_port", source_port, "invalid_network_destination_port"),
    "dest_proto": ("protocol", source_protocol, "invalid_network_protocol"),
}


def _reject_context_claims(value: object) -> None:
    if type(value) is dict:
        if _TRUSTED_KEYS.intersection(value):
            raise ContractError("source_override")
        for child in value.values():
            _reject_context_claims(child)
    elif type(value) is list:
        for child in value:
            _reject_context_claims(child)


def _optional_text(value: object, limit: int, *, max_chars: int | None = None):
    if value is None:
        return None, False
    try:
        return validate_text(value, limit, max_chars=max_chars), False
    except ContractError:
        return None, True


def normalize_wazuh_fixture(raw: bytes, context: TrustedAcquisitionContext) -> CanonicalAlert:
    """Normalize one bounded synthetic fixture; this is not a live Wazuh adapter."""
    if type(context) is not TrustedAcquisitionContext:
        raise ContractError("invalid_trusted_context")
    document = parse_bounded_json(raw)
    _reject_context_claims(document)
    rule = document.get("rule")
    if type(rule) is not dict:
        raise ContractError("invalid_source_document")
    try:
        rule_id = validate_text(rule.get("id"), 80)
        event_at = format_timestamp(parse_timestamp(document.get("timestamp")))
    except ContractError:
        raise ContractError("invalid_source_document") from None

    reasons = []
    level = rule.get("level")
    if level is None:
        original = None
        reasons.append("missing_original_severity")
    elif type(level) is not int or not 0 <= level <= 16:
        original = None
        reasons.append("invalid_original_severity")
    else:
        original = {"scale": "wazuh_rule_level", "value": level}

    summary, bad_summary = _optional_text(rule.get("description"), 2048, max_chars=512)
    if bad_summary:
        reasons.append("invalid_summary")

    agent_id = None
    agent = document.get("agent")
    if agent is not None:
        if type(agent) is not dict:
            reasons.append("invalid_agent_id")
        else:
            agent_id, bad_agent = _optional_text(agent.get("id"), 80)
            if bad_agent:
                reasons.append("invalid_agent_id")

    network = {}
    data = document.get("data")
    if data is not None:
        if type(data) is not dict:
            raise ContractError("invalid_source_document")
        for input_name, (output_name, converter, reason) in _NETWORK_INPUTS.items():
            candidate = data.get(input_name)
            if candidate is None:
                continue
            try:
                network[output_name] = converter(candidate)
            except ContractError:
                reasons.append(reason)

    mapped = {
        "schema_version": 1,
        "source_type": context.source_type,
        "source_instance_id": context.source_instance_id,
        "source_event_id": context.source_event_id,
        "canonical_event_id": canonical_event_id(
            context.source_type, context.source_instance_id, context.source_event_id
        ),
        "rule_id": rule_id,
        "event_at_utc": event_at,
        "source_ingested_at_utc": None,
        "acquired_at_utc": context.acquired_wire,
        "original_severity": original,
        "normalization_policy_version": "wazuh-level-v1",
        "normalized_severity": _severity(level if original is not None else None),
        "summary": summary,
        "provenance": context.provenance,
        "agent_id": agent_id,
        "network": network or None,
        "confidence": None,
        "quality_ref": None,
        "source_ref": None,
        "normalization_reasons": sorted(set(reasons)),
    }
    return CanonicalAlert.from_mapping(mapped, context)
