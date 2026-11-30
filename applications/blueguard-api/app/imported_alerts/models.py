"""Strict immutable canonical alert and trusted acquisition context."""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from .errors import ContractError
from .identity import canonical_event_id, semantic_fingerprint
from .wire import (
    canonical_ip, canonical_json, canonical_port, canonical_protocol,
    canonical_timestamp, format_timestamp, validate_text,
)

INSTANCE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$", re.ASCII)
IDENTITY_PATTERN = re.compile(r"^bgid1_[0-9a-f]{64}$", re.ASCII)
POLICY_VERSION = "wazuh-level-v1"
PROVENANCE = frozenset({"imported", "synthetic", "replayed_fixture"})
REASONS = frozenset({
    "invalid_source_ingested_time", "missing_original_severity",
    "invalid_original_severity", "invalid_summary", "invalid_agent_id",
    "invalid_network_source_ip", "invalid_network_destination_ip",
    "invalid_network_source_port", "invalid_network_destination_port",
    "invalid_network_protocol",
})
NormalizationReason = Literal[
    "invalid_source_ingested_time", "missing_original_severity",
    "invalid_original_severity", "invalid_summary", "invalid_agent_id",
    "invalid_network_source_ip", "invalid_network_destination_ip",
    "invalid_network_source_port", "invalid_network_destination_port",
    "invalid_network_protocol",
]
NETWORK_FIELDS = frozenset({
    "source_ip", "destination_ip", "source_port", "destination_port", "protocol",
})
ALERT_FIELDS = frozenset({
    "schema_version", "source_type", "source_instance_id", "source_event_id",
    "canonical_event_id", "rule_id", "event_at_utc", "source_ingested_at_utc",
    "acquired_at_utc", "original_severity", "normalization_policy_version",
    "normalized_severity", "summary", "provenance", "agent_id", "network",
    "confidence", "quality_ref", "source_ref", "normalization_reasons",
})


def _instance(value: object) -> str:
    result = validate_text(value, 64, ascii_only=True)
    if INSTANCE_PATTERN.fullmatch(result) is None:
        raise ContractError("invalid_required_field")
    return result


def _severity(level: int | None) -> str:
    if level is None:
        return "unknown"
    if level <= 5:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 14:
        return "high"
    return "critical"


@dataclass(frozen=True)
class TrustedAcquisitionContext:
    """Values supplied beside source bytes by a trusted offline acquisition path."""

    source_type: str
    source_instance_id: str
    source_event_id: str
    acquired_at_utc: datetime
    provenance: str

    def __post_init__(self):
        try:
            if (type(self.source_type) is not str or self.source_type != "wazuh_indexer" or
                    type(self.provenance) is not str or self.provenance not in PROVENANCE):
                raise ContractError("invalid_trusted_context")
            _instance(self.source_instance_id)
            validate_text(self.source_event_id, 256)
            format_timestamp(self.acquired_at_utc)
        except ContractError:
            raise ContractError("invalid_trusted_context") from None

    @property
    def acquired_wire(self) -> str:
        return format_timestamp(self.acquired_at_utc)


@dataclass(frozen=True)
class OriginalSeverity:
    scale: str
    value: int

    def __post_init__(self):
        if self.scale != "wazuh_rule_level" or type(self.value) is not int or not 0 <= self.value <= 16:
            raise ContractError("invalid_canonical_envelope")

    def to_dict(self) -> dict:
        return {"scale": self.scale, "value": self.value}


@dataclass(frozen=True)
class NetworkContext:
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None

    def __post_init__(self):
        if all(getattr(self, name) is None for name in NETWORK_FIELDS):
            raise ContractError("invalid_canonical_envelope")
        for name in ("source_ip", "destination_ip"):
            value = getattr(self, name)
            if value is not None:
                canonical_ip(value)
        for name in ("source_port", "destination_port"):
            value = getattr(self, name)
            if value is not None:
                canonical_port(value)
        if self.protocol is not None:
            canonical_protocol(self.protocol)

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in (
            "source_ip", "destination_ip", "source_port", "destination_port", "protocol"
        ) if getattr(self, name) is not None}


@dataclass(frozen=True)
class CanonicalAlert:
    schema_version: int
    source_type: str
    source_instance_id: str
    source_event_id: str
    canonical_event_id: str
    rule_id: str
    event_at_utc: str
    source_ingested_at_utc: str | None
    acquired_at_utc: str
    original_severity: OriginalSeverity | None
    normalization_policy_version: str
    normalized_severity: str
    summary: str | None
    provenance: str
    agent_id: str | None
    network: NetworkContext | None
    confidence: None
    quality_ref: None
    source_ref: None
    normalization_reasons: tuple[NormalizationReason, ...]

    def __post_init__(self):
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ContractError("invalid_canonical_envelope")
        if (type(self.source_type) is not str or self.source_type != "wazuh_indexer" or
                type(self.provenance) is not str or self.provenance not in PROVENANCE):
            raise ContractError("invalid_canonical_envelope")
        _instance(self.source_instance_id)
        validate_text(self.source_event_id, 256)
        validate_text(self.rule_id, 80)
        if (type(self.canonical_event_id) is not str or
                IDENTITY_PATTERN.fullmatch(self.canonical_event_id) is None or
                self.canonical_event_id != canonical_event_id(
                    self.source_type, self.source_instance_id, self.source_event_id
                )):
            raise ContractError("invalid_identity")
        event_time = canonical_timestamp(self.event_at_utc)
        acquired = canonical_timestamp(self.acquired_at_utc)
        if (event_time - acquired).total_seconds() > 300:
            raise ContractError("future_event_time")
        if self.source_ingested_at_utc is not None:
            source_ingested = canonical_timestamp(self.source_ingested_at_utc)
            if (source_ingested - acquired).total_seconds() > 300:
                raise ContractError("invalid_canonical_envelope")
        if self.original_severity is not None and type(self.original_severity) is not OriginalSeverity:
            raise ContractError("invalid_canonical_envelope")
        if self.normalization_policy_version != POLICY_VERSION:
            raise ContractError("invalid_normalization")
        if self.normalized_severity != _severity(
                self.original_severity.value if self.original_severity is not None else None):
            raise ContractError("invalid_normalization")
        if self.summary is not None:
            validate_text(self.summary, 2048, max_chars=512)
        if self.agent_id is not None:
            validate_text(self.agent_id, 80)
        if self.network is not None and type(self.network) is not NetworkContext:
            raise ContractError("invalid_canonical_envelope")
        if self.confidence is not None or self.quality_ref is not None or self.source_ref is not None:
            raise ContractError("invalid_canonical_envelope")
        if (type(self.normalization_reasons) is not tuple or
                len(self.normalization_reasons) > 16 or
                any(type(reason) is not str or reason not in REASONS
                    for reason in self.normalization_reasons) or
                tuple(sorted(set(self.normalization_reasons))) != self.normalization_reasons):
            raise ContractError("invalid_normalization")
        severity_reasons = {"missing_original_severity", "invalid_original_severity"}
        present = severity_reasons.intersection(self.normalization_reasons)
        if ((self.original_severity is None and len(present) != 1) or
                (self.original_severity is not None and present)):
            raise ContractError("invalid_normalization")
        if ((self.summary is not None and "invalid_summary" in self.normalization_reasons) or
                (self.agent_id is not None and "invalid_agent_id" in self.normalization_reasons)):
            raise ContractError("invalid_normalization")
        if (self.source_ingested_at_utc is not None and
                "invalid_source_ingested_time" in self.normalization_reasons):
            raise ContractError("invalid_normalization")
        for name in NETWORK_FIELDS:
            reason = "invalid_network_" + name
            if (self.network is not None and getattr(self.network, name) is not None and
                    reason in self.normalization_reasons):
                raise ContractError("invalid_normalization")

    @classmethod
    def from_mapping(cls, value: dict, context: TrustedAcquisitionContext):
        if type(value) is not dict or set(value) != ALERT_FIELDS or type(context) is not TrustedAcquisitionContext:
            raise ContractError("invalid_canonical_envelope")
        if (value["source_type"] != context.source_type or
                value["source_instance_id"] != context.source_instance_id or
                value["source_event_id"] != context.source_event_id or
                value["acquired_at_utc"] != context.acquired_wire or
                value["provenance"] != context.provenance):
            raise ContractError("invalid_trusted_context")
        original = value["original_severity"]
        if original is not None:
            if type(original) is not dict or set(original) != {"scale", "value"}:
                raise ContractError("invalid_canonical_envelope")
            original = OriginalSeverity(**original)
        network = value["network"]
        if network is not None:
            if type(network) is not dict or not set(network) <= NETWORK_FIELDS:
                raise ContractError("invalid_canonical_envelope")
            if any(member is None for member in network.values()):
                raise ContractError("invalid_canonical_envelope")
            network = NetworkContext(**network)
        reasons = value["normalization_reasons"]
        if type(reasons) is not list:
            raise ContractError("invalid_normalization")
        return cls(**{
            **value, "original_severity": original, "network": network,
            "normalization_reasons": tuple(reasons),
        })

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "source_type": self.source_type,
            "source_instance_id": self.source_instance_id,
            "source_event_id": self.source_event_id,
            "canonical_event_id": self.canonical_event_id,
            "rule_id": self.rule_id,
            "event_at_utc": self.event_at_utc,
            "source_ingested_at_utc": self.source_ingested_at_utc,
            "acquired_at_utc": self.acquired_at_utc,
            "original_severity": self.original_severity.to_dict() if self.original_severity else None,
            "normalization_policy_version": self.normalization_policy_version,
            "normalized_severity": self.normalized_severity,
            "summary": self.summary,
            "provenance": self.provenance,
            "agent_id": self.agent_id,
            "network": self.network.to_dict() if self.network else None,
            "confidence": None,
            "quality_ref": None,
            "source_ref": None,
            "normalization_reasons": list(self.normalization_reasons),
        }

    def semantic_projection(self) -> dict:
        return {name: self.to_dict()[name] for name in (
            "rule_id", "event_at_utc", "original_severity", "summary", "agent_id", "network"
        )}

    def semantic_json(self) -> bytes:
        return canonical_json(self.semantic_projection())

    def semantic_fingerprint(self) -> str:
        return semantic_fingerprint(self.semantic_projection())
