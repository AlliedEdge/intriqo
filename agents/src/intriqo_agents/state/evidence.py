"""Immutable, bounded evidence and grounding value objects.

The classes in this module deliberately contain no persistence or service
integration.  They are the small JSON-safe boundary used by an investigation
to carry provenance, stable identity, and grounded conclusions.

``EvidenceRecord.content_hash`` is calculated from stable content only.  The
collection timestamp and the generated reference are intentionally excluded,
so receiving the same observation at different times does not change its
content identity.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, NoReturn, TypeAlias

SCHEMA_VERSION = "investigation_evidence.v1"

# These limits protect every value that crosses the evidence boundary.  They
# are intentionally conservative for finding_metadata, while leaving enough
# room for normal event details and deterministic tool receipts.
MAX_JSON_DEPTH = 12
MAX_JSON_ITEMS = 128
MAX_JSON_KEY_LENGTH = 128
MAX_JSON_STRING_LENGTH = 4096
MAX_CANONICAL_JSON_BYTES = 64 * 1024
MIN_INTEGER = -(2**63)
MAX_INTEGER = 2**63 - 1
MAX_IDENTIFIER_LENGTH = 128
MAX_EVIDENCE_REFS = 256
MAX_LIST_LENGTH = 128

VALID_EVIDENCE_KINDS = frozenset(
    {"EVENT", "INCIDENT", "RELATED_EVENT", "TOOL_RESULT", "OBSERVATION"}
)
VALID_SOURCE_ENVIRONMENTS = frozenset(
    {"CONTROL_PLANE", "DETERMINISTIC_TOOL", "TEST_FIXTURE"}
)
VALID_SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_GAP_KINDS = frozenset(
    {
        "MISSING_EVENT",
        "MISSING_INCIDENT",
        "MISSING_RELATED_EVENT",
        "MISSING_TOOL_RESULT",
        "MISSING_SOURCE",
        "MISSING_FIELD",
        "MISSING_ATTRIBUTE",
        "MISSING_CONTEXT",
        "INSUFFICIENT_EVIDENCE",
        "UNAVAILABLE_DATA",
        "TOOL_FAILURE",
        "TIMELINE_GAP",
        "SCOPE_GAP",
        "UNRESOLVED",
        "OTHER",
    }
)
VALID_GAP_STATUSES = frozenset({"OPEN", "RESOLVED", "WAIVED"})
VALID_CONTRADICTION_KINDS = frozenset(
    {
        "DIRECT_CONFLICT",
        "VALUE_CONFLICT",
        "SOURCE_CONFLICT",
        "TEMPORAL_CONFLICT",
        "STATUS_CONFLICT",
        "UNRESOLVED_CONFLICT",
    }
)
VALID_CONTRADICTION_STATUSES = frozenset({"OPEN", "RESOLVED", "ACKNOWLEDGED"})
VALID_CONCLUSION_KINDS = frozenset(
    {
        "ROOT_CAUSE",
        "IMPACT",
        "THREAT",
        "THREAT_ACTIVITY",
        "RECOMMENDATION",
        "SCOPE",
        "ACTIVITY",
        "RISK",
        "ASSERTION",
        "FINDING",
        "SUMMARY",
        "TIMELINE",
        "BENIGN",
        "MALICIOUS",
        "INVESTIGATION",
    }
)
VALID_CONCLUSION_STATUSES = frozenset(
    {"SUPPORTED", "INCONCLUSIVE", "REJECTED", "UNSUPPORTED", "DRAFT", "PENDING"}
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EVIDENCE_REF_RE = re.compile(
    r"^ev:v1:(?:cp:(?:event|incident):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}"
    r"|tool:[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[0-9a-f]{64}"
    r"|test:fixture:[A-Za-z0-9][A-Za-z0-9._~-]{0,127})$"
)
_COLLECTION_TIMESTAMP_KEYS = frozenset(
    {
        "collected_at",
        "collection_timestamp",
        "collection_time",
        "collected_timestamp",
        "ingested_at",
        "ingestion_timestamp",
        "received_at",
        "received_timestamp",
    }
)
_NORMALIZED_COLLECTION_TIMESTAMP_KEYS = frozenset(
    key.replace("_", "") for key in _COLLECTION_TIMESTAMP_KEYS
)

JSONValue: TypeAlias = Any


class EvidenceValidationError(ValueError):
    """Raised when an evidence value violates the v1 contract."""


class CanonicalizationError(EvidenceValidationError):
    """Raised when a value cannot be represented as bounded JSON."""


class _FrozenDict(dict[str, Any]):
    """A dict-shaped immutable value that remains JSON-friendly for callers."""

    def _immutable(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise TypeError("evidence mappings are immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable
    __ior__ = _immutable


class _FrozenList(list[Any]):
    """A list-shaped immutable value that keeps ordinary list equality."""

    def _immutable(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise TypeError("evidence sequences are immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    append = _immutable
    clear = _immutable
    extend = _immutable
    insert = _immutable
    pop = _immutable
    remove = _immutable
    reverse = _immutable
    sort = _immutable
    __iadd__ = _immutable
    __imul__ = _immutable


def _bounded_string(value: Any, field_name: str, *, max_length: int) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if len(value) > max_length:
        raise ValueError(f"{field_name} exceeds the {max_length}-character limit")
    return value


def _validate_timestamp(value: Any, field_name: str) -> str:
    timestamp = _bounded_string(value, field_name, max_length=64)
    try:
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an ISO-8601 timestamp") from exc
    return timestamp


def canonicalize_json(value: Any) -> JSONValue:
    """Return a bounded JSON-compatible copy of ``value``.

    Only ``None``, booleans, bounded integers/floats, strings, lists/tuples,
    and mappings with string keys are accepted.  Non-finite numbers, cycles,
    unsupported objects, oversized containers/strings, and values deeper than
    :data:`MAX_JSON_DEPTH` raise ``TypeError`` or ``ValueError`` rather than
    being coerced or silently dropped.
    """

    active: set[int] = set()

    def visit(node: Any, depth: int) -> JSONValue:
        if depth > MAX_JSON_DEPTH:
            raise CanonicalizationError(
                f"JSON value exceeds the maximum depth of {MAX_JSON_DEPTH}"
            )
        if node is None or isinstance(node, bool):
            return node
        if isinstance(node, int):
            if node < MIN_INTEGER or node > MAX_INTEGER:
                raise CanonicalizationError("integer exceeds the signed 64-bit limit")
            return node
        if isinstance(node, float):
            if not math.isfinite(node):
                raise CanonicalizationError("non-finite floats are not JSON-safe")
            return node
        if isinstance(node, str):
            if len(node) > MAX_JSON_STRING_LENGTH:
                raise CanonicalizationError(
                    f"string exceeds the {MAX_JSON_STRING_LENGTH}-character limit"
                )
            return node

        if isinstance(node, Mapping):
            marker = id(node)
            if marker in active:
                raise CanonicalizationError("cyclic mappings are not JSON-safe")
            if len(node) > MAX_JSON_ITEMS:
                raise CanonicalizationError(
                    f"mapping exceeds the {MAX_JSON_ITEMS}-item limit"
                )
            active.add(marker)
            try:
                result: dict[str, JSONValue] = {}
                for key, child in node.items():
                    if not isinstance(key, str):
                        raise TypeError("JSON object keys must be strings")
                    if key in result:
                        raise CanonicalizationError(f"duplicate JSON object key: {key!r}")
                    if len(key) > MAX_JSON_KEY_LENGTH:
                        raise CanonicalizationError(
                            f"JSON object key exceeds the {MAX_JSON_KEY_LENGTH}-character limit"
                        )
                    result[key] = visit(child, depth + 1)
                return result
            finally:
                active.remove(marker)

        if isinstance(node, (list, tuple)):
            marker = id(node)
            if marker in active:
                raise CanonicalizationError("cyclic sequences are not JSON-safe")
            if len(node) > MAX_JSON_ITEMS:
                raise CanonicalizationError(
                    f"sequence exceeds the {MAX_JSON_ITEMS}-item limit"
                )
            active.add(marker)
            try:
                return [visit(child, depth + 1) for child in node]
            finally:
                active.remove(marker)

        raise TypeError(f"{type(node).__name__} is not JSON-safe")

    normalized = visit(value, 0)
    # Validate the encoded representation too: this catches unexpectedly large
    # UTF-8 payloads even when the Python character counts are within bounds.
    try:
        encoded = json.dumps(
            normalized,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CanonicalizationError("value could not be encoded as canonical JSON") from exc
    if len(encoded) > MAX_CANONICAL_JSON_BYTES:
        raise CanonicalizationError(
            f"canonical JSON exceeds the {MAX_CANONICAL_JSON_BYTES}-byte limit"
        )
    return normalized


def canonical_json(value: Any) -> str:
    """Serialize a JSON-safe value with sorted keys and compact separators."""

    normalized = canonicalize_json(value)
    try:
        return json.dumps(
            normalized,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CanonicalizationError("value could not be serialized as canonical JSON") from exc


def canonical_json_hash(value: Any) -> str:
    """Return the lowercase SHA-256 digest of canonical JSON ``value``."""

    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


# The generic digest helper is useful for request identities and arbitrary
# canonical JSON.  Stable evidence identity is defined below, after the
# collection-timestamp scrubber is available.
sha256_content_hash = canonical_json_hash


def _freeze_json(value: JSONValue) -> JSONValue:
    if isinstance(value, dict):
        return _FrozenDict({key: _freeze_json(child) for key, child in value.items()})
    if isinstance(value, list):
        return _FrozenList(_freeze_json(child) for child in value)
    return value


def _thaw_json(value: JSONValue) -> JSONValue:
    if isinstance(value, Mapping):
        return {str(key): _thaw_json(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_json(child) for child in value]
    return value


def _immutable_attributes(value: Any) -> _FrozenDict:
    if not isinstance(value, Mapping):
        raise TypeError("attributes must be a mapping")
    normalized = canonicalize_json(value)
    if not isinstance(normalized, dict):  # pragma: no cover - guarded by Mapping above
        raise TypeError("attributes must be a JSON object")
    return _FrozenDict({key: _freeze_json(child) for key, child in normalized.items()})


def validate_evidence_ref(value: Any) -> str:
    """Validate and return a v1 evidence reference."""

    reference = _bounded_string(value, "evidence_ref", max_length=256)
    if _EVIDENCE_REF_RE.fullmatch(reference) is None:
        raise ValueError(
            "evidence_ref must use ev:v1:cp:event:<id>, ev:v1:cp:incident:<id>, "
            "ev:v1:tool:<tool_name>:<sha256>, or the TEST_FIXTURE form"
        )
    return reference


def _validate_identifier(value: Any, field_name: str) -> str:
    identifier = _bounded_string(value, field_name, max_length=MAX_IDENTIFIER_LENGTH)
    if _IDENTIFIER_RE.fullmatch(identifier) is None:
        raise ValueError(f"{field_name} contains unsupported characters")
    return identifier


def event_evidence_ref(event_id: Any) -> str:
    """Build a stable Control Plane reference for a persisted event."""

    return validate_evidence_ref(f"ev:v1:cp:event:{_validate_identifier(event_id, 'event_id')}")


def related_event_evidence_ref(event_id: Any) -> str:
    """Build the stable reference for a related persisted event.

    Related events intentionally use the same ``cp:event`` reference namespace
    as primary events; their ``kind`` differentiates their investigation role.
    """

    return event_evidence_ref(event_id)


def incident_evidence_ref(incident_id: Any) -> str:
    """Build a stable Control Plane reference for a persisted incident."""

    return validate_evidence_ref(
        f"ev:v1:cp:incident:{_validate_identifier(incident_id, 'incident_id')}"
    )


def fixture_evidence_ref(fixture_id: Any) -> str:
    """Build a stable reference for a local test fixture."""

    return validate_evidence_ref(
        f"ev:v1:test:fixture:{_validate_identifier(fixture_id, 'fixture_id')}"
    )


def tool_request_hash(request: Any) -> str:
    """Hash a deterministic tool request after bounded canonicalization."""

    return canonical_json_hash(request)


def tool_evidence_ref(tool_name: Any, request: Any) -> str:
    """Build ``ev:v1:tool:<tool_name>:<request_hash>`` for a request."""

    name = _bounded_string(tool_name, "tool_name", max_length=64)
    if _TOOL_NAME_RE.fullmatch(name) is None:
        raise ValueError("tool_name contains unsupported characters")
    return validate_evidence_ref(f"ev:v1:tool:{name}:{tool_request_hash(request)}")


# Friendly aliases used by callers that prefer a verb phrase.
make_event_evidence_ref = event_evidence_ref
make_related_event_evidence_ref = related_event_evidence_ref
make_incident_evidence_ref = incident_evidence_ref
make_tool_evidence_ref = tool_evidence_ref


def _without_collection_timestamps(value: JSONValue) -> JSONValue:
    if isinstance(value, Mapping):
        return {
            key: _without_collection_timestamps(child)
            for key, child in value.items()
            if key.lower().replace("_", "") not in _NORMALIZED_COLLECTION_TIMESTAMP_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_without_collection_timestamps(child) for child in value]
    return value


def stable_content_hash(value: Any) -> str:
    """Hash bounded JSON after removing known collection-time fields."""

    normalized = canonicalize_json(value)
    return canonical_json_hash(_without_collection_timestamps(normalized))


evidence_content_hash = stable_content_hash
content_hash = stable_content_hash


def _stable_evidence_content(
    *,
    kind: str,
    source_environment: str,
    observed_at: str | None,
    attributes: Mapping[str, Any],
) -> dict[str, Any]:
    stable: dict[str, Any] = {
        "attributes": _without_collection_timestamps(_thaw_json(attributes)),
        "kind": kind,
        "observed_at": observed_at,
        "source_environment": source_environment,
    }
    # Validate the content as a single bounded value before hashing.
    canonicalize_json(stable)
    return stable


def _normalize_refs(value: Any, *, field_name: str, allow_empty: bool) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{field_name} must be a sequence of evidence references")
    if len(value) > MAX_EVIDENCE_REFS:
        raise ValueError(f"{field_name} exceeds the {MAX_EVIDENCE_REFS}-reference limit")
    refs: list[str] = []
    seen: set[str] = set()
    for raw_ref in value:
        reference = validate_evidence_ref(raw_ref)
        if reference in seen:
            raise ValueError(f"{field_name} must not contain duplicate references")
        seen.add(reference)
        refs.append(reference)
    if not allow_empty and not refs:
        raise ValueError(f"{field_name} must contain at least one evidence reference")
    return tuple(refs)


def _mapping_payload(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    try:
        return dict(value)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"{field_name} must be a readable object") from exc


def _reject_unknown_keys(data: Mapping[str, Any], allowed: set[str], field_name: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"{field_name} contains unsupported fields: {sorted(unknown)!r}")


def _strict_json_loads(value: str, field_name: str) -> Any:
    """Parse JSON while rejecting duplicate keys and non-standard constants."""

    def reject_constant(raw: str) -> None:
        raise ValueError(f"{field_name} contains non-standard JSON constant {raw!r}")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, child in pairs:
            if key in result:
                raise ValueError(f"{field_name} contains duplicate key {key!r}")
            result[key] = child
        return result

    try:
        return json.loads(
            value,
            object_pairs_hook=unique_pairs,
            parse_constant=reject_constant,
        )
    except (TypeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError):
            raise
        raise ValueError(f"{field_name} JSON is malformed") from exc


@dataclass(frozen=True)
class EvidenceRecord:
    """An immutable, provenance-labelled observation.

    ``evidence_ref`` is stable across collection runs.  ``attributes`` is a
    recursively frozen JSON object.  ``collection_timestamp`` is retained for
    audit display but excluded from ``content_hash``.
    """

    evidence_ref: str
    kind: str
    source_environment: str
    attributes: Mapping[str, JSONValue] = field(default_factory=dict)
    observed_at: str | None = None
    collection_timestamp: str | None = None
    content_hash: str | None = None

    def __post_init__(self) -> None:
        reference = validate_evidence_ref(self.evidence_ref)
        kind = _bounded_string(self.kind, "kind", max_length=64)
        if kind not in VALID_EVIDENCE_KINDS:
            raise ValueError(f"kind must be one of {sorted(VALID_EVIDENCE_KINDS)}")
        source = _bounded_string(
            self.source_environment, "source_environment", max_length=64
        )
        if source not in VALID_SOURCE_ENVIRONMENTS:
            raise ValueError(
                f"source_environment must be one of {sorted(VALID_SOURCE_ENVIRONMENTS)}"
            )
        if source == "CONTROL_PLANE" and not reference.startswith("ev:v1:cp:"):
            raise ValueError("CONTROL_PLANE evidence must use an ev:v1:cp reference")
        if source == "DETERMINISTIC_TOOL" and not reference.startswith("ev:v1:tool:"):
            raise ValueError("DETERMINISTIC_TOOL evidence must use an ev:v1:tool reference")
        if kind == "TOOL_RESULT" and source not in {"DETERMINISTIC_TOOL", "TEST_FIXTURE"}:
            raise ValueError(
                "TOOL_RESULT evidence must come from DETERMINISTIC_TOOL or TEST_FIXTURE"
            )
        if self.observed_at is not None:
            observed_at = _validate_timestamp(self.observed_at, "observed_at")
        else:
            observed_at = None
        if self.collection_timestamp is not None:
            collection_timestamp = _validate_timestamp(
                self.collection_timestamp, "collection_timestamp"
            )
        else:
            collection_timestamp = None
        attributes = _immutable_attributes(self.attributes)
        stable_content = _stable_evidence_content(
            kind=kind,
            source_environment=source,
            observed_at=observed_at,
            attributes=attributes,
        )
        calculated_hash = canonical_json_hash(stable_content)
        if self.content_hash is not None:
            supplied_hash = _bounded_string(self.content_hash, "content_hash", max_length=64)
            if _SHA256_RE.fullmatch(supplied_hash) is None:
                raise ValueError("content_hash must be a lowercase SHA-256 digest")
            if supplied_hash != calculated_hash:
                raise ValueError("content_hash does not match stable evidence content")
        object.__setattr__(self, "evidence_ref", reference)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "source_environment", source)
        object.__setattr__(self, "attributes", attributes)
        object.__setattr__(self, "observed_at", observed_at)
        object.__setattr__(self, "collection_timestamp", collection_timestamp)
        object.__setattr__(self, "content_hash", calculated_hash)

    @property
    def evidence_kind(self) -> str:
        """Alias for callers that use the explicit ``evidence_kind`` term."""

        return self.kind

    @property
    def source(self) -> str:
        """Alias for the explicit provenance environment field."""

        return self.source_environment

    @property
    def content(self) -> Mapping[str, JSONValue]:
        """Alias for the bounded attributes object."""

        return self.attributes

    @property
    def stable_content(self) -> dict[str, Any]:
        """Return the exact content object used for the SHA-256 hash."""

        return _stable_evidence_content(
            kind=self.kind,
            source_environment=self.source_environment,
            observed_at=self.observed_at,
            attributes=self.attributes,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible representation."""

        return {
            "evidence_ref": self.evidence_ref,
            "kind": self.kind,
            "source_environment": self.source_environment,
            "attributes": _thaw_json(self.attributes),
            "observed_at": self.observed_at,
            "collection_timestamp": self.collection_timestamp,
            "content_hash": self.content_hash,
        }

    def to_json(self) -> str:
        """Serialize this record using canonical JSON."""

        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvidenceRecord:
        """Validate and reconstruct a record from its JSON object."""

        payload = _mapping_payload(data, "EvidenceRecord")
        _reject_unknown_keys(
            payload,
            {
                "evidence_ref",
                "reference",
                "kind",
                "evidence_kind",
                "source_environment",
                "source",
                "attributes",
                "content",
                "observed_at",
                "collection_timestamp",
                "collected_at",
                "content_hash",
            },
            "EvidenceRecord",
        )
        reference = payload.get("evidence_ref", payload.get("reference"))
        kind = payload.get("kind", payload.get("evidence_kind"))
        source = payload.get("source_environment", payload.get("source"))
        attributes = payload.get("attributes", payload.get("content", {}))
        if reference is None or kind is None or source is None:
            raise ValueError("EvidenceRecord requires evidence_ref, kind, and source_environment")
        collection_timestamp = payload.get(
            "collection_timestamp", payload.get("collected_at")
        )
        return cls(
            evidence_ref=reference,
            kind=kind,
            source_environment=source,
            attributes=attributes,
            observed_at=payload.get("observed_at"),
            collection_timestamp=collection_timestamp,
            content_hash=payload.get("content_hash"),
        )

    @classmethod
    def from_json(cls, value: str) -> EvidenceRecord:
        """Parse canonical or ordinary JSON and validate the record."""

        if not isinstance(value, str):
            raise TypeError("EvidenceRecord JSON must be a string")
        parsed = _strict_json_loads(value, "EvidenceRecord")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class EvidenceGap:
    """A bounded, explicit statement of evidence that was unavailable."""

    gap_id: str
    kind: str
    description: str
    evidence_refs: tuple[str, ...] = field(default_factory=tuple)
    status: str = "OPEN"
    severity: str = "MEDIUM"

    def __post_init__(self) -> None:
        gap_id = _validate_identifier(self.gap_id, "gap_id")
        kind = _bounded_string(self.kind, "kind", max_length=64)
        if kind not in VALID_GAP_KINDS:
            raise ValueError(f"gap kind must be one of {sorted(VALID_GAP_KINDS)}")
        description = _bounded_string(
            self.description, "description", max_length=MAX_JSON_STRING_LENGTH
        )
        refs = _normalize_refs(
            self.evidence_refs, field_name="evidence_refs", allow_empty=True
        )
        status = _bounded_string(self.status, "status", max_length=32)
        if status not in VALID_GAP_STATUSES:
            raise ValueError(f"gap status must be one of {sorted(VALID_GAP_STATUSES)}")
        severity = _bounded_string(self.severity, "severity", max_length=16)
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(VALID_SEVERITIES)}")
        object.__setattr__(self, "gap_id", gap_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "description", description)
        object.__setattr__(self, "evidence_refs", refs)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "severity", severity)

    @property
    def statement(self) -> str:
        """Alias retained for code that treats a gap as a statement."""

        return self.description

    def to_dict(self) -> dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "kind": self.kind,
            "description": self.description,
            "evidence_refs": list(self.evidence_refs),
            "status": self.status,
            "severity": self.severity,
        }

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvidenceGap:
        payload = _mapping_payload(data, "EvidenceGap")
        _reject_unknown_keys(
            payload,
            {"gap_id", "kind", "description", "statement", "evidence_refs", "status", "severity"},
            "EvidenceGap",
        )
        if "gap_id" not in payload or "kind" not in payload:
            raise ValueError("EvidenceGap requires gap_id and kind")
        description = payload.get("description", payload.get("statement"))
        if description is None:
            raise ValueError("EvidenceGap requires description")
        return cls(
            gap_id=payload["gap_id"],
            kind=payload["kind"],
            description=description,
            evidence_refs=payload.get("evidence_refs", ()),
            status=payload.get("status", "OPEN"),
            severity=payload.get("severity", "MEDIUM"),
        )

    @classmethod
    def from_json(cls, value: str) -> EvidenceGap:
        if not isinstance(value, str):
            raise TypeError("EvidenceGap JSON must be a string")
        parsed = _strict_json_loads(value, "EvidenceGap")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class Contradiction:
    """A validated conflict between at least two evidence references."""

    contradiction_id: str
    kind: str
    statement: str
    evidence_refs: tuple[str, ...]
    rationale: str
    severity: str
    status: str

    def __post_init__(self) -> None:
        contradiction_id = _validate_identifier(self.contradiction_id, "contradiction_id")
        kind = _bounded_string(self.kind, "kind", max_length=64)
        if kind not in VALID_CONTRADICTION_KINDS:
            raise ValueError(
                f"contradiction kind must be one of {sorted(VALID_CONTRADICTION_KINDS)}"
            )
        statement = _bounded_string(self.statement, "statement", max_length=MAX_JSON_STRING_LENGTH)
        refs = _normalize_refs(
            self.evidence_refs, field_name="evidence_refs", allow_empty=False
        )
        if len(refs) < 2:
            raise ValueError("a contradiction requires at least two evidence references")
        rationale = _bounded_string(self.rationale, "rationale", max_length=MAX_JSON_STRING_LENGTH)
        severity = _bounded_string(self.severity, "severity", max_length=16)
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(VALID_SEVERITIES)}")
        status = _bounded_string(self.status, "status", max_length=32)
        if status not in VALID_CONTRADICTION_STATUSES:
            raise ValueError(
                f"contradiction status must be one of {sorted(VALID_CONTRADICTION_STATUSES)}"
            )
        object.__setattr__(self, "contradiction_id", contradiction_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "statement", statement)
        object.__setattr__(self, "evidence_refs", refs)
        object.__setattr__(self, "rationale", rationale)
        object.__setattr__(self, "severity", severity)
        object.__setattr__(self, "status", status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contradiction_id": self.contradiction_id,
            "kind": self.kind,
            "statement": self.statement,
            "evidence_refs": list(self.evidence_refs),
            "rationale": self.rationale,
            "severity": self.severity,
            "status": self.status,
        }

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Contradiction:
        payload = _mapping_payload(data, "Contradiction")
        _reject_unknown_keys(
            payload,
            {
                "contradiction_id",
                "kind",
                "statement",
                "evidence_refs",
                "rationale",
                "severity",
                "status",
            },
            "Contradiction",
        )
        required = {
            "contradiction_id",
            "kind",
            "statement",
            "evidence_refs",
            "rationale",
            "severity",
            "status",
        }
        missing = required - set(payload)
        if missing:
            raise ValueError(f"Contradiction is missing fields: {sorted(missing)}")
        return cls(**{name: payload[name] for name in required})

    @classmethod
    def from_json(cls, value: str) -> Contradiction:
        if not isinstance(value, str):
            raise TypeError("Contradiction JSON must be a string")
        parsed = _strict_json_loads(value, "Contradiction")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class GroundedConclusion:
    """A conclusion whose rationale explicitly points at evidence."""

    conclusion_id: str
    kind: str
    statement: str
    evidence_refs: tuple[str, ...]
    rationale: str
    confidence: float
    severity: str
    status: str

    def __post_init__(self) -> None:
        conclusion_id = _validate_identifier(self.conclusion_id, "conclusion_id")
        kind = _bounded_string(self.kind, "kind", max_length=64)
        if kind not in VALID_CONCLUSION_KINDS:
            raise ValueError(f"conclusion kind must be one of {sorted(VALID_CONCLUSION_KINDS)}")
        statement = _bounded_string(self.statement, "statement", max_length=MAX_JSON_STRING_LENGTH)
        refs = _normalize_refs(
            self.evidence_refs, field_name="evidence_refs", allow_empty=False
        )
        rationale = _bounded_string(self.rationale, "rationale", max_length=MAX_JSON_STRING_LENGTH)
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise TypeError("confidence must be a finite number")
        confidence = float(self.confidence)
        if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0 inclusive")
        severity = _bounded_string(self.severity, "severity", max_length=16)
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(VALID_SEVERITIES)}")
        status = _bounded_string(self.status, "status", max_length=32)
        if status not in VALID_CONCLUSION_STATUSES:
            raise ValueError(
                f"conclusion status must be one of {sorted(VALID_CONCLUSION_STATUSES)}"
            )
        object.__setattr__(self, "conclusion_id", conclusion_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "statement", statement)
        object.__setattr__(self, "evidence_refs", refs)
        object.__setattr__(self, "rationale", rationale)
        object.__setattr__(self, "confidence", confidence)
        object.__setattr__(self, "severity", severity)
        object.__setattr__(self, "status", status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "conclusion_id": self.conclusion_id,
            "kind": self.kind,
            "statement": self.statement,
            "evidence_refs": list(self.evidence_refs),
            "rationale": self.rationale,
            "confidence": self.confidence,
            "severity": self.severity,
            "status": self.status,
        }

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GroundedConclusion:
        payload = _mapping_payload(data, "GroundedConclusion")
        allowed = {
            "conclusion_id",
            "kind",
            "statement",
            "evidence_refs",
            "rationale",
            "confidence",
            "severity",
            "status",
        }
        _reject_unknown_keys(payload, allowed, "GroundedConclusion")
        missing = allowed - set(payload)
        if missing:
            raise ValueError(f"GroundedConclusion is missing fields: {sorted(missing)}")
        return cls(**{name: payload[name] for name in allowed})

    @classmethod
    def from_json(cls, value: str) -> GroundedConclusion:
        if not isinstance(value, str):
            raise TypeError("GroundedConclusion JSON must be a string")
        parsed = _strict_json_loads(value, "GroundedConclusion")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class GroundingAssessment:
    """The JSON-safe grounding section suitable for ``finding_metadata``."""

    evidence_refs: tuple[str, ...]
    conclusions: tuple[GroundedConclusion, ...] = field(default_factory=tuple)
    gaps: tuple[EvidenceGap, ...] = field(default_factory=tuple)
    contradictions: tuple[Contradiction, ...] = field(default_factory=tuple)
    deduplicated_evidence_count: int = 0
    input_evidence_count: int | None = None
    duplicate_evidence_count: int | None = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        schema_version = _bounded_string(self.schema_version, "schema_version", max_length=64)
        if schema_version != SCHEMA_VERSION:
            raise ValueError(f"schema_version must be {SCHEMA_VERSION!r}")
        refs = _normalize_refs(
            self.evidence_refs, field_name="evidence_refs", allow_empty=True
        )
        if len(self.conclusions) > MAX_LIST_LENGTH:
            raise ValueError("conclusions exceed the v1 bound")
        if len(self.gaps) > MAX_LIST_LENGTH:
            raise ValueError("gaps exceed the v1 bound")
        if len(self.contradictions) > MAX_LIST_LENGTH:
            raise ValueError("contradictions exceed the v1 bound")
        conclusions = tuple(self.conclusions)
        gaps = tuple(self.gaps)
        contradictions = tuple(self.contradictions)
        if any(not isinstance(item, GroundedConclusion) for item in conclusions):
            raise TypeError("conclusions must contain GroundedConclusion values")
        if any(not isinstance(item, EvidenceGap) for item in gaps):
            raise TypeError("gaps must contain EvidenceGap values")
        if any(not isinstance(item, Contradiction) for item in contradictions):
            raise TypeError("contradictions must contain Contradiction values")
        known_refs = set(refs)
        linked: tuple[GroundedConclusion | EvidenceGap | Contradiction, ...] = (
            *conclusions,
            *gaps,
            *contradictions,
        )
        for item in linked:
            missing = set(item.evidence_refs) - known_refs
            if missing:
                raise ValueError(
                    f"assessment is missing referenced evidence: {sorted(missing)!r}"
                )
        if isinstance(self.deduplicated_evidence_count, bool) or not isinstance(
            self.deduplicated_evidence_count, int
        ):
            raise TypeError("deduplicated_evidence_count must be an integer")
        if not 0 <= self.deduplicated_evidence_count <= MAX_EVIDENCE_REFS:
            raise ValueError("deduplicated_evidence_count is outside the v1 bounds")
        if self.deduplicated_evidence_count != len(refs):
            raise ValueError(
                "deduplicated_evidence_count must equal the number of evidence_refs"
            )
        input_count = self.input_evidence_count
        if input_count is None:
            input_count = self.deduplicated_evidence_count
        duplicate_count = self.duplicate_evidence_count
        if duplicate_count is None:
            duplicate_count = input_count - self.deduplicated_evidence_count
        for name, value in (
            ("input_evidence_count", input_count),
            ("duplicate_evidence_count", duplicate_count),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if not 0 <= value <= MAX_EVIDENCE_REFS:
                raise ValueError(f"{name} is outside the v1 bounds")
        if input_count < self.deduplicated_evidence_count:
            raise ValueError("input_evidence_count cannot be below the deduplicated count")
        if duplicate_count != input_count - self.deduplicated_evidence_count:
            raise ValueError("evidence deduplication counts are inconsistent")
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "evidence_refs", refs)
        object.__setattr__(self, "conclusions", conclusions)
        object.__setattr__(self, "gaps", gaps)
        object.__setattr__(self, "contradictions", contradictions)
        object.__setattr__(self, "input_evidence_count", input_count)
        object.__setattr__(self, "duplicate_evidence_count", duplicate_count)

    @property
    def unique_evidence_count(self) -> int:
        """Alias for the count of evidence retained after deduplication."""

        return self.deduplicated_evidence_count

    def to_dict(self) -> dict[str, Any]:
        """Return a plain object safe to nest under ``finding_metadata``."""

        return {
            "schema_version": self.schema_version,
            "evidence_refs": list(self.evidence_refs),
            "conclusions": [item.to_dict() for item in self.conclusions],
            "gaps": [item.to_dict() for item in self.gaps],
            "contradictions": [item.to_dict() for item in self.contradictions],
            "deduplicated_evidence_count": self.deduplicated_evidence_count,
            "input_evidence_count": self.input_evidence_count,
            "duplicate_evidence_count": self.duplicate_evidence_count,
        }

    def to_finding_metadata(self) -> dict[str, Any]:
        """Return the assessment payload for an existing finding metadata map."""

        return self.to_dict()

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GroundingAssessment:
        payload = _mapping_payload(data, "GroundingAssessment")
        allowed = {
            "schema_version",
            "evidence_refs",
            "conclusions",
            "gaps",
            "contradictions",
            "deduplicated_evidence_count",
            "input_evidence_count",
            "duplicate_evidence_count",
        }
        _reject_unknown_keys(payload, allowed, "GroundingAssessment")
        missing = allowed - set(payload)
        if missing:
            raise ValueError(f"GroundingAssessment is missing fields: {sorted(missing)}")
        raw_conclusions = payload["conclusions"]
        raw_gaps = payload["gaps"]
        raw_contradictions = payload["contradictions"]
        if any(
            isinstance(items, (str, bytes)) or not isinstance(items, Sequence)
            for items in (raw_conclusions, raw_gaps, raw_contradictions)
        ):
            raise TypeError("assessment collections must be arrays")
        return cls(
            schema_version=payload["schema_version"],
            evidence_refs=payload["evidence_refs"],
            conclusions=tuple(GroundedConclusion.from_dict(item) for item in raw_conclusions),
            gaps=tuple(EvidenceGap.from_dict(item) for item in raw_gaps),
            contradictions=tuple(Contradiction.from_dict(item) for item in raw_contradictions),
            deduplicated_evidence_count=payload["deduplicated_evidence_count"],
            input_evidence_count=payload["input_evidence_count"],
            duplicate_evidence_count=payload["duplicate_evidence_count"],
        )

    @classmethod
    def from_json(cls, value: str) -> GroundingAssessment:
        if not isinstance(value, str):
            raise TypeError("GroundingAssessment JSON must be a string")
        parsed = _strict_json_loads(value, "GroundingAssessment")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class EvidenceDeduplication:
    """Deterministic deduplication output with explicit counts."""

    evidence: tuple[EvidenceRecord, ...]
    input_count: int
    duplicate_count: int
    duplicate_records: tuple[EvidenceRecord, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        evidence = tuple(self.evidence)
        if any(not isinstance(item, EvidenceRecord) for item in evidence):
            raise TypeError("evidence must contain EvidenceRecord values")
        if self.input_count < 0 or self.duplicate_count < 0:
            raise ValueError("deduplication counts must be non-negative")
        if self.input_count != len(evidence) + self.duplicate_count:
            raise ValueError("deduplication counts are inconsistent")
        object.__setattr__(self, "evidence", evidence)

    @property
    def unique_count(self) -> int:
        return len(self.evidence)

    @property
    def deduplicated_evidence_count(self) -> int:
        return self.unique_count

    @property
    def records(self) -> tuple[EvidenceRecord, ...]:
        """Alias for the retained unique records."""

        return self.evidence

    def __len__(self) -> int:
        return len(self.evidence)


def records_from_json(value: str) -> tuple[EvidenceRecord, ...]:
    """Parse a bounded JSON array of evidence records."""

    if not isinstance(value, str):
        raise TypeError("evidence records JSON must be a string")
    parsed = _strict_json_loads(value, "evidence records")
    if isinstance(parsed, (str, bytes)) or not isinstance(parsed, Sequence):
        raise TypeError("evidence records JSON must contain an array")
    if len(parsed) > MAX_EVIDENCE_REFS:
        raise ValueError("evidence records exceed the v1 bound")
    return tuple(EvidenceRecord.from_dict(item) for item in parsed)


__all__ = [
    "MAX_CANONICAL_JSON_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_JSON_ITEMS",
    "MAX_JSON_KEY_LENGTH",
    "MAX_JSON_STRING_LENGTH",
    "MIN_INTEGER",
    "SCHEMA_VERSION",
    "VALID_CONCLUSION_KINDS",
    "VALID_CONCLUSION_STATUSES",
    "VALID_CONTRADICTION_KINDS",
    "VALID_CONTRADICTION_STATUSES",
    "VALID_EVIDENCE_KINDS",
    "VALID_GAP_KINDS",
    "VALID_GAP_STATUSES",
    "VALID_SEVERITIES",
    "VALID_SOURCE_ENVIRONMENTS",
    "CanonicalizationError",
    "Contradiction",
    "EvidenceDeduplication",
    "EvidenceGap",
    "EvidenceRecord",
    "EvidenceValidationError",
    "GroundedConclusion",
    "GroundingAssessment",
    "canonical_json",
    "canonical_json_hash",
    "canonicalize_json",
    "content_hash",
    "event_evidence_ref",
    "evidence_content_hash",
    "fixture_evidence_ref",
    "incident_evidence_ref",
    "make_event_evidence_ref",
    "make_incident_evidence_ref",
    "make_related_event_evidence_ref",
    "make_tool_evidence_ref",
    "records_from_json",
    "related_event_evidence_ref",
    "sha256_content_hash",
    "stable_content_hash",
    "tool_evidence_ref",
    "tool_request_hash",
    "validate_evidence_ref",
]
