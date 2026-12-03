"""Pure helpers for building and assessing investigation evidence.

These functions normalize already-persisted JSON objects and deterministic
tool receipts.  They do not access a database, call a service, or alter the
existing InvestigationAgent integration.  The resulting value objects can be
placed directly under an existing finding's ``finding_metadata`` field.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from intriqo_agents.state.evidence import (
    MAX_EVIDENCE_REFS,
    VALID_SOURCE_ENVIRONMENTS,
    Contradiction,
    EvidenceDeduplication,
    EvidenceGap,
    EvidenceRecord,
    GroundedConclusion,
    GroundingAssessment,
    canonical_json_hash,
    canonicalize_json,
    event_evidence_ref,
    incident_evidence_ref,
    related_event_evidence_ref,
    tool_evidence_ref,
)


def _as_mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    try:
        return dict(value)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"{field_name} must be a readable object") from exc


def _first_value(payload: Mapping[str, Any], names: Sequence[str], field_name: str) -> Any:
    for name in names:
        if name in payload and payload[name] is not None:
            return payload[name]
    raise ValueError(f"{field_name} is required")


def _record_id(payload: Mapping[str, Any], names: Sequence[str], field_name: str) -> str:
    value = _first_value(payload, names, field_name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _timestamp(payload: Mapping[str, Any], names: Sequence[str]) -> str | None:
    for name in names:
        value = payload.get(name)
        if value is not None:
            if not isinstance(value, str):
                raise TypeError(f"{name} must be an ISO-8601 string")
            return value
    return None


def _collection_timestamp(payload: Mapping[str, Any], override: str | None) -> str | None:
    if override is not None:
        return override
    return _timestamp(
        payload,
        (
            "collection_timestamp",
            "collected_at",
            "collection_time",
            "ingested_at",
            "received_at",
        ),
    )


def _record_attributes(payload: Mapping[str, Any]) -> dict[str, Any]:
    # Keep the persisted fields as observed.  EvidenceRecord removes known
    # collection timestamps from content identity while preserving them in the
    # serialized record for audit display.
    canonical = canonicalize_json(payload)
    if not isinstance(canonical, dict):  # pragma: no cover - mapping is checked above
        raise TypeError("persisted record must normalize to an object")
    return canonical


def _check_source_environment(source_environment: str) -> str:
    if source_environment not in VALID_SOURCE_ENVIRONMENTS:
        raise ValueError(
            f"source_environment must be one of {sorted(VALID_SOURCE_ENVIRONMENTS)}"
        )
    return source_environment


def normalize_persisted_event(
    event: Mapping[str, Any],
    *,
    source_environment: str = "CONTROL_PLANE",
    collection_timestamp: str | None = None,
) -> EvidenceRecord:
    """Normalize one persisted event into observed ``EVENT`` evidence.

    The event ID becomes ``ev:v1:cp:event:<id>``.  The complete bounded event
    object is retained as attributes so no detector detail is silently lost.
    """

    payload = _as_mapping(event, "event")
    source = _check_source_environment(source_environment)
    event_id = _record_id(payload, ("event_id", "id"), "event_id")
    reference = event_evidence_ref(event_id)
    return EvidenceRecord(
        evidence_ref=reference,
        kind="EVENT",
        source_environment=source,
        attributes=_record_attributes(payload),
        observed_at=_timestamp(payload, ("timestamp", "observed_at", "event_timestamp")),
        collection_timestamp=_collection_timestamp(payload, collection_timestamp),
    )


def normalize_persisted_incident(
    incident: Mapping[str, Any],
    *,
    source_environment: str = "CONTROL_PLANE",
    collection_timestamp: str | None = None,
) -> EvidenceRecord:
    """Normalize one persisted incident into observed ``INCIDENT`` evidence."""

    payload = _as_mapping(incident, "incident")
    source = _check_source_environment(source_environment)
    incident_id = _record_id(payload, ("incident_id", "id"), "incident_id")
    return EvidenceRecord(
        evidence_ref=incident_evidence_ref(incident_id),
        kind="INCIDENT",
        source_environment=source,
        attributes=_record_attributes(payload),
        observed_at=_timestamp(
            payload, ("timestamp", "observed_at", "detected_at", "created_at")
        ),
        collection_timestamp=_collection_timestamp(payload, collection_timestamp),
    )


def normalize_related_event(
    event: Mapping[str, Any],
    *,
    source_environment: str = "CONTROL_PLANE",
    collection_timestamp: str | None = None,
) -> EvidenceRecord:
    """Normalize a linked persisted event into ``RELATED_EVENT`` evidence."""

    payload = _as_mapping(event, "related_event")
    source = _check_source_environment(source_environment)
    event_id = _record_id(payload, ("event_id", "id"), "event_id")
    return EvidenceRecord(
        evidence_ref=related_event_evidence_ref(event_id),
        kind="RELATED_EVENT",
        source_environment=source,
        attributes=_record_attributes(payload),
        observed_at=_timestamp(payload, ("timestamp", "observed_at", "event_timestamp")),
        collection_timestamp=_collection_timestamp(payload, collection_timestamp),
    )


# Explicit aliases make the persisted-record boundary easy to discover.
normalize_event_evidence = normalize_persisted_event
normalize_incident_evidence = normalize_persisted_incident
normalize_related_event_evidence = normalize_related_event
observed_evidence_from_event = normalize_persisted_event
observed_evidence_from_incident = normalize_persisted_incident
observed_evidence_from_related_event = normalize_related_event


def normalize_tool_evidence(
    tool_name: str,
    request: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    observed_at: str | None = None,
    collection_timestamp: str | None = None,
) -> EvidenceRecord:
    """Normalize a deterministic tool request/receipt into ``TOOL_RESULT`` evidence.

    The reference is derived from the canonical request, so repeated identical
    deterministic requests receive the same stable reference.
    """

    if not isinstance(request, Mapping):
        raise TypeError("request must be an object")
    if not isinstance(result, Mapping):
        raise TypeError("result must be an object")
    attributes = {
        "request": canonicalize_json(request),
        "result": canonicalize_json(result),
    }
    return EvidenceRecord(
        evidence_ref=tool_evidence_ref(tool_name, request),
        kind="TOOL_RESULT",
        source_environment="DETERMINISTIC_TOOL",
        attributes=attributes,
        observed_at=observed_at,
        collection_timestamp=collection_timestamp,
    )


def normalize_investigation_evidence(
    event: Mapping[str, Any],
    *,
    incident: Mapping[str, Any] | None = None,
    related_events: Iterable[Mapping[str, Any]] = (),
    source_environment: str = "CONTROL_PLANE",
    collection_timestamp: str | None = None,
) -> tuple[EvidenceRecord, ...]:
    """Normalize an event, optional incident, and related events in input order."""

    records: list[EvidenceRecord] = [
        normalize_persisted_event(
            event,
            source_environment=source_environment,
            collection_timestamp=collection_timestamp,
        )
    ]
    if incident is not None:
        records.append(
            normalize_persisted_incident(
                incident,
                source_environment=source_environment,
                collection_timestamp=collection_timestamp,
            )
        )
    for related_event in related_events:
        records.append(
            normalize_related_event(
                related_event,
                source_environment=source_environment,
                collection_timestamp=collection_timestamp,
            )
        )
    return tuple(records)


def _coerce_record(value: EvidenceRecord | Mapping[str, Any]) -> EvidenceRecord:
    if isinstance(value, EvidenceRecord):
        return value
    return EvidenceRecord.from_dict(value)


class EvidenceIntegrityError(ValueError):
    """Conflicting snapshots of one stable identity; both records are retained."""

    def __init__(self, first: EvidenceRecord, conflicting: EvidenceRecord):
        self.records = (first, conflicting)
        super().__init__(f"Conflicting evidence content for {first.evidence_ref}")


def deduplicate_evidence(
    evidence: Iterable[EvidenceRecord | Mapping[str, Any]],
) -> EvidenceDeduplication:
    """Deduplicate identical identity/content pairs, retaining duplicate receipts.

    Different references remain independent provenance. A changed hash under
    one reference raises EvidenceIntegrityError containing both full records.
    """

    records = tuple(_coerce_record(item) for item in evidence)
    if len(records) > MAX_EVIDENCE_REFS:
        raise ValueError(f"evidence exceeds the {MAX_EVIDENCE_REFS}-record limit")
    retained: list[EvidenceRecord] = []
    seen_refs: dict[str, EvidenceRecord] = {}
    duplicate_count = 0
    duplicate_records: list[EvidenceRecord] = []
    for record in records:
        prior = seen_refs.get(record.evidence_ref)
        if prior is not None:
            if prior.content_hash != record.content_hash:
                logging.getLogger("intriqo_agents.security").error(
                    "%s", json.dumps({"event": "evidence_identity_conflict", "evidence_ref": record.evidence_ref,
                    "first_hash": prior.content_hash, "conflicting_hash": record.content_hash}))
                raise EvidenceIntegrityError(prior, record)
            duplicate_count += 1
            duplicate_records.append(record)
            continue
        retained.append(record)
        seen_refs[record.evidence_ref] = record
    return EvidenceDeduplication(
        evidence=tuple(retained),
        input_count=len(records),
        duplicate_count=duplicate_count,
        duplicate_records=tuple(duplicate_records),
    )


detect_duplicate_evidence = deduplicate_evidence
deduplicate_evidence_records = deduplicate_evidence


_CONTRADICTION_FIELDS = frozenset(
    {
        "status",
        "state",
        "outcome",
        "decision",
        "severity",
        "event_type",
        "source",
        "target",
        "source_ip",
        "destination_ip",
        "source_address",
        "destination_address",
        "is_malicious",
        "confirmed",
        "resolved",
    }
)


def _scalar_conflict(left: Any, right: Any) -> bool:
    scalar_types = (str, int, float, bool, type(None))
    return (
        isinstance(left, scalar_types)
        and isinstance(right, scalar_types)
        and not isinstance(left, (dict, list, tuple))
        and not isinstance(right, (dict, list, tuple))
        and left != right
    )


def _contradiction_id(ref_a: str, ref_b: str, field_name: str, left: Any, right: Any) -> str:
    digest = hashlib.sha256(
        f"{ref_a}\x00{ref_b}\x00{field_name}\x00{canonical_json_hash(left)}\x00"
        f"{canonical_json_hash(right)}".encode()
    ).hexdigest()[:24]
    return f"contradiction-{digest}"


def detect_contradictions(
    evidence: Iterable[EvidenceRecord | Mapping[str, Any]],
) -> tuple[Contradiction, ...]:
    """Detect deterministic scalar conflicts between deduplicated records.

    Only well-known assertion fields are compared; unrelated event details
    such as source and destination addresses are not treated as contradictions
    unless the same field is asserted with different values.
    """

    unique = deduplicate_evidence(evidence).evidence
    conflicts: list[Contradiction] = []
    for index, left_record in enumerate(unique):
        left_attrs = left_record.attributes
        for right_record in unique[index + 1 :]:
            right_attrs = right_record.attributes
            shared_fields = sorted(set(left_attrs) & set(right_attrs) & _CONTRADICTION_FIELDS)
            for field_name in shared_fields:
                left_value = left_attrs[field_name]
                right_value = right_attrs[field_name]
                if not _scalar_conflict(left_value, right_value):
                    continue
                refs = tuple(sorted((left_record.evidence_ref, right_record.evidence_ref)))
                ordered_values = (
                    (left_value, right_value)
                    if left_record.evidence_ref == refs[0]
                    else (right_value, left_value)
                )
                contradiction_id = _contradiction_id(
                    refs[0], refs[1], field_name, ordered_values[0], ordered_values[1]
                )
                conflicts.append(
                    Contradiction(
                        contradiction_id=contradiction_id,
                        kind="VALUE_CONFLICT",
                        statement=(
                            f"Evidence reports different values for {field_name}: "
                            f"{ordered_values[0]!r} versus {ordered_values[1]!r}."
                        ),
                        evidence_refs=refs,
                        rationale=(
                            f"The same assertion field {field_name!r} has non-equal "
                            "scalar values in two independent evidence records."
                        ),
                        severity="MEDIUM",
                        status="OPEN",
                    )
                )
    return tuple(sorted(conflicts, key=lambda item: item.contradiction_id))


find_contradictions = detect_contradictions


def _coerce_conclusion(value: GroundedConclusion | Mapping[str, Any]) -> GroundedConclusion:
    if isinstance(value, GroundedConclusion):
        return value
    return GroundedConclusion.from_dict(value)


def _coerce_gap(value: EvidenceGap | Mapping[str, Any]) -> EvidenceGap:
    if isinstance(value, EvidenceGap):
        return value
    return EvidenceGap.from_dict(value)


def _coerce_contradiction(value: Contradiction | Mapping[str, Any]) -> Contradiction:
    if isinstance(value, Contradiction):
        return value
    return Contradiction.from_dict(value)


def build_grounding_assessment(
    evidence: Iterable[EvidenceRecord | Mapping[str, Any]],
    conclusions: Iterable[GroundedConclusion | Mapping[str, Any]] = (),
    gaps: Iterable[EvidenceGap | Mapping[str, Any]] = (),
    contradictions: Iterable[Contradiction | Mapping[str, Any]] | None = None,
) -> GroundingAssessment:
    """Build a v1 assessment from evidence and grounded investigation output.

    Evidence is deduplicated before references and counts are emitted.  When
    ``contradictions`` is omitted, deterministic scalar conflicts are derived
    from the retained evidence; passing an explicit iterable preserves the
    caller's reviewed contradiction set.
    """

    deduplicated = deduplicate_evidence(evidence)
    records = deduplicated.evidence
    refs = tuple(record.evidence_ref for record in records)
    normalized_conclusions = tuple(_coerce_conclusion(item) for item in conclusions)
    normalized_gaps = tuple(_coerce_gap(item) for item in gaps)
    if contradictions is None:
        normalized_contradictions = detect_contradictions(records)
    else:
        normalized_contradictions = tuple(_coerce_contradiction(item) for item in contradictions)
    return GroundingAssessment(
        evidence_refs=refs,
        conclusions=normalized_conclusions,
        gaps=normalized_gaps,
        contradictions=normalized_contradictions,
        deduplicated_evidence_count=deduplicated.unique_count,
        input_evidence_count=deduplicated.input_count,
        duplicate_evidence_count=deduplicated.duplicate_count,
    )


build_grounding = build_grounding_assessment


__all__ = [
    "EvidenceIntegrityError",
    "build_grounding",
    "build_grounding_assessment",
    "deduplicate_evidence",
    "deduplicate_evidence_records",
    "detect_contradictions",
    "detect_duplicate_evidence",
    "find_contradictions",
    "normalize_event_evidence",
    "normalize_incident_evidence",
    "normalize_investigation_evidence",
    "normalize_persisted_event",
    "normalize_persisted_incident",
    "normalize_related_event",
    "normalize_related_event_evidence",
    "normalize_tool_evidence",
    "observed_evidence_from_event",
    "observed_evidence_from_incident",
    "observed_evidence_from_related_event",
]
