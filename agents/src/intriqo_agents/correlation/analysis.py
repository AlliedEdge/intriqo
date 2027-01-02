"""Exact-match indexes and bounded consecutive-event analysis, never causal attribution."""

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from datetime import timezone
from typing import Literal

from intriqo_agents.contracts.execution import timestamp
from intriqo_agents.correlation.contracts import (
    AnalysisInput,
    Classification,
    Entity,
    Event,
    Node,
    Pattern,
    Relation,
    Relationship,
    TimelineEntry,
)
from intriqo_agents.state.evidence import EvidenceRecord
from intriqo_agents.threat_intel.indicators import FIELDS, normalize


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def event_summary(record: EvidenceRecord) -> tuple[Event, list[str]]:
    raw = record.to_dict()["attributes"]
    gaps = []
    observed = raw.get("timestamp", record.observed_at)
    try:
        observed = timestamp(observed).astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError, AttributeError):
        observed = None
        gaps.append("UNKNOWN_EVENT_TIME:" + record.evidence_ref)
    entities = {}
    endpoint_aliases: dict[str, set[str]] = {}
    details = raw.get("details", {})
    for data in (raw, details):
        if not isinstance(data, dict):
            continue
        for key, kind in FIELDS.items():
            if data.get(key) is None:
                continue
            try:
                item = normalize(data[key], kind)
            except (ValueError, TypeError):
                gaps.append("INVALID_ENTITY:" + record.evidence_ref + ":" + key)
                continue
            entities[item.indicator_id] = Entity(
                entity_id=item.indicator_id, kind=item.kind, value=item.normalized
            )
            if key in {"source_address", "source_ip"}:
                endpoint_aliases.setdefault("source", set()).add(item.indicator_id)
            if key in {"destination_address", "destination_ip"}:
                endpoint_aliases.setdefault("destination", set()).add(item.indicator_id)
        entity_kind: Literal["PORT", "PROTOCOL", "HOST"]
        for key in (
            "source_port",
            "destination_port",
            "target_port",
            "protocol",
            "transport_protocol",
            "host",
            "hostname",
        ):
            value = data.get(key)
            if value is None:
                continue
            if key.endswith("port"):
                if type(value) is not int or not 1 <= value <= 65535:
                    gaps.append("INVALID_PORT:" + record.evidence_ref)
                    continue
                entity_kind, value = "PORT", str(value)
            elif key in {"protocol", "transport_protocol"}:
                if not isinstance(value, str) or value.upper() not in {
                    "TCP",
                    "UDP",
                    "ICMP",
                    "ICMPV6",
                }:
                    continue
                entity_kind, value = "PROTOCOL", value.upper()
            else:
                # Host labels are exact opaque observations, never resolved or case folded.
                if (
                    not isinstance(value, str)
                    or not value
                    or len(value) > 128
                    or any(ord(c) < 33 for c in value)
                ):
                    continue
                entity_kind = "HOST"
            key_id = digest(entity_kind + ":" + value)
            entities[key_id] = Entity(entity_id=key_id, kind=entity_kind, value=value)
    roles = {k: next(iter(v)) if len(v) == 1 else None for k, v in endpoint_aliases.items()}
    if any(v is None for v in roles.values()):
        gaps.append("CONFLICTING_ENDPOINT_ALIASES:" + record.evidence_ref)
    items = list(entities.values())
    if len(items) > 12:
        gaps.append("EVENT_ENTITY_LIMIT:" + record.evidence_ref)
    items = items[:12]
    retained = {e.entity_id for e in items}
    ports = (
        details.get("ports", details.get("destination_ports", details.get("targeted_ports")))
        if isinstance(details, dict)
        else None
    )
    scan = (
        raw.get("event_type") in {"PORT_SCAN", "UDP_SCAN", "PORT_SCAN_DETECTED"}
        and isinstance(ports, list)
        and all(type(p) is int and 1 <= p <= 65535 for p in ports)
        and len(set(ports)) >= 2
    )
    return Event(
        event_ref=record.evidence_ref,
        timestamp=observed,
        event_type=str(raw.get("event_type") or "UNKNOWN")[:128],
        entities=items,
        source=roles.get("source") if roles.get("source") in retained else None,
        destination=roles.get("destination") if roles.get("destination") in retained else None,
        scan_supported=scan,
    ), gaps


def ordered(events: Iterable[Event]) -> list[Event]:
    return sorted(
        events,
        key=lambda e: (
            e.timestamp is None,
            timestamp(e.timestamp) if e.timestamp else 0,
            e.event_ref,
        ),
    )


def delta(a: Event, b: Event) -> float | None:
    return (
        abs((timestamp(b.timestamp) - timestamp(a.timestamp)).total_seconds())
        if a.timestamp and b.timestamp
        else None
    )


def entity_nodes(data: AnalysisInput) -> list[Node]:
    indexed: defaultdict[str, list[str]] = defaultdict(list)
    values = {}
    for event in data.events:
        for entity in event.entities:
            indexed[entity.entity_id].append(event.event_ref)
            values[entity.entity_id] = entity
    keys = sorted(indexed)[: data.policy.max_entities]
    return [
        Node(
            node_id="entity:" + k,
            kind="ENTITY",
            label=values[k].kind + ":" + values[k].value,
            evidence_refs=sorted(set(indexed[k])),
        )
        for k in keys
    ]


def timeline(data: AnalysisInput) -> list[TimelineEntry]:
    counts: defaultdict[str, int] = defaultdict(int)
    for e in data.events:
        if e.timestamp:
            counts[e.timestamp] += 1
    result = []
    entity_ids = {n.node_id for n in entity_nodes(data)}
    for rank, e in enumerate(ordered(data.events)):
        findings = sorted(
            f.evidence_ref for f in data.findings if "ev:v1:cp:event:" + f.event_id == e.event_ref
        )
        result.append(
            TimelineEntry(
                event_ref=e.event_ref,
                timestamp=e.timestamp,
                event_type=e.event_type,
                entity_refs=[
                    "entity:" + v.entity_id
                    for v in e.entities
                    if "entity:" + v.entity_id in entity_ids
                ],
                finding_refs=findings,
                evidence_refs=[e.event_ref] + findings,
                order=rank if e.timestamp else None,
                ordering="UNKNOWN"
                if not e.timestamp
                else "TIED"
                if counts[e.timestamp] > 1
                else "KNOWN",
                explanation="Observed event time; equal timestamps do not establish order."
                if e.timestamp
                else "Timestamp unavailable; temporal position unknown.",
            )
        )
    return result


def edge(
    a: Event, b: Event, kind: Relation, *, entity: str | None = None, hypothesis: bool = False
) -> Relationship:
    refs = sorted({a.event_ref, b.event_ref})
    identifier = digest("|".join([a.event_ref, b.event_ref, kind, entity or ""]))
    return Relationship(
        relationship_id=identifier,
        source=a.event_ref,
        target=b.event_ref,
        relationship_type=kind,
        evidence_refs=refs,
        derivation_method="indexed-exact-match.v1",
        observation_timestamps=[a.timestamp, b.timestamp],
        delta_seconds=delta(a, b),
        entity_id=entity,
        explanation="Exact observed relationship; shared infrastructure and authorized activity remain alternatives.",
        validation_status="HYPOTHESIS" if hypothesis else "DETERMINISTIC",
        classification="POTENTIALLY_RELATED"
        if hypothesis
        else "WEAKLY_RELATED"
        if kind == "TEMPORALLY_ADJACENT"
        else "DIRECTLY_RELATED",
    )


def shared(data: AnalysisInput) -> list[Relationship]:
    indexes: defaultdict[str, list[Event]] = defaultdict(list)
    for e in ordered(data.events):
        for ent in e.entities:
            # Common protocols and ports are context, not sufficient relatedness.
            if ent.kind in {"PORT", "PROTOCOL"}:
                continue
            indexes[ent.entity_id].append(e)
    relationships = []
    for key, events in sorted(indexes.items()):
        # A sparse consecutive chain preserves connectivity without quadratic cliques.
        for a, b in zip(events, events[1:]):
            distance = delta(a, b)
            if distance is not None and distance > data.policy.window_seconds:
                continue
            kind: Relation = (
                "SAME_SOURCE_IP"
                if a.source == b.source == key
                else "SAME_DESTINATION_IP"
                if a.destination == b.destination == key
                else "SHARED_INDICATOR"
            )
            relationships.append(edge(a, b, kind, entity=key))
    return relationships


def temporal(data: AnalysisInput) -> list[Relationship]:
    result = []
    events = [e for e in ordered(data.events) if e.timestamp]
    for a, b in zip(events, events[1:]):
        distance = delta(a, b)
        if distance is not None and distance <= min(
            data.policy.adjacency_seconds, data.policy.window_seconds
        ):
            result.append(
                edge(a, b, "TEMPORALLY_ADJACENT").model_copy(
                    update={
                        "derivation_method": "ordered-adjacency.v1",
                        "explanation": "Temporal proximity only; this is not evidence of common cause or an attack relationship.",
                    }
                )
            )
    return result


def behaviors(data: AnalysisInput) -> tuple[list[Relationship], list[Pattern]]:
    groups: defaultdict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for e in ordered(data.events):
        if e.source and e.destination and e.timestamp and e.event_type != "UNKNOWN":
            groups[(e.source, e.destination, e.event_type)].append(e)
    relations = []
    patterns = []
    for (_, _, kind), events in sorted(groups.items()):
        segments = []
        current: list[Event] = []
        for event in events:
            distance = delta(current[0], event) if current else None
            if distance is not None and distance > data.policy.window_seconds:
                segments.append(current)
                current = []
            current.append(event)
        segments.append(current)
        for cluster in segments:
            if len(cluster) < 2:
                continue
            span = delta(cluster[0], cluster[-1])
            assert span is not None
            patterns.append(
                Pattern(
                    event_refs=[e.event_ref for e in cluster],
                    event_type=kind,
                    count=len(cluster),
                    span_seconds=span,
                    rate_per_minute=(len(cluster) - 1) * 60 / span if span else None,
                    burst=any(
                        (elapsed := delta(cluster[i], cluster[i + data.policy.burst_count - 1]))
                        is not None
                        and elapsed <= data.policy.burst_seconds
                        for i in range(len(cluster) - data.policy.burst_count + 1)
                    ),
                    explanation="Repeated detector observations on the same directional endpoints; counts do not prove attacks.",
                )
            )
            for a, b in zip(cluster, cluster[1:]):
                relations.append(
                    edge(a, b, "REPEATED_BEHAVIOUR").model_copy(
                        update={"derivation_method": "directional-behavior-window.v1"}
                    )
                )
    return relations, patterns


def hypotheses(data: AnalysisInput) -> tuple[list[Node], list[Relationship]]:
    nodes = []
    relationships = []
    groups: defaultdict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in ordered(data.events):
        if e.source and e.destination and e.timestamp:
            groups[(e.source, e.destination)].append(e)
    for events in groups.values():
        for a, b in zip(events, events[1:]):
            distance = delta(a, b)
            if (
                not a.scan_supported
                or b.event_type
                not in {"ML_ANOMALY", "SYN_FLOOD", "CONNECTION_ATTEMPT", "SUSPICIOUS_CONNECTION"}
                or distance is None
                or not 0 < distance <= data.policy.window_seconds
            ):
                continue
            node_id = "hypothesis:" + digest(a.event_ref + "|" + b.event_ref)
            nodes.append(
                Node(
                    node_id=node_id,
                    kind="HYPOTHESIS",
                    attack_id="T1046",
                    attack_reference="https://attack.mitre.org/techniques/T1046/",
                    knowledge_version="3.2; reviewed 2026-12-03",
                    label="T1046-compatible enumeration followed by another observation; later attack stage unknown.",
                    evidence_refs=[a.event_ref, b.event_ref],
                )
            )
            for event in (a, b):
                rel = edge(a, b, "SUPPORTS_HYPOTHESIS", hypothesis=True)
                relationships.append(
                    rel.model_copy(
                        update={
                            "source": event.event_ref,
                            "target": node_id,
                            "relationship_id": digest(event.event_ref + "|" + node_id),
                            "derivation_method": "partial-sequence.v1",
                            "explanation": "Partial sequence hypothesis only. Authorized scanning or unrelated later activity are alternatives; no initial access, compromise or complete chain is established.",
                        }
                    )
                )
    return nodes, relationships


def finding_edges(data: AnalysisInput) -> list[Relationship]:
    events = {e.event_ref: e for e in data.events}
    result = []
    for finding in data.findings:
        ref = "ev:v1:cp:event:" + finding.event_id
        if ref not in events:
            continue
        e = events[ref]
        result.append(
            Relationship(
                relationship_id=digest(finding.evidence_ref + "|" + ref),
                source=finding.evidence_ref,
                target=ref,
                relationship_type="RELATED_FINDING",
                evidence_refs=[finding.evidence_ref, ref],
                derivation_method="persisted-finding-assignment.v1",
                observation_timestamps=[None, e.timestamp],
                explanation="Validated upstream finding assigned to this event; its conclusions remain source assertions.",
                validation_status="DETERMINISTIC",
                classification="DIRECTLY_RELATED",
            )
        )
    return result


def candidates(data: AnalysisInput) -> tuple[list[Relationship], list[Node], list[Pattern]]:
    hs, hr = hypotheses(data)
    br, patterns = behaviors(data)
    # Exact and finding links take priority over purely temporal edges.
    edges = shared(data) + finding_edges(data) + intelligence_edges(data) + br + hr + temporal(data)
    unique = {r.relationship_id: r for r in edges}
    return list(unique.values()), hs, patterns


def validate_relationship_proposal(proposal: object, data: AnalysisInput) -> Relationship:
    """Model/direct callers cannot promote new relationships or alter deterministic labels."""
    validated = Relationship.model_validate(proposal)
    valid = {r.relationship_id: r for r in candidates(data)[0]}
    if valid.get(validated.relationship_id) != validated:
        raise ValueError("Unsupported relationship proposal")
    return validated


def classification(relationships: Iterable[Relationship], event_count: int) -> Classification:
    if event_count < 2:
        return "INSUFFICIENT_EVIDENCE"
    if any(
        r.relationship_type
        in {"SAME_SOURCE_IP", "SAME_DESTINATION_IP", "SHARED_INDICATOR", "REPEATED_BEHAVIOUR"}
        for r in relationships
    ):
        return "DIRECTLY_RELATED"
    if any(r.validation_status == "HYPOTHESIS" for r in relationships):
        return "POTENTIALLY_RELATED"
    if any(r.relationship_type == "TEMPORALLY_ADJACENT" for r in relationships):
        return "WEAKLY_RELATED"
    return "INSUFFICIENT_EVIDENCE"


def intelligence_nodes(data: AnalysisInput) -> list[Node]:
    result = []
    # Eight observation nodes across the whole graph; original findings retain all projected observations.
    for finding in data.findings:
        for item in finding.intelligence:
            result.append(
                Node(
                    node_id="intelligence:"
                    + digest(finding.evidence_ref + "|" + item.observation_ref),
                    kind="INTELLIGENCE",
                    label=f"{item.source_id}: {item.verdict}; {item.freshness}; source assertion only.",
                    evidence_refs=[finding.evidence_ref],
                )
            )
    capacity = max(0, 64 - (1 + len(data.events) + len(entity_nodes(data)) + len(data.findings)))
    return result[: min(8, capacity)]


def intelligence_edges(data: AnalysisInput) -> list[Relationship]:
    result = []
    allowed = {n.node_id for n in intelligence_nodes(data)}
    for finding in data.findings:
        for item in finding.intelligence:
            node = "intelligence:" + digest(finding.evidence_ref + "|" + item.observation_ref)
            if node not in allowed:
                continue
            result.append(
                Relationship(
                    relationship_id=digest(node + "|" + finding.evidence_ref),
                    source=node,
                    target=finding.evidence_ref,
                    relationship_type="RELATED_INTELLIGENCE",
                    evidence_refs=[finding.evidence_ref],
                    derivation_method="persisted-intelligence-membership.v1",
                    observation_timestamps=[None, None],
                    delta_seconds=None,
                    explanation="Original source assertion preserved by the validated finding projection; not verified current activity.",
                    validation_status="DETERMINISTIC",
                    classification="DIRECTLY_RELATED",
                )
            )
        for event in data.events:
            for indicator_id in sorted(
                set(finding.indicators) & {e.entity_id for e in event.entities}
            ):
                result.append(
                    Relationship(
                        relationship_id=digest(
                            finding.evidence_ref + "|" + event.event_ref + "|" + indicator_id
                        ),
                        source=finding.evidence_ref,
                        target=event.event_ref,
                        relationship_type="FINDING_INDICATOR",
                        evidence_refs=[finding.evidence_ref, event.event_ref],
                        derivation_method="normalized-finding-indicator.v1",
                        observation_timestamps=[None, event.timestamp],
                        entity_id=indicator_id,
                        explanation="Exact normalized indicator in the finding and event; reputation does not establish maliciousness.",
                        validation_status="DETERMINISTIC",
                        classification="DIRECTLY_RELATED",
                    )
                )
    return result
