"""Strict graph, timeline and analytical policy contracts."""

from typing import Literal

from pydantic import Field

from intriqo_agents.reasoning.contracts import Identifier, Ref, StrictModel

Text = str
COR_TOOLS = frozenset(
    {
        "cor_timeline",
        "cor_windows",
        "cor_entities",
        "cor_indicators",
        "cor_behaviors",
        "cor_relationships",
        "cor_findings",
        "cor_refs",
        "cor_deduplicate",
        "cor_consistency",
    }
)
Relation = Literal[
    "SAME_SOURCE_IP",
    "SAME_DESTINATION_IP",
    "SHARED_INDICATOR",
    "TEMPORALLY_ADJACENT",
    "REPEATED_BEHAVIOUR",
    "RELATED_FINDING",
    "RELATED_INTELLIGENCE",
    "FINDING_INDICATOR",
    "SUPPORTS_HYPOTHESIS",
]
Classification = Literal[
    "DIRECTLY_RELATED",
    "POTENTIALLY_RELATED",
    "WEAKLY_RELATED",
    "UNRELATED",
    "INSUFFICIENT_EVIDENCE",
]


class Policy(StrictModel):
    window_seconds: int = Field(default=3600, ge=1, le=86400)
    adjacency_seconds: int = Field(default=300, ge=1, le=3600)
    burst_seconds: int = Field(default=60, ge=1, le=3600)
    burst_count: int = Field(default=3, ge=2, le=16)
    max_events: int = Field(default=12, ge=1, le=16)
    max_findings: int = Field(default=6, ge=0, le=8)
    max_entities: int = Field(default=24, ge=1, le=32)
    max_relationships: int = Field(default=32, ge=1, le=48)


class Entity(StrictModel):
    entity_id: Identifier
    kind: Literal[
        "IPV4", "IPV6", "DOMAIN", "URL", "SHA256", "SHA1", "MD5", "PORT", "PROTOCOL", "HOST"
    ]
    value: str = Field(min_length=1, max_length=1024)


class Event(StrictModel):
    event_ref: Ref
    timestamp: str | None
    event_type: str = Field(max_length=128)
    source: str | None = Field(default=None, max_length=64)
    destination: str | None = Field(default=None, max_length=64)
    entities: list[Entity] = Field(max_length=12)
    scan_supported: bool = False


class IntelligenceContext(StrictModel):
    observation_ref: Ref
    indicator_id: Identifier
    source_id: Identifier
    verdict: Literal["MALICIOUS", "SUSPICIOUS", "BENIGN", "UNKNOWN"]
    freshness: Literal["FRESH", "STALE", "UNKNOWN", "INVALID_TIME"]
    retrieved_at: str


class Finding(StrictModel):
    evidence_ref: Ref
    finding_id: Identifier
    upstream_task_id: Identifier
    incident_id: Identifier
    event_id: Identifier
    agent_name: str = Field(max_length=128)
    source: str | None = Field(max_length=32)
    status: Literal["SUCCESS", "INCONCLUSIVE"]
    summary: str = Field(max_length=2048)
    upstream_refs: list[Ref] = Field(max_length=64)
    upstream_hashes: list[str] = Field(max_length=64)
    indicators: list[str] = Field(max_length=12)
    intelligence: list[IntelligenceContext] = Field(default_factory=list, max_length=8)
    contradictions: list[str] = Field(max_length=16)
    gaps: list[str] = Field(max_length=16)


class Node(StrictModel):
    node_id: Ref
    kind: Literal["EVENT", "INCIDENT", "ENTITY", "FINDING", "INTELLIGENCE", "HYPOTHESIS"]
    label: str = Field(max_length=1024)
    attack_id: Literal["T1046"] | None = None
    attack_reference: Literal["https://attack.mitre.org/techniques/T1046/"] | None = None
    knowledge_version: Literal["3.2; reviewed 2026-12-03"] | None = None
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)


class Relationship(StrictModel):
    relationship_id: Identifier
    source: Ref
    target: Ref
    relationship_type: Relation
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)
    derivation_method: str = Field(max_length=128)
    observation_timestamps: list[str | None] = Field(min_length=2, max_length=2)
    explanation: str = Field(max_length=512)
    validation_status: Literal["DETERMINISTIC", "HYPOTHESIS"]
    classification: Classification
    entity_id: str | None = Field(default=None, max_length=64)
    delta_seconds: float | None = Field(default=None, ge=0, le=86400)


class TimelineEntry(StrictModel):
    event_ref: Ref
    timestamp: str | None
    event_type: str = Field(max_length=128)
    entity_refs: list[Ref] = Field(max_length=12)
    finding_refs: list[Ref] = Field(max_length=8)
    evidence_refs: list[Ref] = Field(min_length=1, max_length=9)
    order: int | None = Field(default=None, ge=0, le=15)
    ordering: Literal["KNOWN", "TIED", "UNKNOWN"]
    explanation: str = Field(max_length=256)


class Pattern(StrictModel):
    event_refs: list[Ref] = Field(min_length=2, max_length=16)
    event_type: str = Field(max_length=128)
    count: int = Field(ge=2, le=16)
    span_seconds: float = Field(ge=0, le=86400)
    rate_per_minute: float | None = Field(default=None, ge=0)
    burst: bool
    explanation: str = Field(max_length=256)


class Graph(StrictModel):
    schema_version: Literal["correlation_graph.v1"] = "correlation_graph.v1"
    task_id: Identifier
    incident_id: Identifier
    policy: Policy
    nodes: list[Node] = Field(max_length=64)
    relationships: list[Relationship] = Field(max_length=48)
    timeline: list[TimelineEntry] = Field(max_length=16)
    patterns: list[Pattern] = Field(max_length=16)
    classification: Classification
    contradictions: list[str] = Field(max_length=32)
    gaps: list[str] = Field(max_length=64)
    evidence_refs: list[Ref] = Field(max_length=25)
    reasoning_mode: Literal["NOT_PERFORMED_DISABLED", "REQUESTED_SHARED_ENGINE"]
    confidence_interpretation: Literal["UNASSESSED_NOT_PROBABILITY"] = "UNASSESSED_NOT_PROBABILITY"


class AnalysisInput(StrictModel):
    events: list[Event] = Field(max_length=16)
    findings: list[Finding] = Field(default_factory=list, max_length=8)
    incident_ref: Ref
    policy: Policy


class AnalysisOutput(StrictModel):
    nodes: list[Node] = Field(default_factory=list, max_length=64)
    relationships: list[Relationship] = Field(default_factory=list, max_length=48)
    timeline: list[TimelineEntry] = Field(default_factory=list, max_length=16)
    patterns: list[Pattern] = Field(default_factory=list, max_length=16)
    gaps: list[str] = Field(default_factory=list, max_length=64)
