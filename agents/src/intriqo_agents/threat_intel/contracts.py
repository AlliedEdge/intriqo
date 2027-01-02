"""Strict intelligence DTOs; observations are never generated explanations."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, field_validator

from intriqo_agents.contracts.execution import timestamp
from intriqo_agents.reasoning.contracts import Identifier, Ref, StrictModel

Text = Annotated[str, Field(min_length=1, max_length=1024)]
Kind = Literal["IPV4", "IPV6", "DOMAIN", "URL", "SHA256", "SHA1", "MD5"]
Verdict = Literal["MALICIOUS", "SUSPICIOUS", "BENIGN", "UNKNOWN", "INSUFFICIENT_EVIDENCE"]
NetworkScope = Literal[
    "PUBLIC",
    "PRIVATE",
    "LOOPBACK",
    "LINK_LOCAL",
    "MULTICAST",
    "RESERVED",
    "UNSPECIFIED",
    "SHARED",
    "NOT_APPLICABLE",
]
Freshness = Literal["FRESH", "STALE", "UNKNOWN", "INVALID_TIME"]
EnrichmentStatus = Literal[
    "OK",
    "NO_MATCH",
    "UNAVAILABLE",
    "TIMEOUT",
    "RATE_LIMIT",
    "INVALID_RESPONSE",
    "INELIGIBLE",
    "UNSUPPORTED",
]
EvidenceStrength = Literal["CORROBORATED", "LIMITED", "NONE", "CONFLICTING"]
TI_TOOLS = frozenset(
    {
        "ti_validate",
        "ti_normalize",
        "ti_extract",
        "ti_local_lookup",
        "ti_enrich",
        "ti_history",
        "ti_reliability",
        "ti_freshness",
        "ti_attack",
        "ti_deduplicate",
    }
)


class Indicator(StrictModel):
    indicator_id: Identifier
    kind: Kind
    original: Text
    normalized: Text
    normalization: Text
    network_scope: NetworkScope
    warnings: list[Text] = Field(default_factory=list, max_length=8)
    evidence_refs: list[Ref] = Field(max_length=16)
    observed_at: str | None = None


class Observation(StrictModel):
    source_id: Identifier
    kind: Kind
    indicator: Text
    source_reference: Text
    verdict: Literal["MALICIOUS", "SUSPICIOUS", "BENIGN", "UNKNOWN"] = "UNKNOWN"
    supporting_observation: Text | None = None
    reputation: Text | None = None
    source_confidence: Text | None = None
    detection_count: int | None = Field(default=None, ge=0, le=1000000000)
    categories: list[Text] = Field(default_factory=list, max_length=8)
    malware_families: list[Text] = Field(default_factory=list, max_length=8)
    threat_groups: list[Text] = Field(default_factory=list, max_length=8)
    campaigns: list[Text] = Field(default_factory=list, max_length=8)
    reported_techniques: list[Text] = Field(default_factory=list, max_length=8)
    observed_at: str | None = None
    published_at: str | None = None
    updated_at: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None

    @field_validator("observed_at", "published_at", "updated_at", "first_seen", "last_seen")
    @classmethod
    def dates(cls, value: str | None) -> str | None:
        if value is not None:
            timestamp(value)
        return value


class SourceInfo(StrictModel):
    source_id: Identifier
    source_type: Literal["LOCAL", "EXTERNAL"]
    supported_types: list[Kind] = Field(min_length=1, max_length=7)
    configured: bool = True
    enabled: bool = True
    authentication_required: bool = False
    independence_group: Identifier
    reliability: Literal["REVIEWED", "UNREVIEWED"] = "UNREVIEWED"
    authenticity: Literal["OPERATOR_CONFIGURED", "UNVERIFIED"] = "OPERATOR_CONFIGURED"
    timeout_seconds: float = Field(default=2.0, gt=0, le=30)
    requests_per_minute: int = Field(default=60, ge=1, le=1000)
    max_age_seconds: int = Field(default=604800, ge=60, le=31536000)
    cache_seconds: int = Field(default=300, ge=0, le=3600)
    snapshot_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None


class Quality(StrictModel):
    reliability: Literal["REVIEWED", "UNREVIEWED"]
    authenticity: Literal["OPERATOR_CONFIGURED", "UNVERIFIED"]
    freshness: Freshness
    evidence_available: bool
    independence_group: Identifier
    false_positive_risk: Text


class Enrichment(StrictModel):
    source: SourceInfo
    status: EnrichmentStatus
    observations: list[Observation] = Field(default_factory=list, max_length=4)
    retrieved_at: str
    cached: bool = False


class Mapping(StrictModel):
    attack_id: Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
    technique: Text
    tactic: Text
    subtechnique: Text | None = None
    description: Text
    supporting_observation: Text
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)
    rationale: Text
    status: Literal["SUPPORTED_BEHAVIOR", "HYPOTHESIS"]
    knowledge_reference: Text
    knowledge_version: Text


class Assessment(StrictModel):
    indicator_id: Identifier
    classification: Verdict
    evidence_strength: EvidenceStrength
    rationale: Text
    contradictions: list[Text] = Field(default_factory=list, max_length=8)
    gaps: list[Text] = Field(default_factory=list, max_length=16)
    evidence_refs: list[Ref] = Field(max_length=32)


class IntelligenceEvidence(StrictModel):
    schema_version: Literal["threat_intelligence_evidence.v1"] = "threat_intelligence_evidence.v1"
    task_id: Identifier
    incident_id: Identifier
    category: Literal["SOURCE_OBSERVATION", "DERIVED_ASSESSMENT"]
    indicator: Indicator
    parent_refs: list[Ref] = Field(min_length=1, max_length=16)
    observation: Observation | None = None
    quality: Quality | None = None
    source: SourceInfo | None = None
    retrieved_at: str
    assessment: Assessment | None = None
    mappings: list[Mapping] = Field(default_factory=list, max_length=4)
    redacted: bool = False


class IntelligenceReport(StrictModel):
    schema_version: Literal["threat_intelligence_report.v1"] = "threat_intelligence_report.v1"
    indicator_count: int = Field(ge=0, le=12)
    intelligence_refs: list[Ref] = Field(max_length=60)
    assessments: list[Assessment] = Field(max_length=12)
    gaps: list[Text] = Field(max_length=64)
    reasoning_mode: Literal["NOT_PERFORMED_DISABLED", "REQUESTED_SHARED_ENGINE"]
    confidence_interpretation: Literal["UNASSESSED_NOT_PROBABILITY"] = "UNASSESSED_NOT_PROBABILITY"
