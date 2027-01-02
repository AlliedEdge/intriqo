"""Proposal contracts. No command, execution or authorization fields are accepted."""

from typing import Any, Literal

from pydantic import Field, model_validator

from intriqo_agents.contracts.execution import timestamp
from intriqo_agents.reasoning.contracts import Identifier, Ref, StrictModel, Text

ActionType = Literal[
    "REVIEW_INCIDENT",
    "PRESERVE_EVIDENCE",
    "INCREASE_MONITORING",
    "NOTIFY_ANALYST",
    "BLOCK_IP",
    "RESTRICT_CONNECTION",
    "TEMPORARY_NETWORK_RULE",
    "RATE_LIMIT_SOURCE",
    "ISOLATE_HOST",
    "INVESTIGATE_ENDPOINT",
    "REVIEW_CREDENTIALS",
    "ESCALATE_SEVERITY",
    "WATCHLIST_INDICATOR",
    "ADDITIONAL_LOGGING",
    "EXPORT_INCIDENT_SUMMARY",
]
Risk = Literal["LOW", "MODERATE", "HIGH", "UNKNOWN"]


class Target(StrictModel):
    entity: Literal["INCIDENT", "IP"]
    identifier: str = Field(min_length=1, max_length=128)
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)


class ActionRequest(StrictModel):
    schema_version: Literal["action_request.v2"] = "action_request.v2"
    action_request_id: Identifier
    task_id: Identifier
    incident_id: Identifier
    action_type: ActionType
    target: Target
    justification: Text
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)
    assessment_ref: Identifier
    expected_security_benefit: Text
    operational_impact: Text
    security_risk: Risk
    operational_risk: Risk
    reversibility: Literal["REVERSIBLE", "PARTIAL", "UNKNOWN"]
    rollback_instructions: Text
    rollback_obstacles: Text
    verification: list[Text] = Field(min_length=1, max_length=8)
    required_permissions: list[Literal["ANALYST_REVIEW", "NETWORK_ADMIN", "ENDPOINT_ADMIN"]] = (
        Field(min_length=1, max_length=3)
    )
    human_approval_required: Literal[True] = True
    policy_authorization: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
    execution_support: Literal["UNSUPPORTED"] = "UNSUPPORTED"
    recommendation_status: Literal[
        "INFORMATIONAL", "RECOMMENDATION", "REQUIRES_APPROVAL", "NOT_RECOMMENDED"
    ]
    created_at: str
    expires_at: str

    @model_validator(mode="after")
    def dates(self) -> "ActionRequest":
        created, expiry = timestamp(self.created_at), timestamp(self.expires_at)
        if not 0 < (expiry - created).total_seconds() <= 3600:
            raise ValueError("Proposal must expire within one hour")
        return self


class FindingProjection(StrictModel):
    finding_id: Identifier
    upstream_task_id: Identifier
    incident_id: Identifier
    event_id: Identifier
    specialist: Literal["INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"]
    status: Literal["SUCCESS", "INCONCLUSIVE"]
    summary: str = Field(max_length=1024)
    upstream_refs: list[Ref] = Field(min_length=1, max_length=64)
    upstream_hashes: list[str] = Field(min_length=1, max_length=64)
    gaps: list[str] = Field(max_length=32)
    contradictions: list[str] = Field(max_length=32)
    analysis: dict[str, Any]


class Assessment(StrictModel):
    assessment_id: Identifier
    classification: Literal[
        "CONFIRMED_MALICIOUS",
        "SUSPECTED_MALICIOUS",
        "ANOMALOUS_UNCONFIRMED",
        "BENIGN_OR_AUTHORIZED",
        "INSUFFICIENT_EVIDENCE",
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
    evidence_sufficiency: Literal["PARTIAL", "INSUFFICIENT"]
    affected_entities: list[Target] = Field(max_length=16)
    evidence_refs: list[Ref] = Field(min_length=1, max_length=16)
    rationale: Text
    gaps: list[str] = Field(max_length=64)
    contradictions: list[str] = Field(max_length=32)
    available_specialists: list[
        Literal["INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"]
    ] = Field(max_length=4)
    investigation_support: Literal["DETECTION_REVIEWED", "INCOMPLETE", "UNAVAILABLE"]
    intelligence_quality: Literal[
        "CURRENT_REVIEWED_ADVERSE",
        "HISTORICAL_OR_UNVERIFIED",
        "CONFLICTING",
        "NO_ADVERSE_OBSERVATION",
        "UNAVAILABLE",
    ]
    correlation_support: Literal["RELATED_OBSERVATIONS", "WEAK_OR_INSUFFICIENT", "UNAVAILABLE"]
    operational_context: Literal["UNVERIFIED"] = "UNVERIFIED"
    threat_confidence: Literal["UNASSESSED_NOT_PROBABILITY"] = "UNASSESSED_NOT_PROBABILITY"


class Report(StrictModel):
    schema_version: Literal["response_report.v1"] = "response_report.v1"
    task_id: Identifier
    incident_id: Identifier
    catalogue_version: Literal["response_catalogue.v1", "response_catalogue.v2"] = "response_catalogue.v1"
    assessment: Assessment
    actions: list[ActionRequest] = Field(max_length=6)
    catalogue: list[dict[str, Any]] = Field(max_length=16)
    strategy: Text
    context_gaps: list[str] = Field(max_length=16)
    reasoning_mode: Literal["NOT_PERFORMED_DISABLED", "REQUESTED_SHARED_ENGINE"]
    created_at: str
    policy_authorization: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
