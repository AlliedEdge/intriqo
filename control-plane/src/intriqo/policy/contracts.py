"""Strict policy definitions and records; none contains executable expressions."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Id = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._~-]*$")]
Hash = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Code = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
Action = Literal[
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
Decision = Literal["ALLOW", "DENY", "HUMAN_APPROVAL"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class Rule(Strict):
    rule_id: Id
    actions: list[Action] = Field(min_length=1, max_length=15)
    effect: Decision
    max_operational_risk: Literal["LOW", "MODERATE", "HIGH"] = "LOW"
    max_security_risk: Literal["LOW", "MODERATE", "HIGH"] = "LOW"
    min_evidence_refs: int = Field(default=1, ge=1, le=64)
    required_evidence_kinds: list[
        Literal["EVENT", "INCIDENT", "RELATED_EVENT", "TOOL_RESULT", "OBSERVATION"]
    ] = Field(default_factory=list, max_length=5)
    require_reversible: bool = True
    require_corroboration: bool = True
    max_evidence_age_seconds: int = Field(default=300, ge=1, le=86400)
    reviewer_role: Literal["ADMIN", "ANALYST"] = "ADMIN"


class Policy(Strict):
    schema_version: Literal["security_policy.v1"] = "security_policy.v1"
    policy_id: Literal["response-security"] = "response-security"
    version: Id
    valid_from: str
    valid_until: str
    approval_ttl_seconds: int = Field(default=300, ge=1, le=3600)
    blocked_targets: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(
        default_factory=list, max_length=128
    )
    rules: list[Rule] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def coherent(self):
        from intriqo.policy.engine import instant

        if instant(self.valid_from) >= instant(self.valid_until):
            raise ValueError("Invalid policy validity")
        if len({r.rule_id for r in self.rules}) != len(self.rules):
            raise ValueError("Duplicate rule identity")
        if any(len(set(r.actions)) != len(r.actions) for r in self.rules):
            raise ValueError("Duplicate action selector")
        return self


class EvaluationRequest(Strict):
    finding_id: Id
    action_request_id: Id
    task_id: Id
    incident_id: Id
    action_request_hash: Hash


class ActivationRequest(Strict):
    version: Id | None
    expected_generation: int = Field(ge=0)


class ReviewRequest(Strict):
    decision_hash: Hash | None = None
    action_request_hash: Hash
    policy_hash: Hash
    context_hash: Hash
    choice: Literal["APPROVE", "REJECT"]


class RuleResult(Strict):
    rule_id: Id
    effect: Decision
    passed: bool
    reasons: list[Code] = Field(max_length=32)


class Evaluation(Strict):
    decision: Decision
    reasons: list[Code] = Field(max_length=64)
    rule_results: list[RuleResult] = Field(max_length=64)
    approval_required: bool
    reviewer_role: Literal["ADMIN", "ANALYST"]
    execution_permitted: Literal[False] = False


class DecisionRecord(Strict):
    schema_version: Literal["policy_decision.v2"] = "policy_decision.v2"
    decision_id: Id
    finding_id: Id
    action_request_id: Id
    action_request_hash: Hash
    task_id: Id
    incident_id: Id
    agent_identity: str = Field(max_length=128)
    policy_id: str = Field(max_length=128)
    policy_version: str = Field(max_length=128)
    policy_hash: Hash
    policy_generation: int = Field(ge=0)
    context_hash: Hash
    evaluated_at: str
    valid_until: str
    result: Evaluation
    approval_id: Id | None
    reviewer_reference: Id | None
    audit_reference: Id

    @field_validator("evaluated_at", "valid_until")
    @classmethod
    def aware(cls, value):
        from intriqo.policy.engine import instant

        instant(value)
        return value
