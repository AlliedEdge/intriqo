"""Strict, versioned reasoning and provider contracts."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal, NoReturn

from pydantic import BaseModel, ConfigDict, Field

from intriqo_agents.contracts.execution import AgentType

Identifier = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._~-]*$")
]
Text = Annotated[str, Field(min_length=1, max_length=2048)]
Ref = Annotated[str, Field(min_length=1, max_length=256)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class Claim(StrictModel):
    kind: Literal["OBSERVED", "DERIVED", "HYPOTHESIS", "UNSUPPORTED", "UNKNOWN"]
    explanation: Text
    evidence_refs: Annotated[list[Ref], Field(max_length=32)]
    uncertainty: Literal["LOW", "MODERATE", "HIGH", "UNKNOWN"]
    # Ordinal model self-assessment, never a calibrated probability.
    confidence: Literal["LOW", "MODERATE", "HIGH", "UNASSESSED"]


class ToolProposal(StrictModel):
    tool: Literal["get_event", "get_incident"]
    resource_id: Identifier
    reason: Text


class ReasoningOutput(StrictModel):
    schema_version: Literal["reasoning_output.v1"]
    summary: Text
    claims: Annotated[list[Claim], Field(max_length=32)]
    uncertainty: Literal["LOW", "MODERATE", "HIGH", "UNKNOWN"]
    evidence_sufficiency: Literal["SUFFICIENT", "PARTIAL", "INSUFFICIENT"]
    missing_evidence: Annotated[list[Text], Field(max_length=32)]
    contradictions: Annotated[list[Text], Field(max_length=32)]
    recommendations: Annotated[list[Text], Field(max_length=16)]
    tool_proposals: Annotated[list[ToolProposal], Field(max_length=4)]
    policy_authorization: Literal["NOT_EVALUATED"]
    action_requests: list[dict[str, Any]] = Field(default_factory=list, max_length=6)


class Usage(StrictModel):
    input_tokens: Annotated[int, Field(ge=0, le=1000000000)] | None = None
    output_tokens: Annotated[int, Field(ge=0, le=1000000000)] | None = None


class ProviderRequest(StrictModel):
    request_id: Identifier
    model: Annotated[str, Field(min_length=1, max_length=256)]
    system: Annotated[str, Field(max_length=32768)]
    user: Annotated[str, Field(max_length=131072)]
    output_schema: dict[str, Any]
    max_output_tokens: Annotated[int, Field(gt=0, le=32768)]
    timeout_seconds: Annotated[float, Field(gt=0, le=300)]
    temperature: Annotated[float, Field(ge=0, le=2)] | None = None


class ProviderResponse(StrictModel):
    model: Annotated[str, Field(min_length=1, max_length=256)]
    content: Annotated[str, Field(max_length=65536)]
    usage: Usage = Usage()
    finish: Literal["COMPLETE", "INCOMPLETE", "REFUSED"] = "COMPLETE"


class ReasoningReceipt(StrictModel):
    schema_version: Literal["reasoning_receipt.v1"] = "reasoning_receipt.v1"
    request_id: Identifier
    task_id: Identifier
    trace_id: Identifier
    agent_id: Identifier
    status: Literal[
        "VALIDATED_PROPOSAL", "INCOMPLETE", "UNAVAILABLE", "REJECTED", "CANCELLED", "TIMED_OUT"
    ]
    provider: Identifier | None = None
    model: Annotated[str, Field(max_length=256)] | None = None
    prompt_version: Identifier | None = None
    output: ReasoningOutput | None = None
    error_category: Identifier | None = None
    excluded_evidence: dict[Ref, Literal["CONTEXT_BUDGET"]] = Field(
        default_factory=dict, max_length=128
    )
    usage: Usage = Usage()
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    retry_count: int = Field(default=0, ge=0)
    estimated_cost_usd: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    context_utilization: float = Field(default=0, ge=0, le=1)
    schema_valid: bool = False
    evidence_valid: bool = False
    semantic_valid: bool = False
    policy_authorization: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"


def strict_json(raw: str, max_bytes: int = 65536) -> Any:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > max_bytes:
        raise ValueError("JSON size limit")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def invalid(_value: str) -> NoReturn:
        raise ValueError("Non-finite JSON value")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def output_schema(agent_type: AgentType | str | None = None) -> dict[str, Any]:
    schema = ReasoningOutput.model_json_schema()
    if getattr(agent_type, "value", agent_type) == "RESPONSE":
        from intriqo_agents.response.contracts import ActionRequest

        action = ActionRequest.model_json_schema()
        schema.setdefault("$defs", {}).update(action.pop("$defs", {}))
        schema["properties"]["action_requests"]["items"] = action
    else:
        schema["properties"].pop("action_requests")
    return schema
