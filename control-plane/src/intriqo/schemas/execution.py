"""Optional v1 execution receipt in existing finding metadata.

This validates implementation identity, not JWT authorization. Existing findings
without a receipt retain their historical contract.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, StrictStr

Identifier = Annotated[str, Field(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")]
Text = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]
AgentType = Literal["INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"]
Version = Literal["agent_execution.v1"]
Tool = Literal[
    "get_task",
    "get_event",
    "get_incident",
    "get_related_events",
    "list_findings",
    "submit_finding",
    "update_task_status",
    "renew_task_lease",
    "get_correlation_context",
        "get_response_context", "response_assess",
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

]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Capability(StrictModel):
    task_types: list[AgentType] = Field(min_length=1, max_length=4)
    evidence_tools: list[Tool] = Field(max_length=29)
    input_schema: Literal["control_plane_task.v1"]
    output_schema: Version
    requires_llm: Literal[False]


class Identity(StrictModel):
    agent_id: Identifier
    agent_type: AgentType
    implementation_version: Annotated[str, Field(strict=True, pattern=r"^\d+\.\d+\.\d+$")]
    capability: Capability
    permission_profile: Literal["task_scoped_evidence.v1"]
    available: StrictBool
    schema_version: Version


class FindingText(StrictModel):
    text: Text


class ExecutionReceipt(StrictModel):
    schema_version: Version
    task_id: Identifier
    agent: Identity
    status: Literal["SUCCESS", "PARTIAL_SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED"]
    findings: list[FindingText] = Field(max_length=256)
    evidence_refs: list[StrictStr] = Field(max_length=256)
    errors: list[Text] = Field(max_length=256)
    warnings: list[Text] = Field(max_length=256)
    duration_seconds: float = Field(strict=True, ge=0, allow_inf_nan=False)
    trace_id: Identifier
    started_at: AwareDatetime
    ended_at: AwareDatetime
    attempt: int = Field(strict=True, ge=1, le=1)
    incident_id: Identifier
    retry_count: int = Field(strict=True, ge=0)
    lease_renewal_failures: int = Field(strict=True, ge=0)


def validate_execution_receipt(task, payload):
    raw = payload.finding_metadata.get("execution")
    if raw is None and "execution" not in payload.finding_metadata:
        return
    try:
        receipt = ExecutionReceipt.model_validate(raw)
        mapped = {
            "SUCCESS": "SUCCESS",
            "PARTIAL_SUCCESS": "INCONCLUSIVE",
            "FAILED": "FAILED",
            "TIMED_OUT": "FAILED",
            "CANCELLED": "FAILED",
        }
        if (
            receipt.task_id != task.task_id
            or receipt.incident_id != task.incident_id
            or receipt.agent.agent_id != payload.agent_name
            or receipt.agent.agent_type != task.task_type
            or task.task_type not in receipt.agent.capability.task_types
            or receipt.status not in mapped
            or mapped[receipt.status] != payload.status
            or [f.text for f in receipt.findings] != payload.findings
            or set(receipt.evidence_refs) != {e["evidence_ref"] for e in payload.evidence}
            or receipt.ended_at < receipt.started_at
            or (payload.status == "FAILED" and not receipt.errors)
        ):
            raise ValueError("Receipt disagrees with assigned task/result")
        execution = task.context.get("execution", {})
        if receipt.trace_id != execution.get("trace_id", task.task_id):
            raise ValueError("Receipt trace mismatch")
        if len(set(receipt.agent.capability.task_types)) != len(
            receipt.agent.capability.task_types
        ):
            raise ValueError("Duplicate capability")
    except (ValueError, TypeError, KeyError, AttributeError):
        # Pydantic errors contain input values. Do not log those as security text.
        raise ValueError("Invalid execution receipt") from None
