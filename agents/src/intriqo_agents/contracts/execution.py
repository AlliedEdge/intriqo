"""Versioned execution values; no transport credentials or persistence state."""

from __future__ import annotations

import math
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from intriqo_agents.state.evidence import canonical_json, validate_evidence_ref
from intriqo_agents.state.result import AgentResult

VERSION = "agent_execution.v1"
TASK_SCHEMA = "control_plane_task.v1"
TOOLS = frozenset(
    {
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

    }
)


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}", value):
        raise ValueError("Invalid execution identifier")
    return value


def timestamp(value: Any) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Expected timezone-aware timestamp")
    return value


class AgentType(str, Enum):
    INVESTIGATION = "INVESTIGATION"
    THREAT_INTEL = "THREAT_INTEL"
    CORRELATION = "CORRELATION"
    RESPONSE = "RESPONSE"


class ExecutionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True)
class Capability:
    task_types: tuple[AgentType, ...]
    evidence_tools: frozenset[str]
    input_schema: str = TASK_SCHEMA
    output_schema: str = VERSION
    requires_llm: bool = False

    def __post_init__(self) -> None:
        if (
            not isinstance(self.task_types, tuple)
            or not self.task_types
            or any(not isinstance(t, AgentType) for t in self.task_types)
            or len(set(self.task_types)) != len(self.task_types)
        ):
            raise ValueError("Capabilities require distinct typed task types")
        if not isinstance(self.evidence_tools, frozenset) or not self.evidence_tools <= TOOLS:
            raise ValueError("Unsupported evidence tools")
        if self.input_schema != TASK_SCHEMA or self.output_schema != VERSION:
            raise ValueError("Unsupported contract version")
        if self.requires_llm is not False:
            raise ValueError("No LLM runtime is authorized")


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    agent_type: AgentType
    implementation_version: str
    capability: Capability
    permission_profile: str = "task_scoped_evidence.v1"
    available: bool = True
    schema_version: str = VERSION

    def __post_init__(self) -> None:
        identifier(self.agent_id)
        if not isinstance(self.agent_type, AgentType) or not isinstance(
            self.capability, Capability
        ):
            raise ValueError("Invalid agent type or capability")
        if self.agent_type not in self.capability.task_types:
            raise ValueError("Agent type must be supported by capability")
        if not isinstance(self.implementation_version, str) or not re.fullmatch(
            r"\d+\.\d+\.\d+", self.implementation_version
        ):
            raise ValueError("Expected implementation semantic version")
        if (
            self.permission_profile != "task_scoped_evidence.v1"
            or type(self.available) is not bool
            or self.schema_version != VERSION
        ):
            raise ValueError("Invalid permission profile, availability or version")

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "agent_type": self.agent_type.value,
            "implementation_version": self.implementation_version,
            "permission_profile": self.permission_profile,
            "available": self.available,
            "schema_version": self.schema_version,
            "capability": {
                "task_types": [t.value for t in self.capability.task_types],
                "evidence_tools": sorted(self.capability.evidence_tools),
                "input_schema": self.capability.input_schema,
                "output_schema": self.capability.output_schema,
                "requires_llm": self.capability.requires_llm,
            },
        }


@dataclass(frozen=True)
class ExecutionTask:
    """Validated projection of the CP DTO, never another stored task."""

    task_id: str
    task_type: AgentType
    incident_id: str
    event_ids: tuple[str, ...]
    priority: str
    status: str
    created_at: datetime
    deadline: datetime | None
    trace_id: str
    claim_expires_at: datetime | None
    prerequisites: tuple[str, ...] = ()
    workflow_id: str | None = None
    schema_version: str = TASK_SCHEMA

    def __post_init__(self) -> None:
        for value in (
            self.task_id,
            self.incident_id,
            self.trace_id,
            *self.event_ids,
            *self.prerequisites,
        ):
            identifier(value)
        if (
            not isinstance(self.task_type, AgentType)
            or self.priority not in {"LOW", "MEDIUM", "HIGH", "URGENT"}
            or self.status not in {"PENDING", "IN_PROGRESS", "COMPLETED", "FAILED", "CANCELLED"}
        ):
            raise ValueError("Invalid task type, priority or status")
        if (
            type(self.event_ids) is not tuple
            or not self.event_ids
            or len(self.event_ids) > 128
            or type(self.prerequisites) is not tuple
            or len(self.prerequisites) > 32
            or self.task_id in self.prerequisites
            or len(set(self.prerequisites)) != len(self.prerequisites)
        ):
            raise ValueError("Invalid task references")
        if not isinstance(self.created_at, datetime):
            raise ValueError("Created time must be a datetime")
        timestamp(self.created_at)
        for execution_time in (self.deadline, self.claim_expires_at):
            if execution_time is not None:
                if not isinstance(execution_time, datetime):
                    raise ValueError("Execution times must be datetimes")
                timestamp(execution_time)
        if self.schema_version != TASK_SCHEMA:
            raise ValueError("Unsupported task schema")

    @property
    def agent_type(self) -> AgentType:
        return self.task_type

    @classmethod
    def from_control_plane(cls, payload: dict[str, Any]) -> ExecutionTask:
        if not isinstance(payload, dict):
            raise ValueError("Expected task object")
        context = payload.get("context", {})
        if not isinstance(context, dict):
            raise ValueError("Invalid task context")
        canonical_json(context)
        execution = context.get("execution", {})
        if not isinstance(execution, dict) or set(execution) - {
            "schema_version",
            "deadline",
            "trace_id",
            "prerequisites",
        }:
            raise ValueError("Invalid execution context")
        if execution.get("schema_version", VERSION) != VERSION:
            raise ValueError("Unsupported execution context version")
        prerequisites = execution.get("prerequisites", [])
        if not isinstance(prerequisites, list):
            raise ValueError("Invalid prerequisites")
        return cls(
            task_id=payload["task_id"],
            task_type=AgentType(payload["task_type"]),
            incident_id=payload["incident_id"],
            event_ids=(payload["event_id"],),
            priority=payload["priority"],
            status=payload["status"],
            created_at=timestamp(payload["created_at"]),
            deadline=timestamp(execution["deadline"])
            if execution.get("deadline") is not None
            else None,
            trace_id=identifier(execution.get("trace_id", payload["task_id"])),
            claim_expires_at=timestamp(payload["claim_expires_at"])
            if payload.get("claim_expires_at") is not None
            else None,
            prerequisites=tuple(prerequisites),
            workflow_id=context.get("workflow", {}).get("workflow_id"),
        )


class ExecutionStopped(RuntimeError):
    def __init__(self, status: ExecutionStatus) -> None:
        self.status = status
        super().__init__(status.value)


@dataclass(frozen=True)
class ExecutionContext:
    task: ExecutionTask
    agent: AgentIdentity
    cancellation: threading.Event = field(repr=False, compare=False)
    upstream: tuple[ResultEnvelope, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.task, ExecutionTask)
            or not isinstance(self.agent, AgentIdentity)
            or not isinstance(self.cancellation, threading.Event)
        ):
            raise ValueError("Invalid execution context")
        if self.task.task_type not in self.agent.capability.task_types:
            raise ValueError("Unsupported task capability")
        if type(self.upstream) is not tuple or any(
            not isinstance(r, ResultEnvelope) for r in self.upstream
        ):
            raise ValueError("Invalid upstream results")
        if tuple(r.task_id for r in self.upstream) != self.task.prerequisites:
            raise ValueError("Prerequisites must be supplied explicitly in order")
        for result in self.upstream:
            if (
                result.status != ExecutionStatus.SUCCESS
                or result.trace_id != self.task.trace_id
                or not set(result.evidence_refs) <= set(self.authorized_evidence_refs)
            ):
                raise ValueError("Upstream result failed or exceeds destination scope")

    @property
    def authorized_evidence_refs(self) -> tuple[str, ...]:
        return tuple(f"ev:v1:cp:event:{eid}" for eid in self.task.event_ids) + (
            f"ev:v1:cp:incident:{self.task.incident_id}",
        )

    def checkpoint(self) -> None:
        if self.cancellation.is_set():
            raise ExecutionStopped(ExecutionStatus.CANCELLED)
        if self.task.deadline is not None and datetime.now(timezone.utc) >= self.task.deadline:
            raise ExecutionStopped(ExecutionStatus.TIMED_OUT)


@dataclass(frozen=True)
class ResultEnvelope:
    task_id: str
    agent: AgentIdentity
    status: ExecutionStatus
    findings: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    duration_seconds: float
    trace_id: str
    schema_version: str = VERSION

    def __post_init__(self) -> None:
        identifier(self.task_id)
        identifier(self.trace_id)
        if (
            not isinstance(self.agent, AgentIdentity)
            or not isinstance(self.status, ExecutionStatus)
            or self.schema_version != VERSION
        ):
            raise ValueError("Invalid result identity, status or schema")
        if (
            type(self.duration_seconds) not in (int, float)
            or not math.isfinite(self.duration_seconds)
            or self.duration_seconds < 0
        ):
            raise ValueError("Invalid duration")
        for values in (self.findings, self.evidence_refs, self.errors, self.warnings):
            if (
                type(values) is not tuple
                or len(values) > 256
                or any(not isinstance(s, str) or not s or len(s) > 4096 for s in values)
            ):
                raise ValueError("Invalid result values")
        for ref in self.evidence_refs:
            validate_evidence_ref(ref)
        if (
            self.status
            in {ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT, ExecutionStatus.CANCELLED}
            and not self.errors
        ):
            raise ValueError("Failed results require an error category")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "agent": self.agent.to_dict(),
            "status": self.status.value,
            "findings": [{"text": f} for f in self.findings],
            "evidence_refs": list(self.evidence_refs),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "duration_seconds": self.duration_seconds,
            "trace_id": self.trace_id,
        }

    @classmethod
    def from_result(
        cls, result: AgentResult, context: ExecutionContext, duration: float
    ) -> ResultEnvelope:
        if (
            not isinstance(result, AgentResult)
            or result.task_id != context.task.task_id
            or result.agent_name != context.agent.agent_id
        ):
            raise ValueError("Result does not match assigned task and agent")
        status = {
            "SUCCESS": ExecutionStatus.SUCCESS,
            "INCONCLUSIVE": ExecutionStatus.PARTIAL_SUCCESS,
            "FAILED": ExecutionStatus.FAILED,
        }[result.status]
        return cls(
            result.task_id,
            context.agent,
            status,
            result.findings,
            tuple(e["evidence_ref"] for e in result.evidence),
            ("AGENT_FAILED",) if result.status == "FAILED" else (),
            ("INCONCLUSIVE_EVIDENCE",) if result.status == "INCONCLUSIVE" else (),
            duration,
            context.task.trace_id,
        )
