"""Typed, audited gateway over existing deterministic tools. No automatic calls."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from pydantic import field_validator

from intriqo_agents.contracts.execution import (
    AgentType,
    ExecutionContext,
    ExecutionStopped,
    identifier,
)
from intriqo_agents.reasoning.contracts import Identifier, StrictModel, ToolProposal
from intriqo_agents.state.evidence import canonical_json
from intriqo_agents.tools.base import Tool
from intriqo_agents.tools.control_plane import GetEventTool, GetIncidentTool

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession

logger = logging.getLogger("intriqo.reasoning.tools")


class EventInput(StrictModel):
    event_id: Identifier


class IncidentInput(StrictModel):
    incident_id: Identifier


class EventOutput(StrictModel):
    event: dict[str, Any]

    @field_validator("event")
    @classmethod
    def bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        canonical_json(value)
        identifier(value.get("event_id"))
        return value


class IncidentOutput(StrictModel):
    incident: dict[str, Any]

    @field_validator("incident")
    @classmethod
    def bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        canonical_json(value)
        identifier(value.get("incident_id"))
        return value


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    input_model: type[StrictModel]
    output_model: type[StrictModel]
    factory: Callable[[ScopedSession], Tool]
    agent_types: frozenset[AgentType]
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        if (
            self.name not in {"get_event", "get_incident"}
            or not self.agent_types
            or not self.agent_types <= set(AgentType)
        ):
            raise ValueError("Only explicitly scoped read tools are supported")
        if not 0 < self.timeout_seconds <= 30:
            raise ValueError("Tool timeout outside budget")
        if not issubclass(self.input_model, StrictModel) or not issubclass(
            self.output_model, StrictModel
        ):
            raise TypeError("Strict input and output schemas required")


class ToolInvocationError(RuntimeError):
    pass


class ReasoningTools:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        self.register(
            ToolDefinition("get_event", EventInput, EventOutput, GetEventTool, frozenset(AgentType))
        )
        self.register(
            ToolDefinition(
                "get_incident", IncidentInput, IncidentOutput, GetIncidentTool, frozenset(AgentType)
            )
        )

    def register(self, definition: ToolDefinition) -> None:
        if definition.name in self._tools:
            raise ValueError("Duplicate deterministic tool")
        self._tools[definition.name] = definition

    def validate_proposal(
        self, proposal: ToolProposal, context: ExecutionContext, session: ScopedSession
    ) -> ToolDefinition:
        definition = self._tools[proposal.tool]
        if session.context is not context or not session.lease_verified:
            raise PermissionError("Unverified execution context")
        session.checkpoint()
        if (
            context.agent.agent_type not in definition.agent_types
            or proposal.tool not in context.agent.capability.evidence_tools
        ):
            raise PermissionError("Agent tool permission denied")
        kind = "event" if proposal.tool == "get_event" else "incident"
        if f"ev:v1:cp:{kind}:{proposal.resource_id}" not in session.authorized_evidence_refs:
            raise PermissionError("Tool proposal exceeds task scope")
        return definition

    def invoke(
        self, proposal: ToolProposal, context: ExecutionContext, session: ScopedSession
    ) -> dict[str, Any]:
        started = time.monotonic()
        category = None
        try:
            definition = self.validate_proposal(proposal, context, session)
            if session.reasoning_tool_calls >= 4:
                raise PermissionError("Tool invocation budget exhausted")
            session.reasoning_tool_calls += 1
            key = "event_id" if proposal.tool == "get_event" else "incident_id"
            inputs = definition.input_model.model_validate({key: proposal.resource_id})
            tool = definition.factory(session)
            if not isinstance(tool, Tool) or tool.name != definition.name:
                raise TypeError("Tool identity mismatch")
            with session.reasoning_read_budget(definition.timeout_seconds):
                result = tool.execute(inputs.model_dump())
            session.checkpoint()
            if time.monotonic() - started > definition.timeout_seconds:
                category = "TOOL_TIMEOUT"
                raise ToolInvocationError(category)
            if not result.success:
                raise ToolInvocationError("TOOL_FAILED")
            output = definition.output_model.model_validate(result.data).model_dump()
            kind = "event" if key == "event_id" else "incident"
            if output[kind][key] != proposal.resource_id:
                raise ValueError("Tool output identity mismatch")
            return output
        except ExecutionStopped:
            category = "EXECUTION_STOPPED"
            raise
        except PermissionError:
            category = "TOOL_UNAUTHORIZED"
            raise ToolInvocationError(category) from None
        except Exception:
            category = category or "TOOL_INVALID_OR_FAILED"
            raise ToolInvocationError(category) from None
        finally:
            logger.info(
                "%s",
                json.dumps(
                    {
                        "event": "reasoning_tool_invocation",
                        "task_id": context.task.task_id,
                        "trace_id": context.task.trace_id,
                        "agent_id": context.agent.agent_id,
                        "tool": proposal.tool,
                        "duration_seconds": time.monotonic() - started,
                        "error_category": category,
                    }
                ),
            )
