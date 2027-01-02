"""Explicit typed, scoped correlation tools; no provider or network access."""

from __future__ import annotations

import json
import logging
import time
from typing import TYPE_CHECKING, Any, Callable, Generic, TypeVar

from pydantic import Field

from intriqo_agents.contracts.execution import AgentType, ExecutionStopped
from intriqo_agents.correlation import analysis
from intriqo_agents.correlation.contracts import (
    COR_TOOLS,
    AnalysisInput,
    AnalysisOutput,
    Relationship,
)
from intriqo_agents.state.evidence import canonical_json
from intriqo_agents.tools.base import Tool, ToolResult

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession

CorrelationInput = TypeVar("CorrelationInput", bound=AnalysisInput)


class RelationshipInput(AnalysisInput):
    relationships: list[Relationship] = Field(max_length=48)


class CorrelationTool(Tool, Generic[CorrelationInput]):
    def __init__(
        self,
        name: str,
        model: type[CorrelationInput],
        callback: Callable[[CorrelationInput], dict[str, object]],
        session: ScopedSession,
    ) -> None:
        self._name = name
        self.input_model = model
        self.callback = callback
        self.session = session

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return "Scoped deterministic " + self.name

    @property
    def input_schema(self) -> dict[str, Any]:
        return self.input_model.model_json_schema()

    def _run(self, data: dict[str, Any]) -> ToolResult:
        return ToolResult.ok(
            AnalysisOutput.model_validate(
                self.callback(self.input_model.model_validate(data))
            ).model_dump(mode="json")
        )

    def execute(self, input_data: dict[str, Any]) -> ToolResult:
        start = time.monotonic()
        error = None
        try:
            self.session._authorize(self.name)
            if (
                self.session.context.agent.agent_type != AgentType.CORRELATION
                or not self.session.lease_verified
            ):
                raise PermissionError("Correlation capability required")
            canonical_json(input_data)
            parsed = self.input_model.model_validate(input_data)
            refs = (
                {parsed.incident_ref}
                | {e.event_ref for e in parsed.events}
                | {f.evidence_ref for f in parsed.findings}
            )
            if not refs <= self.session.authorized_evidence_refs:
                raise PermissionError("Foreign evidence")
            self.session.checkpoint()
            result = self._run(input_data)
            self.session.checkpoint()
            if time.monotonic() - start > 5:
                raise ValueError("Correlation tool timeout")
            canonical_json(result.data)
            return result
        except (PermissionError, ExecutionStopped):
            error = "SCOPE_OR_EXECUTION_DENIED"
            raise
        except Exception:
            error = "INVALID_ANALYSIS_DATA"
            return ToolResult.fail(error)
        finally:
            logging.getLogger("intriqo.correlation.tools").info(
                "%s",
                json.dumps(
                    {
                        "event": "correlation_tool",
                        "tool": self.name,
                        "task_id": self.session.context.task.task_id,
                        "trace_id": self.session.context.task.trace_id,
                        "duration_seconds": time.monotonic() - start,
                        "error_category": error,
                    }
                ),
            )


class CorrelationTools:
    def __init__(self, session: ScopedSession) -> None:
        self.calls = 0

        def references(d: AnalysisInput) -> dict[str, object]:
            if len({e.event_ref for e in d.events}) != len(d.events) or len(
                {f.finding_id for f in d.findings}
            ) != len(d.findings):
                raise ValueError("Duplicate analytical input")
            return {}

        def consistency(d: RelationshipInput) -> dict[str, object]:
            for r in d.relationships:
                analysis.validate_relationship_proposal(r, d)
            return {"relationships": d.relationships}

        specs: dict[str, Callable[[AnalysisInput], dict[str, object]]] = {
            "cor_timeline": lambda d: {"timeline": analysis.timeline(d)},
            "cor_windows": (
                lambda d: {"relationships": analysis.temporal(d)[: d.policy.max_relationships]}
            ),
            "cor_entities": lambda d: {"nodes": analysis.entity_nodes(d)},
            "cor_indicators": (
                lambda d: {"relationships": analysis.shared(d)[: d.policy.max_relationships]}
            ),
            "cor_behaviors": (
                lambda d: {
                    "relationships": analysis.behaviors(d)[0][: d.policy.max_relationships],
                    "patterns": analysis.behaviors(d)[1],
                }
            ),
            "cor_relationships": (
                lambda d: {
                    "nodes": analysis.hypotheses(d)[0],
                    "relationships": analysis.hypotheses(d)[1][: d.policy.max_relationships],
                }
            ),
            "cor_findings": (
                lambda d: {
                    "nodes": analysis.intelligence_nodes(d),
                    "relationships": (analysis.finding_edges(d) + analysis.intelligence_edges(d))[
                        : d.policy.max_relationships
                    ],
                }
            ),
            "cor_refs": references,
        }
        self.registry: dict[str, Tool] = {
            name: CorrelationTool(name, AnalysisInput, callback, session)
            for name, callback in specs.items()
        }
        self.registry["cor_deduplicate"] = CorrelationTool(
            "cor_deduplicate",
            RelationshipInput,
            lambda d: {
                "relationships": list({r.relationship_id: r for r in d.relationships}.values())
            },
            session,
        )
        self.registry["cor_consistency"] = CorrelationTool(
            "cor_consistency", RelationshipInput, consistency, session
        )
        assert set(self.registry) == COR_TOOLS

    def call(self, name: str, data: dict[str, Any]) -> AnalysisOutput:
        self.calls += 1
        if self.calls > 32:
            raise ValueError("Correlation tool budget")
        result = self.registry[name].execute(data)
        if not result.success:
            raise ValueError(result.error)
        return AnalysisOutput.model_validate(result.data)
