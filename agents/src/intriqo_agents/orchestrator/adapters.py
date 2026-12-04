"""Explicit implementation registration; no import discovery or fake agents."""

from __future__ import annotations

from abc import ABC, abstractmethod

from intriqo_agents.contracts.execution import (
    TOOLS,
    AgentIdentity,
    AgentType,
    Capability,
    ExecutionContext,
    ExecutionTask,
)
from intriqo_agents.investigation.agent import InvestigationAgent
from intriqo_agents.orchestrator.session import ScopedSession
from intriqo_agents.state.result import AgentResult


class RegisteredAgent(ABC):
    @property
    @abstractmethod
    def identity(self) -> AgentIdentity:
        """Return immutable implementation identity and capabilities."""

    def heartbeat_interval(self, task: ExecutionTask) -> float:
        return 5.0

    @abstractmethod
    def run(self, context: ExecutionContext, tools: ScopedSession) -> AgentResult:
        """Use only scoped tools; checkpoint between expensive computation steps."""


class InvestigationAdapter(RegisteredAgent):
    def __init__(self, agent: InvestigationAgent) -> None:
        self.agent = agent
        self._identity = AgentIdentity(
            agent.name,
            AgentType.INVESTIGATION,
            "0.2.0",
            Capability((AgentType.INVESTIGATION,), frozenset(t for t in TOOLS if not t.startswith(("ti_", "cor_", "response_")) and t not in {"get_correlation_context", "get_response_context"})),
        )

    @property
    def identity(self) -> AgentIdentity:
        return self._identity

    def heartbeat_interval(self, task: ExecutionTask) -> float:
        return self.agent._resolve_heartbeat_interval(
            {
                "claim_expires_at": task.claim_expires_at.isoformat()
                if task.claim_expires_at
                else None
            },
            None,
        )

    def run(self, context: ExecutionContext, tools: ScopedSession) -> AgentResult:
        context.checkpoint()
        return tools.investigate(self.agent)
