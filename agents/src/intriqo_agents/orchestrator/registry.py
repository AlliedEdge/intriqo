"""Agent registry for capability discovery and lifecycle management."""

from __future__ import annotations

import logging
from typing import Optional, Sequence

from intriqo_agents.contracts.execution import AgentIdentity, AgentType
from intriqo_agents.core.agent import Agent
from intriqo_agents.investigation.agent import InvestigationAgent
from intriqo_agents.orchestrator.adapters import InvestigationAdapter, RegisteredAgent

logger = logging.getLogger("intriqo.agents.orchestrator.registry")


class AgentRegistry:
    """Registry maintaining available agents and their declared capabilities."""

    def __init__(self, agents: Sequence[Agent | RegisteredAgent] | None = None) -> None:
        self._agents_by_name: dict[str, Agent] = {}
        self._implementations: dict[str, RegisteredAgent] = {}
        self._identities: dict[str, AgentIdentity] = {}
        self._availability: dict[str, bool] = {}
        if agents:
            for agent in agents:
                self.register(agent)

    def register(self, agent: Agent | RegisteredAgent) -> None:
        if isinstance(agent, RegisteredAgent):
            self.register_implementation(agent)
            return
        if not isinstance(agent, Agent):
            raise TypeError(f"Expected Agent instance, got {type(agent).__name__}")
        if agent.name in self._agents_by_name or agent.name in self._implementations:
            raise ValueError("Duplicate agent registration")
        if isinstance(agent, InvestigationAgent):
            self.register_implementation(InvestigationAdapter(agent))
        self._agents_by_name[agent.name] = agent
        logger.info(
            "Registered agent '%s' with capabilities: %s",
            agent.name,
            sorted(agent.capabilities),
        )

    def get_agent(self, name: str) -> Optional[Agent]:
        return self._agents_by_name.get(name)

    def find_agent_by_capability(self, capability: str) -> Optional[Agent]:
        for agent in self._agents_by_name.values():
            if capability in agent.capabilities:
                return agent
        return None

    def list_agents(self) -> list[Agent]:
        return list(self._agents_by_name.values())

    def register_implementation(self, implementation: RegisteredAgent) -> None:
        if not isinstance(implementation, RegisteredAgent):
            raise TypeError("Expected explicit RegisteredAgent implementation")
        identity = implementation.identity
        if not isinstance(identity, AgentIdentity):
            raise ValueError("Invalid implementation identity")
        if identity.agent_id in self._implementations or identity.agent_id in self._agents_by_name:
            raise ValueError("Duplicate agent registration")
        for existing in self._identities.values():
            if existing.agent_type == identity.agent_type and set(
                existing.capability.task_types
            ) & set(identity.capability.task_types):
                raise ValueError("Ambiguous capability routing")
        self._implementations[identity.agent_id] = implementation
        self._identities[identity.agent_id] = identity
        self._availability[identity.agent_id] = identity.available

    def resolve(self, agent_type: AgentType, task_type: AgentType) -> RegisteredAgent:
        if not isinstance(agent_type, AgentType) or not isinstance(task_type, AgentType):
            raise ValueError("Typed agent and task type required")
        for name, identity in self._identities.items():
            if identity.agent_type == agent_type and task_type in identity.capability.task_types:
                if not self._availability[name]:
                    raise LookupError("Agent unavailable")
                implementation = self._implementations[name]
                if implementation.identity != identity:
                    raise ValueError("Registered identity changed")
                return implementation
        raise LookupError("Unsupported agent capability")

    def set_available(self, agent_id: str, available: bool) -> None:
        if agent_id not in self._implementations or type(available) is not bool:
            raise ValueError("Unknown agent or invalid availability")
        self._availability[agent_id] = available

    def identities(self) -> tuple[AgentIdentity, ...]:
        from dataclasses import replace

        return tuple(
            replace(identity, available=self._availability[name])
            for name, identity in self._identities.items()
        )
