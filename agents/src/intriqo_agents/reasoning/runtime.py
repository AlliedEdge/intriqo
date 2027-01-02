"""Operator-controlled startup wiring; disabled unless a config path is supplied."""

from __future__ import annotations

import logging
import os

from pydantic import SecretStr

from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.reasoning.config import ReasoningSettings
from intriqo_agents.reasoning.context import Redactor
from intriqo_agents.reasoning.engine import ReasoningEngine
from intriqo_agents.reasoning.providers import OllamaProvider, OpenAIProvider, Provider

logger = logging.getLogger("intriqo.reasoning")


def configured_reasoning(registry: AgentRegistry) -> ReasoningEngine | None:
    path = os.environ.get("INTRIQO_LLM_CONFIG")
    if not path:
        return None
    providers: dict[str, Provider] = {}
    try:
        settings = ReasoningSettings.load(path)
        active = {model.provider for model in settings.models if model.enabled}
        for config in settings.providers:
            if config.provider_id not in active:
                continue
            if config.kind == "ollama":
                providers[config.provider_id] = OllamaProvider(config)
            else:
                key = os.environ.get(config.credential_env, "") if config.credential_env else ""
                providers[config.provider_id] = OpenAIProvider(config, SecretStr(key))
        secrets = tuple(
            os.environ.get(name, "")
            for name in (
                "INTRIQO_LLM_OPENAI_API_KEY",
                "INTRIQO_AGENT_TOKEN",
                "INTRIQO_CONTROL_PLANE_TOKEN",
            )
        )
        return ReasoningEngine(registry, settings, providers, redactor=Redactor(secrets))
    except Exception:
        for provider in providers.values():
            provider.close()
        logger.error("Reasoning configuration unavailable; deterministic execution remains enabled")
        # An empty enrollment produces an explicit CONFIGURATION_INVALID receipt
        # for each attempted enrichment, without any provider calls.
        return ReasoningEngine(registry, ReasoningSettings(), {})
