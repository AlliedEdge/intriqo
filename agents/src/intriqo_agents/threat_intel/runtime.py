"""Operator-only local source configuration; no API keys or remote URL support."""

import logging
import os
from pathlib import Path

from pydantic import Field

from intriqo_agents.reasoning.context import Redactor
from intriqo_agents.reasoning.contracts import StrictModel, strict_json
from intriqo_agents.threat_intel.agent import ThreatIntelligenceAgent
from intriqo_agents.threat_intel.contracts import SourceInfo
from intriqo_agents.threat_intel.sources import LocalFeed, SourceRegistry, UnavailableSource


class LocalSourceConfig(StrictModel):
    info: SourceInfo
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class IntelligenceConfig(StrictModel):
    sources: list[LocalSourceConfig] = Field(default_factory=list, max_length=4)


def configured_agent() -> ThreatIntelligenceAgent:
    path = os.environ.get("INTRIQO_TI_CONFIG")
    redactor = Redactor(
        tuple(
            os.environ.get(k, "")
            for k in (
                "INTRIQO_AGENT_TOKEN",
                "INTRIQO_CONTROL_PLANE_TOKEN",
                "INTRIQO_LLM_OPENAI_API_KEY",
            )
        )
    )
    registry = SourceRegistry(redactor=redactor)
    if path:
        try:
            with Path(path).open("rb") as file:
                raw = file.read(65537)
            config = IntelligenceConfig.model_validate(strict_json(raw.decode()))
            if len({item.info.source_id for item in config.sources}) != len(config.sources):
                raise ValueError("Duplicate source identity")
            for item in config.sources:
                try:
                    source_path = Path(item.path)
                    if not source_path.is_absolute():
                        raise ValueError("Feed path must be absolute")
                    registry.register(LocalFeed(item.info, source_path, item.sha256))
                except Exception:
                    logging.getLogger("intriqo.threat_intel").error(
                        "Configured local source unavailable; source_id=%s", item.info.source_id
                    )
                    registry.register(UnavailableSource(item.info))
        except Exception:
            logging.getLogger("intriqo.threat_intel").error(
                "Intelligence configuration invalid; no sources loaded"
            )
            registry = SourceRegistry(redactor=redactor)
    return ThreatIntelligenceAgent(registry)
