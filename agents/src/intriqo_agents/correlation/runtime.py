"""Optional bounded operator policy; invalid configuration fails startup closed."""

import logging
import os
from dataclasses import replace
from pathlib import Path

from intriqo_agents.correlation.agent import CorrelationAgent
from intriqo_agents.correlation.contracts import Policy
from intriqo_agents.reasoning.contracts import strict_json


def configured_correlation() -> CorrelationAgent:
    path = os.environ.get("INTRIQO_CORRELATION_CONFIG")
    policy = Policy()
    if path:
        try:
            with Path(path).open("rb") as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise ValueError("Correlation policy size limit")
            policy = Policy.model_validate(strict_json(raw.decode()))
        except (ValueError, OSError, UnicodeError):
            logging.getLogger("intriqo.correlation").error(
                "Correlation policy invalid; specialist unavailable"
            )
            agent = CorrelationAgent()
            agent._identity = replace(agent.identity, available=False)
            return agent
    return CorrelationAgent(policy)
