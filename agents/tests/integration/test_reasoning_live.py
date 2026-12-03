"""Opt-in real-provider smoke test; never part of paid/default CI execution."""

import os

import pytest

from intriqo_agents.reasoning.runtime import configured_reasoning
from tests.unit.test_reasoning import setup


@pytest.mark.skipif(
    os.environ.get("INTRIQO_RUN_LIVE_LLM_TESTS") != "1",
    reason="Live LLM checks require explicit opt-in and operator model configuration",
)
def test_configured_live_reasoning():
    assert os.environ.get("INTRIQO_LLM_CONFIG"), "Set an explicit local or hosted reasoning config"
    fixture, _, context, session, result = setup()
    engine = configured_reasoning(fixture.agents)
    try:
        receipt = engine.reason(context, result, session)
        assert receipt.status in {"VALIDATED_PROPOSAL", "INCOMPLETE"}, receipt.error_category
        assert receipt.schema_valid and receipt.evidence_valid and receipt.semantic_valid
        assert receipt.policy_authorization == "NOT_EVALUATED"
    finally:
        engine.close()
