"""Independent consumer rejects forged reasoning before persistence."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from intriqo.schemas.reasoning import SCHEMA, validate_reasoning_receipt


def receipt():
    return {
        "schema_version": "reasoning_receipt.v1",
        "request_id": "request-1",
        "task_id": "task-1",
        "trace_id": "task-1",
        "agent_id": "investigation_agent",
        "status": "INCOMPLETE",
        "duration_seconds": 0.1,
        "schema_valid": True,
        "evidence_valid": True,
        "semantic_valid": True,
        "policy_authorization": "NOT_EVALUATED",
        "output": {
            "schema_version": "reasoning_output.v1",
            "summary": "Review",
            "claims": [
                {
                    "kind": "OBSERVED",
                    "explanation": "Observed event",
                    "evidence_refs": ["ev:v1:cp:event:event-1"],
                    "uncertainty": "HIGH",
                    "confidence": "LOW",
                }
            ],
            "uncertainty": "HIGH",
            "evidence_sufficiency": "PARTIAL",
            "missing_evidence": ["More evidence"],
            "contradictions": [],
            "recommendations": [],
            "tool_proposals": [],
            "policy_authorization": "NOT_EVALUATED",
        },
    }


def validate(raw):
    task = SimpleNamespace(
        task_id="task-1", context={}, event_id="event-1", incident_id="incident-1"
    )
    payload = SimpleNamespace(
        agent_name="investigation_agent",
        finding_metadata={"reasoning": raw},
        evidence=[{"evidence_ref": "ev:v1:cp:event:event-1"}],
    )
    validate_reasoning_receipt(task, payload)


def test_reasoning_consumer_accepts_valid_receipt():
    validate(receipt())


@pytest.mark.parametrize(
    "mutation",
    [
        "task",
        "agent",
        "trace",
        "policy",
        "reference",
        "stage",
        "status",
        "unknown",
        "tool",
        "excluded",
    ],
)
def test_reasoning_consumer_rejects_forgery(mutation):
    raw = copy.deepcopy(receipt())
    if mutation in {"task", "agent", "trace"}:
        raw[mutation + "_id"] = "foreign"
    elif mutation == "policy":
        raw["output"]["policy_authorization"] = "APPROVED"
    elif mutation == "reference":
        raw["output"]["claims"][0]["evidence_refs"] = ["foreign"]
    elif mutation == "stage":
        raw["semantic_valid"] = False
    elif mutation == "status":
        raw["status"] = "UNAVAILABLE"
    elif mutation == "unknown":
        raw["output"]["shell"] = "run"
    elif mutation == "tool":
        raw["output"]["tool_proposals"] = [
            {"tool": "get_event", "resource_id": "foreign", "reason": "read"}
        ]
    elif mutation == "excluded":
        raw["excluded_evidence"] = {"ev:v1:cp:event:event-1": "CONTEXT_BUDGET"}
    with pytest.raises(ValueError, match="Invalid reasoning receipt"):
        validate(raw)


def test_packaged_reasoning_schema_matches_public_contract():
    public = Path(__file__).resolve().parents[3] / "contracts/agents/reasoning_receipt_v1.json"
    assert SCHEMA == json.loads(public.read_text())
