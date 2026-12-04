"""Independent validation of optional, non-authoritative reasoning receipts."""

from __future__ import annotations

import json
from pathlib import Path

from intriqo.schemas.evidence import canonical, validate_schema

SCHEMA = json.loads(Path(__file__).with_name("reasoning_receipt_v1.json").read_text())


def validate_reasoning_receipt(task, payload):
    if "reasoning" not in payload.finding_metadata:
        return
    try:
        receipt = payload.finding_metadata["reasoning"]
        canonical(receipt)
        validate_schema(receipt, SCHEMA, SCHEMA)
        if (
            receipt["task_id"] != task.task_id
            or receipt["agent_id"] != payload.agent_name
            or receipt["trace_id"]
            != task.context.get("execution", {}).get("trace_id", task.task_id)
        ):
            raise ValueError("Reasoning assignment mismatch")
        refs = {e["evidence_ref"] for e in payload.evidence}
        excluded = set(receipt.get("excluded_evidence", {}))
        if not excluded <= refs:
            raise ValueError("Exclusions exceed evidence")
        output = receipt.get("output")
        successful = receipt["status"] in {"VALIDATED_PROPOSAL", "INCOMPLETE"}
        if successful != (output is not None):
            raise ValueError("Reasoning status mismatch")
        if output is None:
            return
        if not all(
            receipt.get(k) is True for k in ("schema_valid", "evidence_valid", "semantic_valid")
        ):
            raise ValueError("Missing validation stages")
        sufficient = output["evidence_sufficiency"] == "SUFFICIENT"
        if sufficient != (receipt["status"] == "VALIDATED_PROPOSAL"):
            raise ValueError("Sufficiency mismatch")
        grounding = payload.finding_metadata.get("grounding", {})
        gaps = bool(excluded or grounding.get("gaps"))
        contradictions = bool(grounding.get("contradictions"))
        if (
            (gaps or contradictions)
            and (sufficient or output["uncertainty"] == "LOW")
            or gaps
            and not output["missing_evidence"]
            or contradictions
            and not output["contradictions"]
            or not refs - excluded
            and output["evidence_sufficiency"] != "INSUFFICIENT"
        ):
            raise ValueError("Reasoning erases evidence limitations")
        for claim in output["claims"]:
            citations = set(claim["evidence_refs"])
            if (
                not citations <= refs - excluded
                or claim["kind"] in {"OBSERVED", "DERIVED"}
                and not citations
                or claim["kind"] in {"UNKNOWN", "UNSUPPORTED"}
                and claim["confidence"] not in {"LOW", "UNASSESSED"}
            ):
                raise ValueError("Invalid reasoning citation")
        if output.get("action_requests") and task.task_type != "RESPONSE":
            raise ValueError("Actions require response specialist")
        allowed_events = set([task.event_id])
        for proposal in output["tool_proposals"]:
            if (
                proposal["tool"] == "get_incident"
                and proposal["resource_id"] != task.incident_id
                or proposal["tool"] == "get_event"
                and proposal["resource_id"] not in allowed_events
                and f'ev:v1:cp:event:{proposal["resource_id"]}' not in refs
            ):
                raise ValueError("Out-of-scope proposal")
        # These are still worker assertions; validation never grants action authority.
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError("Invalid reasoning receipt") from None
