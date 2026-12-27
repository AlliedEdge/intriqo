"""Independent persistence gate: recompute recommendations from verified evidence."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from intriqo.db.models.incident import Incident
from intriqo.schemas.evidence import canonical, validate_schema
from intriqo.schemas.response_rules import (
    PREFIX,
    REPORT_PREFIX,
    build_report,
    digest,
    time,
    validate_model_actions,
)

ACTION_SCHEMA = json.loads(Path(__file__).with_name("action_request_v2.json").read_text())
SCHEMA = json.loads(Path(__file__).with_name("response_report_v1.json").read_text())


async def validate_response(db, task, payload, *, evaluation_time=None):
    records = payload.evidence
    report_records = [
        r
        for r in records
        if r.get("evidence_ref", "").startswith(REPORT_PREFIX)
        or r.get("attributes", {}).get("schema_version") == "response_report.v1"
    ]
    receipt = payload.finding_metadata.get("response")
    reasoning = payload.finding_metadata.get("reasoning")
    if reasoning is not None and not isinstance(reasoning, dict):
        raise ValueError("Invalid response reasoning receipt")
    output = (reasoning or {}).get("output")
    if output is not None and not isinstance(output, dict):
        raise ValueError("Invalid response reasoning output")
    model_actions = (output or {}).get("action_requests", [])
    if not isinstance(model_actions, list):
        raise ValueError("Invalid response action list")
    if model_actions and not report_records:
        raise ValueError("Response actions require a deterministic report")
    if (
        not report_records
        and receipt is None
        and (task.task_type != "RESPONSE" or payload.status == "FAILED")
    ):
        return
    if (
        task.task_type != "RESPONSE"
        or payload.agent_name != "response_agent"
        or len(report_records) != 1
        or receipt is None
        or payload.confidence != 0
        or payload.status != "INCONCLUSIVE"
    ):
        raise ValueError("Response report required on response findings only")
    record = report_records[0]
    report = record["attributes"]
    validate_schema(report, SCHEMA, SCHEMA)
    if (
        record["evidence_ref"] != REPORT_PREFIX + digest(report)
        or record["kind"] != "TOOL_RESULT"
        or record["source_environment"] != "DETERMINISTIC_TOOL"
    ):
        raise ValueError("Response report integrity")
    now = evaluation_time if evaluation_time is not None else datetime.now(timezone.utc)
    created = time(report["created_at"])
    if created > now + timedelta(seconds=5) or created + timedelta(hours=1) <= now:
        raise ValueError("Expired or future response proposal")
    incident = await db.scalar(select(Incident).where(Incident.incident_id == task.incident_id))
    ir = [r for r in records if r.get("evidence_ref") == "ev:v1:cp:incident:" + task.incident_id]
    if (
        len(ir) != 1
        or incident is None
        or any(
            ir[0]["attributes"].get(k) != getattr(incident, k)
            for k in ("incident_id", "status", "severity")
        )
    ):
        raise ValueError("Response incident snapshot changed")
    events = [r for r in records if r.get("evidence_ref", "").startswith("ev:v1:cp:event:")]
    projections = [r for r in records if r.get("evidence_ref", "").startswith(PREFIX)]
    if (
        len(events) > 4
        or len(projections) > 8
        or len(records) != 2 + len(events) + len(projections)
    ):
        raise ValueError("Unsupported response evidence")
    expected = build_report(
        task.task_id,
        ir[0]["attributes"],
        events,
        projections,
        report["created_at"],
        report["reasoning_mode"],
        report["context_gaps"],
        catalogue_version=report["catalogue_version"],
    )
    if report != expected:
        raise ValueError("Response differs from deterministic assessment and catalogue")
    grounding = payload.finding_metadata.get("grounding") or {}
    if not set(report["assessment"]["gaps"]) <= {
        g["description"] for g in grounding.get("gaps", [])
    } or not set(report["assessment"]["contradictions"]) <= {
        c["statement"] for c in grounding.get("contradictions", [])
    }:
        raise ValueError("Response grounding erases known limitations")
    expected_receipt = dict(
        schema_version="response_receipt.v1",
        report_ref=record["evidence_ref"],
        proposal_ids=[a["action_request_id"] for a in report["actions"]],
        classification=report["assessment"]["classification"],
        policy_authorization="NOT_EVALUATED",
        reasoning_mode=report["reasoning_mode"],
    )
    if receipt != expected_receipt:
        raise ValueError("Response receipt mismatch")
    if output:
        included = {r["evidence_ref"] for r in records} - set(
            payload.finding_metadata["reasoning"].get("excluded_evidence", {})
        )
        if record["evidence_ref"] not in included:
            raise ValueError("Response assessment excluded from reasoning context")
        for action in output.get("action_requests", []):
            validate_schema(action, ACTION_SCHEMA, ACTION_SCHEMA)
        validate_model_actions(output.get("action_requests", []), report, included)
    canonical(report)
