"""Bounded finding projections; no widening of generic finding/task read permissions."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import select

from intriqo.auth import agent_scope
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.finding import Finding
from intriqo.db.models.workflow import WorkflowStage
from intriqo.db.models.incident import IncidentEvent
from intriqo.schemas.evidence import canonical, validate_evidence, validate_schema
from intriqo.schemas.threat_intelligence import validate_intelligence

PROJECTION_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "schemas/correlation_finding_v1.json").read_text()
)

PREFIX = "ev:v1:tool:correlation-finding:"


def project_finding(finding, upstream_task):
    """Only already validated evidence-bearing findings; legacy ungrounded rows fail closed."""
    evidence = finding.evidence or []
    metadata = finding.finding_metadata or {}
    if not evidence or finding.status not in {"SUCCESS", "INCONCLUSIVE"}:
        raise ValueError("Unsupported upstream finding")
    validate_evidence(evidence, metadata.get("grounding"))
    validate_intelligence(
        upstream_task,
        SimpleNamespace(
            evidence=evidence,
            finding_metadata=metadata,
            confidence=finding.confidence,
            status=finding.status,
        ),
    )
    if len(evidence) > 64 or any(
        not r.get("evidence_ref") or not r.get("content_hash") for r in evidence
    ):
        raise ValueError("Upstream evidence budget")
    if upstream_task.task_type not in {"INVESTIGATION", "THREAT_INTEL"} and finding.source != "ML":
        raise ValueError("Unsupported upstream specialist")
    grounding = metadata.get("grounding") or {}
    conflicts = [str(v["statement"]) for v in grounding.get("contradictions", [])]
    gaps = [str(v["description"]) for v in grounding.get("gaps", [])]
    indicators = []
    intelligence = []
    for record in evidence:
        attrs = record.get("attributes", {})
        if attrs.get("schema_version") == "threat_intelligence_evidence.v1":
            indicators.append(attrs["indicator"]["indicator_id"])
            if attrs.get("category") == "SOURCE_OBSERVATION":
                intelligence.append(
                    {
                        "observation_ref": record["evidence_ref"],
                        "indicator_id": attrs["indicator"]["indicator_id"],
                        "source_id": attrs["source"]["source_id"],
                        "verdict": attrs["observation"]["verdict"],
                        "freshness": attrs["quality"]["freshness"],
                        "retrieved_at": attrs["retrieved_at"],
                    }
                )
            assessment = attrs.get("assessment") or {}
            conflicts.extend(assessment.get("contradictions", []))
            gaps.extend(assessment.get("gaps", []))
    if len(intelligence) > 8:
        gaps.append("UPSTREAM_INTELLIGENCE_LIMIT")
    conflicts = sorted(set(conflicts))
    gaps = sorted(set(gaps))
    if len(conflicts) > 16 or len(gaps) > 16:
        raise ValueError("Upstream limitation budget")
    projection = {
        "finding_id": finding.finding_id,
        "upstream_task_id": finding.task_id,
        "incident_id": finding.incident_id,
        "event_id": finding.event_id,
        "agent_name": finding.agent_name,
        "source": finding.source,
        "status": finding.status,
        "summary": (finding.summary or "")[:2048],
        "upstream_refs": [r["evidence_ref"] for r in evidence],
        "upstream_hashes": [r["content_hash"] for r in evidence],
        "indicators": sorted(set(indicators))[:12],
        "intelligence": intelligence[:8],
        "contradictions": conflicts,
        "gaps": gaps,
    }
    canonical(projection)
    validate_schema(projection, PROJECTION_SCHEMA, PROJECTION_SCHEMA)
    return projection


async def finding_context(db, task_id, actor, claim_token):
    from intriqo.services.agent_task_service import _require_active_claim

    task = await db.scalar(select(AgentTask).where(AgentTask.task_id == task_id))
    if task is None or (task.task_type != "CORRELATION" and not (task.task_type == "THREAT_INTEL" and getattr(task, "workflow_id", None))) or task.status != "IN_PROGRESS":
        agent_scope.deny(actor, "correlation_context")
    _require_active_claim(task, actor, claim_token)
    rows = (
        await db.execute(
            select(Finding, AgentTask)
            .join(AgentTask, AgentTask.task_id == Finding.task_id)
            .join(
                IncidentEvent,
                (IncidentEvent.event_id == Finding.event_id)
                & (IncidentEvent.incident_id == Finding.incident_id),
            )
            .where(
                Finding.incident_id == task.incident_id,
                Finding.finding_id.in_(await prerequisite_ids(db, task)) if getattr(task, "workflow_id", None) else True,
                Finding.task_id != task_id,
                Finding.status.in_(["SUCCESS", "INCONCLUSIVE"]),
                AgentTask.task_type.in_(["INVESTIGATION", "THREAT_INTEL"]),
            )
            .order_by(Finding.created_at.desc(), Finding.finding_id)
            .limit(9)
        )
    ).all()
    projections = []
    gaps = []
    if len(rows) > 8:
        gaps.append("FINDING_CONTEXT_LIMIT")
    for finding, upstream in rows[:8]:
        try:
            projections.append(project_finding(finding, upstream))
        except (ValueError, TypeError, KeyError):
            gaps.append("UPSTREAM_FINDING_UNAVAILABLE:" + finding.finding_id)
    return {"items": projections, "gaps": gaps}


async def validate_finding_projections(db, task, records, allowed_events):
    validated = set()
    for record in records:
        ref = record.get("evidence_ref", "")
        if not ref.startswith(PREFIX):
            continue
        if (
            (task.task_type != "CORRELATION" and not (task.task_type == "THREAT_INTEL" and getattr(task, "workflow_id", None)))
            or record["kind"] != "TOOL_RESULT"
            or record["source_environment"] != "DETERMINISTIC_TOOL"
        ):
            raise ValueError("Finding projection outside correlation task")
        attrs = record["attributes"]
        row = (
            await db.execute(
                select(Finding, AgentTask)
                .join(AgentTask, AgentTask.task_id == Finding.task_id)
                .where(
                    Finding.finding_id == attrs.get("finding_id"),
                    Finding.finding_id.in_(await prerequisite_ids(db, task)) if getattr(task, "workflow_id", None) else True,
                    Finding.incident_id == task.incident_id,
                    Finding.event_id.in_(allowed_events),
                    Finding.task_id != task.task_id,
                )
            )
        ).first()
        if row is None:
            raise ValueError("Unassigned upstream finding")
        expected = project_finding(*row)
        if attrs != expected or ref != PREFIX + hashlib.sha256(canonical(attrs)).hexdigest():
            raise ValueError("Changed upstream finding projection")
        validated.add(ref)
    if len(validated) > 8:
        raise ValueError("Finding projection count limit")
    return validated


async def prerequisite_ids(db, task):
    value = await db.scalar(select(WorkflowStage.prerequisites).where(WorkflowStage.task_id == task.task_id))
    return value or []
