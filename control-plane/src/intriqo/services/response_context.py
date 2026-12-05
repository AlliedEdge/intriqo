"""Lease-fenced response context; immutable bounded projections from this incident."""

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
from intriqo.schemas.correlation import validate_correlation
from intriqo.schemas.evidence import canonical, validate_evidence, validate_schema
from intriqo.schemas.response_rules import PREFIX
from intriqo.schemas.threat_intelligence import validate_intelligence

SCHEMA = json.loads((Path(__file__).parents[1] / "schemas/response_finding_v1.json").read_text())


def project(finding, task):
    evidence, metadata = finding.evidence or [], finding.finding_metadata or {}
    if (
        not evidence
        or finding.status not in {"SUCCESS", "INCONCLUSIVE"}
        or task.task_type not in {"INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"}
    ):
        raise ValueError("Unavailable upstream finding")
    validate_evidence(evidence, metadata.get("grounding"))
    payload = SimpleNamespace(
        evidence=evidence,
        finding_metadata=metadata,
        confidence=finding.confidence,
        status=finding.status,
    )
    validate_intelligence(task, payload)
    validate_correlation(task, payload)
    grounding = metadata.get("grounding") or {}
    gaps = [v["description"] for v in grounding.get("gaps", [])]
    conflicts = [v["statement"] for v in grounding.get("contradictions", [])]
    analysis = {}
    if task.task_type == "INVESTIGATION":
        metrics = metadata.get("metric_validation", {})
        if not isinstance(metrics, dict) or not isinstance(metrics.get("issues", []), list):
            raise ValueError("Invalid investigation metric receipt")
        analysis = {
            "metric_validation": metadata.get("metric_validation", {}),
            "findings": (finding.finding_list or [])[:8],
        }
        if len(finding.finding_list or []) > 8:
            gaps.append("UPSTREAM_STATEMENT_PROJECTION_LIMIT")
    elif task.task_type == "THREAT_INTEL":
        analysis = {
            "report": metadata.get("threat_intelligence", {}),
            "observations": [
                r["attributes"]
                for r in evidence
                if r.get("attributes", {}).get("category") == "SOURCE_OBSERVATION"
            ][:4],
        }
        if (
            sum(r.get("attributes", {}).get("category") == "SOURCE_OBSERVATION" for r in evidence)
            > 4
        ):
            gaps.append("UPSTREAM_INTELLIGENCE_PROJECTION_LIMIT")
    elif task.task_type == "CORRELATION":
        graph = next(
            r["attributes"]
            for r in evidence
            if r.get("attributes", {}).get("schema_version") == "correlation_graph.v1"
        )
        analysis = {
            "classification": graph["classification"],
            "relationships": graph["relationships"][:8],
            "timeline": graph["timeline"][:8],
            "patterns": graph["patterns"][:4],
        }
        if (
            len(graph["relationships"]) > 8
            or len(graph["timeline"]) > 8
            or len(graph["patterns"]) > 4
        ):
            gaps.append("UPSTREAM_GRAPH_PROJECTION_LIMIT")
    else:
        report = next(
            r["attributes"]
            for r in evidence
            if r.get("attributes", {}).get("schema_version") == "response_report.v1"
        )
        analysis = {
            "prior_proposals": [
                {
                    k: a[k]
                    for k in (
                        "action_request_id",
                        "action_type",
                        "recommendation_status",
                        "expires_at",
                    )
                }
                for a in report["actions"]
            ],
            "execution_status": "UNKNOWN_NO_EXECUTION_INTEGRATION",
        }
    if len(evidence) > 64 or len(gaps) > 32 or len(conflicts) > 32:
        raise ValueError("Projection bounds")
    result = dict(
        finding_id=finding.finding_id,
        upstream_task_id=finding.task_id,
        incident_id=finding.incident_id,
        event_id=finding.event_id,
        specialist=task.task_type,
        status=finding.status,
        summary=(finding.summary or "")[:1024],
        upstream_refs=[r["evidence_ref"] for r in evidence],
        upstream_hashes=[r["content_hash"] for r in evidence],
        gaps=gaps,
        contradictions=conflicts,
        analysis=analysis,
    )
    if len(canonical(result)) > 12000:
        raise ValueError("Projection byte budget")
    validate_schema(result, SCHEMA, SCHEMA)
    return result


async def finding_context(db, task_id, actor, token):
    from intriqo.services.agent_task_service import _require_active_claim

    task = await db.scalar(select(AgentTask).where(AgentTask.task_id == task_id))
    if task is None or task.task_type != "RESPONSE" or task.status != "IN_PROGRESS":
        agent_scope.deny(actor, "response_context")
    _require_active_claim(task, actor, token)
    items, gaps = [], []
    # Fair bounded selection: newest two per specialist, including response history.
    for kind in ("INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"):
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
                    AgentTask.task_type == kind,
                    Finding.status.in_(["SUCCESS", "INCONCLUSIVE"]),
                )
                .order_by(Finding.created_at.desc(), Finding.finding_id)
                .limit(3)
            )
        ).all()
        if len(rows) > 2:
            gaps.append(kind + "_CONTEXT_LIMIT")
        for finding, upstream in rows[:2]:
            try:
                items.append(project(finding, upstream))
            except (ValueError, TypeError, KeyError, StopIteration):
                gaps.append("UPSTREAM_FINDING_UNAVAILABLE:" + finding.finding_id)
    return {"items": items, "gaps": gaps}


async def validate_projections(db, task, records, allowed_events):
    refs = set()
    for r in records:
        ref = r.get("evidence_ref", "")
        if not ref.startswith(PREFIX):
            continue
        if (
            task.task_type != "RESPONSE"
            or r["kind"] != "TOOL_RESULT"
            or r["source_environment"] != "DETERMINISTIC_TOOL"
        ):
            raise ValueError("Response projection outside response task")
        row = (
            await db.execute(
                select(Finding, AgentTask)
                .join(AgentTask, AgentTask.task_id == Finding.task_id)
                .where(
                    Finding.finding_id == r["attributes"].get("finding_id"),
                    Finding.finding_id.in_(await prerequisite_ids(db, task)) if getattr(task, "workflow_id", None) else True,
                    Finding.incident_id == task.incident_id,
                    Finding.event_id.in_(allowed_events),
                    Finding.task_id != task.task_id,
                )
            )
        ).first()
        if (
            row is None
            or project(*row) != r["attributes"]
            or ref != PREFIX + hashlib.sha256(canonical(r["attributes"])).hexdigest()
        ):
            raise ValueError("Unassigned or altered response projection")
        refs.add(ref)
    if len(refs) > 8:
        raise ValueError("Response projection limit")
    return refs


async def prerequisite_ids(db, task):
    value = await db.scalar(select(WorkflowStage.prerequisites).where(WorkflowStage.task_id == task.task_id))
    return value or []
