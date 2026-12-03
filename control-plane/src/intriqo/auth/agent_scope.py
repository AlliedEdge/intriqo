"""Server-owned service enrollment and task-scoped access (no JWT capabilities)."""
from __future__ import annotations

import json
import logging

from fastapi import HTTPException
from sqlalchemy import and_, exists, func, or_, select

from intriqo.config import get_settings
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from intriqo.db.models.incident import IncidentEvent

logger = logging.getLogger("intriqo.security")


def deny(actor: str, operation: str) -> None:
    logger.warning("%s", json.dumps({"event": "agent_authorization_denied", "actor": actor, "operation": operation}))
    raise HTTPException(403, detail={"error": {"code": "AGENT_SCOPE_DENIED",
                                             "message": "Operation is outside assigned scope"}})


def require_worker(actor: str) -> None:
    if actor not in get_settings().investigation_agent_actors:
        deny(actor, "investigation")


def require_ingester(actor: str) -> None:
    if actor not in get_settings().event_ingestion_actors:
        deny(actor, "ingest")


def active_task(actor: str):
    return and_(AgentTask.task_type == "INVESTIGATION", AgentTask.status == "IN_PROGRESS",
                AgentTask.claimed_by == actor, AgentTask.claim_expires_at > func.now())


def task_visibility(actor: str):
    # Queue discovery exposes only a redacted DTO until claim. No other worker's work.
    return and_(AgentTask.task_type == "INVESTIGATION", or_(active_task(actor),
        and_(AgentTask.status.in_(("PENDING", "IN_PROGRESS")),
             or_(AgentTask.claimed_by.is_(None), AgentTask.claim_expires_at <= func.now())),
        exists(select(Finding.finding_id).where(Finding.task_id == AgentTask.task_id,
                                               Finding.submitted_by == actor))))


async def require_task_read(db, actor: str, task_id: str) -> None:
    require_worker(actor)
    allowed = await db.scalar(select(AgentTask.task_id).where(
        AgentTask.task_id == task_id, or_(active_task(actor),
        exists(select(Finding.finding_id).where(Finding.task_id == task_id,
                                               Finding.submitted_by == actor)))))
    if allowed is None:
        deny(actor, "read_task")


async def require_event_read(db, actor: str, event_id: str) -> None:
    settings = get_settings()
    if actor in settings.event_ingestion_actors:
        # Duplicate delivery reconciliation: ingesters may only read their own receipts.
        own = await db.scalar(select(AuditLog.id).where(AuditLog.actor == actor,
            AuditLog.action == "EVENT_INGESTED", AuditLog.resource_id == event_id).limit(1))
        if own:
            return
    require_worker(actor)
    allowed = await db.scalar(select(AgentTask.task_id).where(active_task(actor), or_(
        AgentTask.event_id == event_id,
        exists(select(IncidentEvent.event_id).where(
            IncidentEvent.incident_id == AgentTask.incident_id,
            IncidentEvent.event_id == event_id)))).limit(1))
    if allowed is None:
        deny(actor, "read_event")


async def require_incident_read(db, actor: str, incident_id: str) -> None:
    require_worker(actor)
    allowed = await db.scalar(select(AgentTask.task_id).where(
        active_task(actor), AgentTask.incident_id == incident_id).limit(1))
    if allowed is None:
        deny(actor, "read_incident")
