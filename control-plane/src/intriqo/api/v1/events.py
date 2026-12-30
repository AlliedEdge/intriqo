"""SecurityEvent API routes.

POST /api/v1/events          — ingest an IDS event or enrolled advisory receipt
GET  /api/v1/events          — list events with optional filters
GET  /api/v1/events/{id}     — retrieve one event
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth import agent_scope
from intriqo.auth.dependencies import AgentOnlyUser, AgentUser, AnalystUser
from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.session import get_db
from intriqo.repositories.events import EventRepository
from intriqo.schemas.classification import WorkerHealth
from intriqo.schemas.common import PaginatedResponse
from intriqo.schemas.events import SecurityEventCreate, SecurityEventResponse
from intriqo.services import audit_service
from intriqo.services.event_service import DuplicateEventError, ingest_event

router = APIRouter(prefix="/events")


def _to_response(event) -> SecurityEventResponse:
    raw = event.raw_payload or {}
    return SecurityEventResponse(
        event_id=event.event_id,
        event_type=event.event_type,
        severity=event.severity,
        timestamp=event.timestamp,
        source_address=event.source_address,
        destination_address=event.destination_address,
        description=event.description,
        details=raw.get("details", {}),
        ingested_at=event.ingested_at,
        linked_incident_ids=[link.incident_id for link in (event.incident_links or [])],
        linked_task_ids=[task.task_id for task in (event.agent_tasks or [])],
        linked_finding_ids=list(
            dict.fromkeys(
                [finding.finding_id for finding in (event.findings or [])]
                + [
                    finding.finding_id
                    for task in (event.agent_tasks or [])
                    for finding in (task.findings or [])
                ]
            )
        ),
    )


def _parse_dt(s: str | None) -> datetime | None:
    if s is None:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


@router.post("", response_model=SecurityEventResponse, status_code=201)
async def create_event(
    payload: SecurityEventCreate,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
) -> SecurityEventResponse:
    """Ingest a SecurityEvent from an existing detector or advisory producer."""
    if user.role == "AGENT":
        agent_scope.require_ingester(user.username)
    event_type = payload.event_type.strip().upper()
    advisory = event_type == "ML_CLASSIFICATION"
    settings = get_settings()
    enrolled = user.role == "AGENT" and user.username in settings.ml_classification_actors
    if advisory != enrolled or (
        enrolled and user.username in settings.trusted_event_ingestion_actors
    ):
        agent_scope.deny(user.username, "classification_ingestion")
    if user.role == "AGENT" and settings.ml_anomaly_ingestion_actors:
        anomaly_worker = user.username in settings.ml_anomaly_ingestion_actors
        if anomaly_worker != (event_type == "ML_ANOMALY"):
            agent_scope.deny(user.username, "anomaly_ingestion")
    try:
        event = await ingest_event(db, payload, actor=user.username, actor_role=user.role)
    except DuplicateEventError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "DUPLICATE_EVENT", "message": str(e)}},
        )
    stored = await EventRepository(db).get_by_id(event.event_id)
    response = _to_response(stored or event)
    # A receipt acknowledges the event and its transactional side effects.
    await db.commit()
    return response


@router.get("", response_model=PaginatedResponse[SecurityEventResponse])
async def list_events(
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    severity: Annotated[str | None, Query()] = None,
    event_type: Annotated[str | None, Query()] = None,
    source_address: Annotated[str | None, Query()] = None,
    destination_address: Annotated[str | None, Query()] = None,
    from_time: Annotated[str | None, Query(description="ISO 8601")] = None,
    to_time: Annotated[str | None, Query(description="ISO 8601")] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
) -> PaginatedResponse[SecurityEventResponse]:
    """List SecurityEvents with optional filters and pagination."""
    if user.role == "AGENT":
        agent_scope.deny(user.username, "list_events")
    repo = EventRepository(db)
    events, total = await repo.list(
        severity=severity,
        event_type=event_type,
        source_address=source_address,
        destination_address=destination_address,
        from_time=_parse_dt(from_time),
        to_time=_parse_dt(to_time),
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[_to_response(e) for e in events],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@router.post("/ml-status")
async def publish_status(
    payload: WorkerHealth, user: AgentOnlyUser, db: AsyncSession = Depends(get_db)
):
    agent_scope.require_ingester(user.username)
    settings = get_settings()
    if (
        user.username not in settings.ml_classification_actors
        or user.username in settings.trusted_event_ingestion_actors
    ):
        agent_scope.deny(user.username, "classification_status")
    await audit_service.record_required(
        db,
        actor=user.username,
        action="ML_WORKER_STATUS",
        resource_type="ml_worker",
        resource_id=payload.run_id,
        extra=payload.model_dump(),
    )
    await db.commit()
    return {"accepted": True}


@router.get("/ml-status")
async def read_status(user: AnalystUser, db: AsyncSession = Depends(get_db)):
    enrolled = set(get_settings().ml_classification_actors) & set(
        get_settings().event_ingestion_actors
    )
    query = (
        select(AuditLog)
        .where(AuditLog.action == "ML_WORKER_STATUS", AuditLog.actor.in_(enrolled))
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(1)
    )
    entry = await db.scalar(query)
    if not entry:
        return {"state": "UNKNOWN", "last_seen": None}
    fresh = datetime.now(timezone.utc) - entry.created_at < timedelta(seconds=60)
    return {
        **entry.extra,
        "last_seen": entry.created_at,
        "actor": entry.actor,
        "state": entry.extra["state"] if fresh else "STALE",
    }


@router.get("/{event_id}", response_model=SecurityEventResponse)
async def get_event(
    event_id: str,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
) -> SecurityEventResponse:
    """Retrieve one SecurityEvent by ID."""
    if user.role == "AGENT":
        await agent_scope.require_event_read(db, user.username, event_id)
    repo = EventRepository(db)
    event = await repo.get_by_id(event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "EVENT_NOT_FOUND",
                    "message": f"Security event '{event_id}' was not found",
                }
            },
        )
    response = _to_response(event)
    if user.role == "AGENT":
        response.linked_task_ids = []
        response.linked_finding_ids = []
        response.linked_incident_ids = []
    return response
