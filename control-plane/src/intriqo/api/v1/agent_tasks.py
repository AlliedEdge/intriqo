"""AgentTask API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth import agent_scope
from intriqo.auth.dependencies import AgentOnlyUser, AgentUser, AnalystUser
from intriqo.db.session import get_db
from intriqo.repositories.agent_tasks import AgentTaskRepository
from intriqo.schemas.agent_tasks import (
    AgentTaskClaimResponse,
    AgentTaskCreate,
    AgentTaskResponse,
    AgentTaskStatusUpdate,
)
from intriqo.schemas.common import PaginatedResponse
from intriqo.services.agent_task_service import (
    AgentTaskNotFoundError,
    InvalidStatusTransitionError,
    InvalidTaskTypeError,
    TaskClaimConflictError,
    TaskClaimExpiredError,
    TaskClaimTokenError,
    TaskNotClaimableError,
    TaskNotOwnedError,
    TaskOverrideRequiredError,
    claim_task,
    create_task,
    update_task_status,
)

router = APIRouter(prefix="/agent-tasks")


def _to_response(task) -> AgentTaskResponse:
    return AgentTaskResponse(
        task_id=task.task_id,
        task_type=task.task_type,
        description=task.description,
        priority=task.priority,
        status=task.status,
        claimed_by=task.claimed_by,
        claim_expires_at=task.claim_expires_at,
        idempotency_key=task.idempotency_key,
        event_id=task.event_id,
        incident_id=task.incident_id,
        context=task.context or {},
        created_at=task.created_at,
        updated_at=task.updated_at,
        completed_at=task.completed_at,
        finding_ids=[finding.finding_id for finding in (task.findings or [])],
    )


def _queue_response(task, user):
    response = _to_response(task)
    if user.role == "AGENT":
        # Discovery is not an evidence read, even for a task this worker can claim.
        response.description = "Investigation available"
        response.context = {}
        response.idempotency_key = None
        response.event_id = None
        response.incident_id = None
        response.finding_ids = []
    return response


def _to_claim_response(task) -> AgentTaskClaimResponse:
    response = _to_response(task)
    return AgentTaskClaimResponse(
        **response.model_dump(),
        claim_token=task.claim_token,
    )


@router.post("", response_model=AgentTaskResponse, status_code=201)
async def create(
    payload: AgentTaskCreate,
    user: AnalystUser,
    db: AsyncSession = Depends(get_db),
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> AgentTaskResponse:
    try:
        task = await create_task(
            db, payload, actor=user.username, idempotency_key=idempotency_key
        )
    except InvalidTaskTypeError as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": {"code": "INVALID_TASK_TYPE", "message": str(e)}},
        )
    return _to_response(task)


@router.get("", response_model=PaginatedResponse[AgentTaskResponse])
async def list_tasks(
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    priority: Annotated[str | None, Query()] = None,
    task_type: Annotated[str | None, Query()] = None,
    event_id: Annotated[str | None, Query()] = None,
    incident_id: Annotated[str | None, Query()] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
) -> PaginatedResponse[AgentTaskResponse]:
    if user.role == "AGENT":
        agent_scope.require_worker(user.username)
    repo = AgentTaskRepository(db)
    tasks, total = await repo.list(
        visible_to=user.username if user.role == "AGENT" else None,
        status=status_filter,
        priority=priority,
        task_type=task_type,
        event_id=event_id,
        incident_id=incident_id,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[_queue_response(t, user) for t in tasks],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@router.get("/{task_id}", response_model=AgentTaskResponse)
async def get_task(
    task_id: str,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
) -> AgentTaskResponse:
    repo = AgentTaskRepository(db)
    task = await repo.get_by_id(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "TASK_NOT_FOUND",
                    "message": f"AgentTask '{task_id}' was not found",
                }
            },
        )
    if user.role == "AGENT":
        await agent_scope.require_task_read(db, user.username, task_id)
    return _to_response(task)


@router.post("/{task_id}/claim", response_model=AgentTaskClaimResponse)
async def claim(
    task_id: str,
    user: AgentOnlyUser,
    db: AsyncSession = Depends(get_db),
    claim_token: Annotated[str | None, Header(alias="X-Claim-Token")] = None,
) -> AgentTaskClaimResponse:
    """Atomically acquire or renew a task lease for the authenticated agent."""
    try:
        task = await claim_task(db, task_id, user.username, claim_token=claim_token)
    except AgentTaskNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": "TASK_NOT_FOUND", "message": str(e)}},
        )
    except TaskClaimConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_CLAIM_CONFLICT", "message": str(e)}},
        )
    except TaskNotClaimableError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_NOT_CLAIMABLE", "message": str(e)}},
        )
    except TaskClaimTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_CLAIM_TOKEN_INVALID", "message": str(e)}},
        )
    return _to_claim_response(task)


@router.patch("/{task_id}", response_model=AgentTaskResponse)
async def update_status(
    task_id: str,
    payload: AgentTaskStatusUpdate,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    override: bool = Query(False),
    claim_token: Annotated[str | None, Header(alias="X-Claim-Token")] = None,
) -> AgentTaskResponse:
    try:
        task = await update_task_status(
            db,
            task_id,
            payload.status,
            actor=user.username,
            actor_role=user.role,
            override=override,
            claim_token=claim_token,
        )
    except AgentTaskNotFoundError as e:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "TASK_NOT_FOUND", "message": str(e)}},
        )
    except InvalidStatusTransitionError as e:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "INVALID_STATUS_TRANSITION", "message": str(e)}},
        )
    except TaskClaimExpiredError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_CLAIM_EXPIRED", "message": str(e)}},
        )
    except TaskNotOwnedError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_NOT_OWNED", "message": str(e)}},
        )
    except TaskClaimTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "TASK_CLAIM_TOKEN_INVALID", "message": str(e)}},
        )
    except TaskOverrideRequiredError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": {"code": "OVERRIDE_REQUIRED", "message": str(e)}},
        )
    return _to_response(task)


@router.get('/{task_id}/correlation-context')
async def get_correlation_context(
    task_id: str, user: AgentOnlyUser, db: AsyncSession = Depends(get_db),
    claim_token: Annotated[str | None, Header(alias='X-Claim-Token')] = None,
):
    from intriqo.services.correlation_context import finding_context
    try:
        return await finding_context(db, task_id, user.username, claim_token)
    except (TaskNotOwnedError, TaskClaimExpiredError, TaskClaimTokenError):
        agent_scope.deny(user.username, 'correlation_context_lease')


@router.get('/{task_id}/response-context')
async def get_response_context(
    task_id: str, user: AgentOnlyUser, db: AsyncSession = Depends(get_db),
    claim_token: Annotated[str | None, Header(alias='X-Claim-Token')] = None,
):
    from intriqo.services.response_context import finding_context
    try:
        return await finding_context(db, task_id, user.username, claim_token)
    except (TaskNotOwnedError, TaskClaimExpiredError, TaskClaimTokenError):
        agent_scope.deny(user.username, 'response_context_lease')
