"""Finding API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth import agent_scope
from intriqo.auth.dependencies import AgentUser
from intriqo.db.session import get_db
from intriqo.repositories.findings import FindingRepository
from intriqo.schemas.common import PaginatedResponse
from intriqo.schemas.findings import FindingCreate, FindingResponse
from intriqo.services.agent_task_service import (
    AgentTaskNotFoundError,
    FindingConflictError,
    TaskClaimExpiredError,
    TaskClaimTokenError,
    TaskNotOwnedError,
    TaskOverrideRequiredError,
    submit_finding,
)
from intriqo.services.finding_integrity import FindingIntegrityError

router = APIRouter(prefix="/findings")


def _to_response(finding) -> FindingResponse:
    evidence = []
    annotations = []
    for index, item in enumerate(finding.evidence or []):
        record = dict(item)
        if "evidence_ref" in record:
            # Explicit adapter for historical server-augmented v1 records.
            # Preserve all removed annotations separately, never weaken parser rules.
            annotation = {key: record.pop(key) for key in
                          ("source", "severity", "event_id", "incident_id") if key in record}
            if annotation:
                annotations.append({"index": index, "fields": annotation})
        evidence.append(record)
    return FindingResponse(
        evidence_annotations=annotations,
        finding_id=finding.finding_id,
        task_id=finding.task_id,
        agent_name=finding.agent_name,
        submitted_by=finding.submitted_by,
        status=finding.status,
        confidence=finding.confidence,
        severity=finding.severity,
        source=finding.source,
        event_id=finding.event_id,
        incident_id=finding.incident_id,
        summary=finding.summary,
        findings=finding.finding_list or [],
        evidence=evidence,
        finding_metadata=finding.finding_metadata or {},
        provenance=finding.provenance or {},
        error=finding.error,
        created_at=finding.created_at,
    )


@router.post("", response_model=FindingResponse, status_code=201)
async def submit(
    payload: FindingCreate,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    override: bool = Query(False),
    claim_token: Annotated[str | None, Header(alias="X-Claim-Token")] = None,
) -> FindingResponse:
    """Submit an agent result (Finding) for a task."""
    try:
        finding = await submit_finding(
            db,
            payload,
            actor=user.username,
            actor_role=user.role,
            override=override,
            claim_token=claim_token,
        )
    except AgentTaskNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": "TASK_NOT_FOUND", "message": str(e)}},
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
    except FindingIntegrityError as e:
        raise HTTPException(status_code=409, detail={"error": {
            "code": "FINDING_INTEGRITY_ERROR", "message": str(e)}})
    except FindingConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": "FINDING_CONFLICT", "message": str(e)}},
        )
    return _to_response(finding)


@router.get("", response_model=PaginatedResponse[FindingResponse])
async def list_findings(
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    task_id: Annotated[str | None, Query()] = None,
    agent_name: Annotated[str | None, Query()] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
) -> PaginatedResponse[FindingResponse]:
    if user.role == "AGENT":
        if not task_id:
            agent_scope.deny(user.username, "list_findings")
        await agent_scope.require_task_read(db, user.username, task_id)
    repo = FindingRepository(db)
    findings, total = await repo.list(
        status=status_filter,
        task_id=task_id,
        agent_name=agent_name,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[_to_response(f) for f in findings],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(
    finding_id: str,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    repo = FindingRepository(db)
    finding = await repo.get_by_id(finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "FINDING_NOT_FOUND",
                    "message": f"Finding '{finding_id}' was not found",
                }
            },
        )
    if user.role == "AGENT":
        await agent_scope.require_task_read(db, user.username, finding.task_id)
    return _to_response(finding)
