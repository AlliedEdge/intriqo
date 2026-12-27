"""Authenticated policy and human review surface."""

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth.dependencies import AdminUser, AgentUser, AnalystUser
from intriqo.db.session import get_db
from intriqo.policy.contracts import ActivationRequest, EvaluationRequest, Policy, ReviewRequest
from intriqo.services import policy_service as service

router = APIRouter(prefix="/policies")


async def persist(db, operation):
    """Confirm required writes before sending any successful policy response.

    Keep service functions transaction-neutral for the finding-submission hook.
    This also works with FastAPI versions whose yield cleanup runs after send.
    """
    try:
        result = await operation
        await db.commit()
        return result
    except Exception:
        await db.rollback()
        raise


@router.post("/versions", status_code=201)
async def create(payload: Policy, user: AdminUser, db: AsyncSession = Depends(get_db)):
    return await persist(db, service.create_policy(db, user, payload))


@router.post("/activation")
async def activation(
    payload: ActivationRequest, user: AdminUser, db: AsyncSession = Depends(get_db)
):
    return await persist(db, service.activate(db, user, payload))


@router.get("/active")
async def active(user: AnalystUser, db: AsyncSession = Depends(get_db)):
    return await service.inspect_policy(db, user)


@router.get("/versions/{version}")
async def inspect(version: str, user: AnalystUser, db: AsyncSession = Depends(get_db)):
    return await service.inspect_policy(db, user, version)


@router.post("/evaluations", status_code=201)
async def evaluation(
    payload: EvaluationRequest, user: AgentUser, db: AsyncSession = Depends(get_db)
):
    return await persist(db, service.evaluate_request(db, user, payload))


@router.get("/decisions/{decision_id}")
async def get_decision(decision_id: str, user: AgentUser, db: AsyncSession = Depends(get_db)):
    row = await service.decision(db, user, decision_id)
    return {"record": row.record, "historical_only": True, "requires_current_validation": True}


@router.post("/decisions/{decision_id}/validate", status_code=201)
async def validate(decision_id: str, user: AgentUser, db: AsyncSession = Depends(get_db)):
    row = await service.decision(db, user, decision_id)
    request = service.evaluation_request(row.record)
    return await persist(db, service.evaluate_request(db, user, request))


@router.post("/decisions/{decision_id}/approval", status_code=201)
async def approval(decision_id: str, user: AgentUser, db: AsyncSession = Depends(get_db)):
    return await persist(db, service.request_review(db, user, decision_id))


@router.get("/approvals")
async def approval_queue(
    user: AnalystUser,
    db: AsyncSession = Depends(get_db),
    state: Literal["PENDING", "APPROVED", "REJECTED", "EXPIRED", "INVALIDATED", "ALL"] = "PENDING",
    page: int = Query(1, ge=1, le=10000),
    page_size: int = Query(25, ge=1, le=100),
):
    return await service.approval_queue(db, user, None if state == "ALL" else state, page, page_size)


@router.get("/approvals/{approval_id}")
async def approval_status(approval_id: str, user: AgentUser, db: AsyncSession = Depends(get_db)):
    return await persist(db, service.review(db, user, approval_id))


@router.post("/approvals/{approval_id}/review")
async def review(
    approval_id: str, payload: ReviewRequest, user: AnalystUser, db: AsyncSession = Depends(get_db)
):
    return await persist(db, service.review(db, user, approval_id, payload))


@router.get("/findings/{finding_id}/decisions")
async def finding_decisions(
    finding_id: str,
    user: AgentUser,
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
):
    return await service.finding_policy_history(
        db, user, finding_id, page=page, page_size=page_size
    )


@router.post("/findings/{finding_id}/evaluate", status_code=201)
async def evaluate_finding(finding_id: str, user: AgentUser, db: AsyncSession = Depends(get_db)):
    return await persist(db, service.evaluate_finding(db, user, finding_id))
