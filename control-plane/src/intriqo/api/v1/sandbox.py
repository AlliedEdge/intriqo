"""Explicit human invocation for the constrained demonstration executor."""

from anyio import fail_after
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.api.v1.policies import persist
from intriqo.auth.dependencies import AdminUser
from intriqo.db.session import get_db
from intriqo.policy.contracts import Id
from intriqo.services import sandbox_execution as service

router = APIRouter(prefix="/sandbox")


@router.post("/decisions/{decision_id}/execute")
async def execute(
    decision_id: Id,
    payload: service.ExecuteRequest,
    user: AdminUser,
    db: AsyncSession = Depends(get_db),
):
    try:
        with fail_after(10):
            return await persist(db, service.execute(db, user, decision_id, payload))
    except (TimeoutError, DBAPIError):
        await db.rollback()
        raise HTTPException(503, detail="Sandbox execution unavailable") from None


@router.get("/executions/{execution_id}")
async def receipt(execution_id: Id, user: AdminUser, db: AsyncSession = Depends(get_db)):
    return await service.get_receipt(db, user, execution_id)
