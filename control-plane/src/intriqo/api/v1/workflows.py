"""Analyst observability and explicit cancellation; no caller-supplied transitions."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth.dependencies import AnalystUser
from intriqo.db.models.workflow import Workflow
from intriqo.db.session import get_db
from intriqo.services import workflow_service as service

router = APIRouter(prefix="/workflows")


async def snapshot(db, workflow):
    sequence = await service.stages(db, workflow.workflow_id)

    def row(value):
        return {c.name: getattr(value, c.name) for c in value.__table__.columns}

    return {**row(workflow), "stages": [row(s) for s in sequence], "execution_permitted": False}


@router.get("")
async def list_workflows(
    user: AnalystUser,
    incident_id: str | None = None,
    page: int = Query(1, ge=1),
    db: AsyncSession = Depends(get_db),
):
    query = select(Workflow).order_by(Workflow.created_at.desc(), Workflow.workflow_id)
    if incident_id:
        query = query.where(Workflow.incident_id == incident_id)
    rows = (await db.scalars(query.offset((page - 1) * 50).limit(50))).all()
    return {"items": [await snapshot(db, w) for w in rows], "page": page}


@router.get("/{workflow_id}")
async def get_workflow(workflow_id: str, user: AnalystUser, db: AsyncSession = Depends(get_db)):
    workflow = await db.get(Workflow, workflow_id)
    if workflow is None:
        raise HTTPException(404, "Workflow not found")
    return await snapshot(db, workflow)


@router.post("/{workflow_id}/cancel")
async def cancel_workflow(workflow_id: str, user: AnalystUser, db: AsyncSession = Depends(get_db)):
    workflow = await service.lock(db, workflow_id)
    if workflow is None:
        raise HTTPException(404, "Workflow not found")
    if workflow.status not in service.TERMINAL:
        await service.stop(db, workflow, "CANCELLED", "OPERATOR_CANCELLED", user.username)
    result = await snapshot(db, workflow)
    await db.commit()
    return result
