"""Fixed, database-backed sequence using the existing task queue and leases.

Lock order: incident -> workflow -> task. No network/worker execution under locks.
Only accepted SUCCESS/INCONCLUSIVE evidence advances a stage; partial evidence
never becomes a successful finding. One immutable revision per incident bounds
response fan-out. Configuration admits new workflows only, never backfills.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.finding import Finding
from intriqo.db.models.incident import Incident, IncidentEvent
from intriqo.db.models.workflow import Workflow, WorkflowStage
from intriqo.services import audit_service

KINDS = ("INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE")
ACCEPTED = {"SUCCESS", "INCONCLUSIVE", "PARTIAL"}
TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "BLOCKED"}
CLOSED = {"RESOLVED", "CLOSED", "FALSE_POSITIVE"}
RETRYABLE = {"CONTROL_PLANE_FAILURE", "TIMED_OUT"}
logger = logging.getLogger("intriqo.workflow")


def now():
    return datetime.now(timezone.utc)


async def lock(db, workflow_id):
    # Read immutable incident identity before locks; refresh after lock waits.
    incident_id = await db.scalar(
        select(Workflow.incident_id).where(Workflow.workflow_id == workflow_id)
    )
    if incident_id is None:
        return None
    await db.execute(
        select(Incident.incident_id).where(Incident.incident_id == incident_id).with_for_update()
    )
    return await db.scalar(
        select(Workflow)
        .where(Workflow.workflow_id == workflow_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def lock_task_workflow(db, task_id):
    workflow_id = await db.scalar(select(AgentTask.workflow_id).where(AgentTask.task_id == task_id))
    return await lock(db, workflow_id) if workflow_id else None


async def stages(db, workflow_id):
    return list(
        (
            await db.scalars(
                select(WorkflowStage)
                .where(WorkflowStage.workflow_id == workflow_id)
                .order_by(WorkflowStage.stage)
                .execution_options(populate_existing=True)
            )
        ).all()
    )


async def transition(db, workflow, stage, status, reason, actor="workflow-scheduler"):
    if stage.status == status and stage.reason == reason:
        return
    stage.status, stage.reason, stage.updated_at = status, reason, now()
    workflow.updated_at = stage.updated_at
    await db.flush()
    await audit_service.record_required(
        db,
        actor=actor,
        action="WORKFLOW_STAGE_TRANSITION",
        resource_type="workflow",
        resource_id=workflow.workflow_id,
        extra={
            "workflow_id": workflow.workflow_id,
            "incident_id": workflow.incident_id,
            "event_id": workflow.event_id,
            "revision": workflow.revision,
            "stage": stage.task_type,
            "task_id": stage.task_id,
            "finding_id": stage.finding_id,
            "attempt": stage.attempts,
            "status": status,
            "reason": reason,
            "timestamp": stage.updated_at.isoformat(),
        },
    )


async def ready_task(db, workflow, stage, upstream):
    # No generic create_task call: its historical per-event Investigation dedup
    # deliberately forbids a new attempt. Workflow attempts have their own key.
    stage.prerequisites = [s.finding_id for s in upstream]
    task_id = str(
        uuid.uuid5(uuid.UUID(workflow.workflow_id), f"{stage.stage}:{stage.attempts + 1}")
    )
    task = AgentTask(
        task_id=task_id,
        workflow_id=workflow.workflow_id,
        idempotency_key=f"workflow:{workflow.workflow_id}:{stage.stage}:{stage.attempts + 1}",
        task_type=stage.task_type,
        description=f"Automatic {stage.task_type} evidence snapshot",
        priority="HIGH",
        status="PENDING",
        event_id=workflow.event_id,
        incident_id=workflow.incident_id,
        context={
            "workflow": {
                "workflow_id": workflow.workflow_id,
                "revision": 1,
                "stage": stage.stage,
                "event_ids": [workflow.event_id],
                "finding_ids": stage.prerequisites,
            },
            "execution": {"trace_id": workflow.workflow_id},
        },
        created_at=now(),
        updated_at=now(),
    )
    db.add(task)
    await db.flush()
    stage.task_id = task_id
    await transition(db, workflow, stage, "READY", "PREREQUISITES_ACCEPTED")
    return task


async def admit(db, task):
    """Called only by authorized deterministic ingestion in its transaction."""
    settings = get_settings()
    if not settings.auto_specialist_workflow:
        return
    # Ingestion already owns the incident lock; also lock explicitly for new rows.
    await db.execute(
        select(Incident.incident_id)
        .where(Incident.incident_id == task.incident_id)
        .with_for_update()
    )
    if await db.scalar(
        select(Workflow.workflow_id).where(Workflow.incident_id == task.incident_id)
    ):
        return  # later events keep Investigation, never another automatic Response
    wid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"intriqo:workflow:v1:{task.incident_id}"))
    workflow = Workflow(
        workflow_id=wid,
        incident_id=task.incident_id,
        event_id=task.event_id,
        revision=1,
        status="ACTIVE",
        max_attempts=settings.workflow_max_attempts,
    )
    db.add(workflow)
    await db.flush()
    task.workflow_id = wid
    task.context = {
        **task.context,
        "workflow": {
            "workflow_id": wid,
            "revision": 1,
            "stage": 0,
            "event_ids": [task.event_id],
            "finding_ids": [],
        },
        "execution": {"trace_id": wid},
    }
    for index, kind in enumerate(KINDS):
        stage = WorkflowStage(
            workflow_id=wid,
            stage=index,
            task_type=kind,
            status="PENDING",
            attempts=0,
            prerequisites=[],
        )
        if index == 0:
            stage.task_id = task.task_id
        db.add(stage)
        await db.flush()
        await transition(
            db,
            workflow,
            stage,
            "READY" if index == 0 else "PENDING",
            "AUTHORIZED_EVENT" if index == 0 else "WAITING_FOR_PREREQUISITES",
        )


async def stop(db, workflow, status, reason, actor="workflow-scheduler"):
    workflow.status, workflow.reason, workflow.updated_at = status, reason, now()
    for stage in await stages(db, workflow.workflow_id):
        if stage.status in ACCEPTED or stage.status in {"FAILED", "CANCELLED", "BLOCKED"}:
            continue
        if stage.task_id:
            task = await db.get(AgentTask, stage.task_id, populate_existing=True)
            if task is not None and task.status in {"PENDING", "IN_PROGRESS"}:
                task.status, task.completed_at, task.updated_at = "CANCELLED", now(), now()
                task.claimed_by = task.claim_token = task.claim_expires_at = None
        await transition(
            db, workflow, stage, "CANCELLED" if status == "CANCELLED" else "BLOCKED", reason, actor
        )
    await db.flush()


async def reconcile(db, workflow_id):
    workflow = await lock(db, workflow_id)
    if workflow is None or workflow.status in TERMINAL:
        return workflow
    incident = await db.get(Incident, workflow.incident_id, populate_existing=True)
    if incident.status in CLOSED:
        await stop(db, workflow, "CANCELLED", "INCIDENT_CLOSED")
        return workflow
    linked = await db.scalar(
        select(IncidentEvent.event_id).where(
            IncidentEvent.incident_id == workflow.incident_id,
            IncidentEvent.event_id == workflow.event_id,
        )
    )
    if not linked:
        await stop(db, workflow, "BLOCKED", "SNAPSHOT_EVENT_UNLINKED")
        return workflow
    sequence = await stages(db, workflow_id)
    if len(sequence) != 4 or [(s.stage, s.task_type) for s in sequence] != list(enumerate(KINDS)):
        await stop(db, workflow, "BLOCKED", "INVALID_STAGE_MANIFEST")
        return workflow
    for stage in sequence:
        if stage.task_id:
            bound = await db.get(AgentTask, stage.task_id, populate_existing=True)
            expected_ids = [s.finding_id for s in sequence[: stage.stage]]
            manifest = {
                "workflow_id": workflow_id,
                "revision": 1,
                "stage": stage.stage,
                "event_ids": [workflow.event_id],
                "finding_ids": expected_ids,
            }
            if (
                bound is None
                or bound.workflow_id != workflow_id
                or bound.task_type != stage.task_type
                or bound.event_id != workflow.event_id
                or bound.incident_id != workflow.incident_id
                or (bound.context or {}).get("workflow") != manifest
                or stage.prerequisites != expected_ids
                or any(
                    s.status not in ACCEPTED or not s.finding_id for s in sequence[: stage.stage]
                )
            ):
                await stop(db, workflow, "BLOCKED", "INVALID_PREREQUISITE_BINDING")
                return workflow
        if stage.status in ACCEPTED:
            continue
        task = (
            await db.get(AgentTask, stage.task_id, populate_existing=True)
            if stage.task_id
            else None
        )
        if task is not None:
            findings = list(
                (await db.scalars(select(Finding).where(Finding.task_id == task.task_id))).all()
            )
            if findings:
                # Overrides/multiple results are never automatic handoff authority.
                finding = findings[0]
                if len(findings) != 1 or finding.submitted_by is None:
                    await stop(db, workflow, "BLOCKED", "AMBIGUOUS_FINDING")
                    return workflow
                if finding.status in {"SUCCESS", "INCONCLUSIVE"} and task.status == "COMPLETED":
                    # Validate projectability before passing a persisted result on.
                    try:
                        from intriqo.services.response_context import project

                        project(finding, task)
                    except (ValueError, TypeError, KeyError, StopIteration):
                        await stop(db, workflow, "BLOCKED", "INVALID_UPSTREAM_CONTRACT")
                        return workflow
                    stage.finding_id = finding.finding_id
                    await transition(
                        db,
                        workflow,
                        stage,
                        finding.status,
                        "FINDING_ACCEPTED",
                        finding.submitted_by,
                    )
                    continue
                category = (finding.error or {}).get("message", "PERMANENT_AGENT_FAILURE")
                execution = (finding.finding_metadata or {}).get("execution") or {}
                if execution.get("status") == "CANCELLED" or category == "CANCELLED":
                    await stop(db, workflow, "CANCELLED", "WORKER_CANCELLED", finding.submitted_by)
                    return workflow
                retryable = category in RETRYABLE or execution.get("status") == "TIMED_OUT"
                if not retryable or stage.attempts >= workflow.max_attempts:
                    await transition(
                        db,
                        workflow,
                        stage,
                        "FAILED",
                        "RETRY_EXHAUSTED" if retryable else "PERMANENT_AGENT_FAILURE",
                        finding.submitted_by,
                    )
                    await stop(db, workflow, "FAILED", stage.reason)
                    return workflow
                if stage.status != "RETRYABLE_FAILURE":
                    await transition(
                        db, workflow, stage, "RETRYABLE_FAILURE", category, finding.submitted_by
                    )
                    return workflow  # persist visible retry state; next bounded sweep retries
                await ready_task(db, workflow, stage, sequence[: stage.stage])
                return workflow
            if task.status in {"FAILED", "CANCELLED", "COMPLETED"}:
                await stop(db, workflow, "BLOCKED", "TERMINAL_TASK_WITHOUT_FINDING")
                return workflow
            if task.claim_expires_at and task.claim_expires_at <= now():
                if stage.attempts >= workflow.max_attempts:
                    await transition(db, workflow, stage, "FAILED", "LEASE_RETRY_EXHAUSTED")
                    await stop(db, workflow, "FAILED", "LEASE_RETRY_EXHAUSTED")
                    # Clear the failed stage too (stop skips terminal stages).
                    task.status, task.completed_at = "FAILED", now()
                    task.claimed_by = task.claim_token = task.claim_expires_at = None
                else:
                    task.status = "PENDING"
                    task.claimed_by = task.claim_token = task.claim_expires_at = None
                    await transition(db, workflow, stage, "RETRYABLE_FAILURE", "LEASE_EXPIRED")
                return workflow
            return workflow  # READY/no worker or live RUNNING lease
        if all(s.status in ACCEPTED and s.finding_id for s in sequence[: stage.stage]):
            await ready_task(db, workflow, stage, sequence[: stage.stage])
        else:
            await stop(db, workflow, "BLOCKED", "MISSING_PREREQUISITE")
        return workflow
    workflow.status = "PARTIAL" if any(s.status != "SUCCESS" for s in sequence) else "COMPLETED"
    workflow.reason, workflow.updated_at = "ALL_STAGES_ACCEPTED", now()
    await audit_service.record_required(
        db,
        actor="workflow-scheduler",
        action="WORKFLOW_COMPLETED",
        resource_type="workflow",
        resource_id=workflow_id,
        extra={
            "status": workflow.status,
            "revision": 1,
            "incident_id": workflow.incident_id,
            "event_id": workflow.event_id,
        },
    )
    await db.flush()
    return workflow


async def before_claim(db, workflow, task_id, token):
    from intriqo.services.agent_task_service import TaskNotClaimableError

    await reconcile(db, workflow.workflow_id)
    stage = await db.scalar(select(WorkflowStage).where(WorkflowStage.task_id == task_id))
    if (
        workflow.status != "ACTIVE"
        or stage is None
        or stage.status not in {"READY", "RUNNING", "RETRYABLE_FAILURE"}
    ):
        raise TaskNotClaimableError(task_id, workflow.status)
    if token is None and stage.attempts >= workflow.max_attempts:
        raise TaskNotClaimableError(task_id, "RETRY_EXHAUSTED")
    return stage


async def claimed(db, workflow, stage, actor, renewal):
    if not renewal:
        stage.attempts += 1
        await transition(db, workflow, stage, "RUNNING", "LEASE_ACQUIRED", actor)


last_successful_sweep = float("-inf")


async def sweep():
    """Bounded pass, one workflow per transaction. Exceptions roll back and retry later."""
    from intriqo.db.session import get_session_factory

    global last_successful_sweep
    from time import monotonic
    successful = True
    factory = get_session_factory()
    async with factory() as db:
        ids = list(
            (
                await db.scalars(
                    select(Workflow.workflow_id)
                    .where(Workflow.status == "ACTIVE")
                    .order_by(Workflow.updated_at, Workflow.workflow_id)
                    .limit(100)
                )
            ).all()
        )
    for workflow_id in ids:
        try:
            async with factory() as db:
                async with db.begin():
                    await reconcile(db, workflow_id)
                    workflow = await db.get(Workflow, workflow_id)
                    workflow.updated_at = now()  # fair rotation even when worker unavailable
        except asyncio.CancelledError:
            raise
        except Exception:
            successful = False
            logger.error("workflow_reconciliation_failed workflow_id=%s", workflow_id)
    if successful:
        last_successful_sweep = monotonic()


async def run_reconciler():
    while True:
        try:
            await sweep()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.error("workflow_reconciliation_failed; next bounded sweep will retry")
        await asyncio.sleep(get_settings().workflow_reconcile_seconds)
