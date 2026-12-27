"""Execute the registered, database-only sandbox action from persisted policy inputs."""

import logging
import uuid
from dataclasses import replace
from typing import Literal

from sqlalchemy import select, text

from intriqo.config import get_settings
from intriqo.db.models.policy import PolicyApproval, PolicyDecisionRow, SandboxExecution
from intriqo.policy.contracts import DecisionRecord, Hash, Id, Strict
from intriqo.policy.engine import digest, evaluate, instant
from intriqo.schemas.response_rules import SANDBOX_ACTION
from intriqo.services import audit_service
from intriqo.services import policy_service as policy

logger = logging.getLogger(__name__)


class SummaryParameters(Strict):
    incident_id: Id
    profile: Literal["redacted_summary.v1"]


class ExecuteRequest(Strict):
    decision_hash: Hash
    action_request_hash: Hash
    policy_hash: Hash
    context_hash: Hash
    approval_id: Id | None
    parameters: SummaryParameters


class RedactedSummary(Strict):
    schema_version: Literal["redacted_summary.v1"] = "redacted_summary.v1"
    incident_id: Id
    detector: Literal["PORT_SCAN", "UDP_SCAN", "SYN_FLOOD"]
    incident_status: Literal["OPEN", "INVESTIGATING", "CONTAINED"]
    incident_severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def build_summary(params, snapshot):
    return RedactedSummary(
        incident_id=params.incident_id,
        detector=snapshot["sandbox_origin"]["event_type"],
        incident_status=snapshot["incident_status"],
        incident_severity=snapshot["incident_severity"],
    )


HANDLERS = {SANDBOX_ACTION: build_summary}


async def execute(db, user, decision_id, payload):
    # Bound both locked waits and individual database statements. Transaction
    # ownership and an overall deadline are enforced by the API boundary.
    await db.execute(text("SET LOCAL lock_timeout = '2s'"))
    await db.execute(text("SET LOCAL statement_timeout = '4s'"))
    await policy.human(db, user, "ADMIN")
    row = await db.get(PolicyDecisionRow, decision_id)
    if row is None:
        policy.error(404)
    record = DecisionRecord.model_validate(row.record)
    if (
        record.decision_id != decision_id
        or digest(row.record) != payload.decision_hash
        or record.action_request_hash != payload.action_request_hash
        or record.policy_hash != payload.policy_hash
        or record.context_hash != payload.context_hash
        or payload.parameters.incident_id != record.incident_id
    ):
        policy.error(409)
    binding_hash = digest([decision_id, payload.model_dump(mode="json")])
    # Acquire the same workflow/task/finding lock order as evaluation. This
    # serializes a proposal across caller identities and across decision IDs.
    request = policy.evaluation_request(row.record)
    await policy.source(db, user, request)
    existing = await db.scalar(
        select(SandboxExecution).where(
            SandboxExecution.finding_id == record.finding_id,
            SandboxExecution.proposal_id == record.action_request_id,
        )
    )
    if existing:
        if existing.binding_hash != binding_hash:
            policy.error(409)
        return {**existing.record, "replayed": True}
    if not get_settings().sandbox_execution_enabled or record.result.decision == "DENY":
        policy.error()

    finding, _, _, action, state, definition, version, facts, snapshot = await policy.load(
        db, user, request, policy.clock()
    )
    handler = HANDLERS.get(action["action_type"])
    if (
        handler is None
        or action["target"]["entity"] != "INCIDENT"
        or action["target"]["identifier"] != payload.parameters.incident_id
        or version is None
        or definition is None
        or version.content_hash != record.policy_hash
        or state.generation != record.policy_generation
        or digest(snapshot) != record.context_hash
    ):
        policy.error(409)

    approval = None
    if payload.approval_id is not None:
        approval = await db.scalar(
            select(PolicyApproval)
            .where(PolicyApproval.approval_id == payload.approval_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            approval is None
            or approval.decision_id != decision_id
            or approval.finding_id != record.finding_id
            or approval.proposal_id != record.action_request_id
            or approval.required_role != record.result.reviewer_role
        ):
            policy.error(409)
    now = policy.clock()
    deadline = instant(record.valid_until)
    if approval is not None:
        deadline = min(deadline, approval.expires_at)
    if now >= deadline:
        policy.error(409)
    approved, rejected = await policy.approval_state(
        db,
        approval,
        action,
        state,
        record.policy_hash,
        record.context_hash,
        now,
        finding.submitted_by,
    )
    facts = replace(facts, approval_valid=approved, approval_rejected=rejected)
    fresh = evaluate(action, definition, facts, policy.clock())
    if fresh.decision != "ALLOW" or fresh.approval_required != approved:
        policy.error(409)

    execution_id = str(uuid.uuid4())
    try:
        # The handler is a bounded projection from validated server inputs.
        # Persist its only effect along with the receipt and required audit.
        summary = RedactedSummary.model_validate(handler(payload.parameters, snapshot))
    except Exception:
        logger.exception("Sandbox summary handler failed")
        summary = None
    now = policy.clock()
    if now >= deadline:
        policy.error(409)
    receipt = {
        "execution_id": execution_id,
        "capability": SANDBOX_ACTION,
        "sandbox": "POSTGRES_REDACTED_REPORT",
        "decision_id": decision_id,
        "decision_hash": payload.decision_hash,
        "incident_id": record.incident_id,
        "finding_id": record.finding_id,
        "action_request_id": record.action_request_id,
        "action_request_hash": record.action_request_hash,
        "policy_hash": record.policy_hash,
        "policy_generation": record.policy_generation,
        "context_hash": record.context_hash,
        "approval_id": approval.approval_id if approval else None,
        "executed_by": user.username,
        "executed_at": now.isoformat(),
        "revalidated_decision": fresh.decision,
        "status": "SUCCEEDED" if summary else "FAILED",
        "failure_code": None if summary else "SUMMARY_GENERATION_FAILED",
        "summary": summary.model_dump(mode="json") if summary else None,
    }
    db.add(
        SandboxExecution(
            execution_id=execution_id,
            finding_id=record.finding_id,
            decision_id=decision_id,
            approval_id=receipt["approval_id"],
            proposal_id=record.action_request_id,
            binding_hash=binding_hash,
            record=receipt,
            created_at=now,
        )
    )
    await db.flush()
    await audit_service.record_required(
        db,
        actor=user.username,
        action="SANDBOX_EXECUTION_" + receipt["status"],
        resource_type="sandbox_execution",
        resource_id=execution_id,
        outcome="SUCCESS" if summary else "FAILURE",
        extra={
            k: receipt[k]
            for k in (
                "capability",
                "decision_id",
                "decision_hash",
                "action_request_hash",
                "policy_hash",
                "policy_generation",
                "context_hash",
                "approval_id",
                "incident_id",
            )
        },
    )
    return {**receipt, "replayed": False}


async def get_receipt(db, user, execution_id):
    await policy.human(db, user, "ADMIN")
    row = await db.get(SandboxExecution, execution_id)
    if row is None:
        policy.error(404)
    return row.record
