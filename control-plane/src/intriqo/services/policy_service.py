"""Authorization facade. All inputs come from authenticated identity and persisted rows.

Lock order: task, finding, policy state, incident, approval. Policy changes lock state only.
No executor or LLM imports are permitted in this module.
"""

import uuid
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert

from intriqo.auth.agent_scope import worker_task_types
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from intriqo.db.models.incident import Incident, IncidentEvent
from intriqo.db.models.policy import (
    PolicyApproval, PolicyDecisionRow, PolicyState, PolicyVersion, SandboxExecution,
)
from intriqo.db.models.security_event import SecurityEvent
from intriqo.db.models.user import User
from intriqo.policy.contracts import DecisionRecord, EvaluationRequest, Policy
from intriqo.policy.engine import (
    EXECUTION_CAPABILITIES,
    Facts,
    digest,
    evaluate,
    instant,
    policy_hash,
    validate_action,
)
from intriqo.schemas.findings import FindingCreate
from intriqo.schemas.response_rules import SANDBOX_ACTION
from intriqo.services import audit_service
from intriqo.services.finding_integrity import validate_finding_scope


def clock():
    return datetime.now(timezone.utc)


def error(code=403):
    raise HTTPException(
        code,
        detail={
            "error": {
                "code": "POLICY_OPERATION_REJECTED",
                "message": "Policy operation is unavailable or outside authorized scope",
            }
        },
    )


async def audit(db, actor, action, resource, extra):
    await audit_service.record_required(
        db,
        actor=actor,
        action=action,
        resource_type="security_policy",
        resource_id=resource,
        extra=extra,
    )


async def human(db, user, required="ANALYST"):
    if user.username in worker_task_types_identity():
        error()
    if user.role not in ({"ADMIN"} if required == "ADMIN" else {"ADMIN", "ANALYST"}):
        error()
    row = await db.scalar(
        select(User)
        .where(User.id == user.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if row is None or not row.is_active or row.username != user.username or row.role != user.role:
        error()
    return row


async def lock_state(db):
    await db.execute(
        insert(PolicyState)
        .values(policy_id="response-security", generation=0)
        .on_conflict_do_nothing()
    )
    return await db.scalar(
        select(PolicyState)
        .where(PolicyState.policy_id == "response-security")
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def policy(db, state):
    if state.active_version is None:
        return None, None
    row = await db.scalar(
        select(PolicyVersion).where(PolicyVersion.version == state.active_version)
    )
    if row is None:
        return None, None
    try:
        parsed = Policy.model_validate(row.document)
        if parsed.version != row.version or policy_hash(parsed) != row.content_hash:
            return None, row
        return parsed, row
    except (ValueError, TypeError):
        return None, row


async def create_policy(db, user, definition):
    await human(db, user, "ADMIN")
    canonical = Policy.model_validate(definition.model_dump(mode="json"))
    if instant(canonical.valid_until) <= clock():
        error(409)
    state = await lock_state(db)
    if await db.get(PolicyVersion, canonical.version):
        error(409)
    row = PolicyVersion(
        version=canonical.version,
        document=canonical.model_dump(mode="json"),
        content_hash=policy_hash(canonical),
        created_by=user.username,
        created_at=clock(),
    )
    db.add(row)
    await db.flush()
    await audit(
        db,
        user.username,
        "POLICY_VERSION_CREATED",
        row.version,
        {"policy_hash": row.content_hash, "generation": state.generation},
    )
    return {"version": row.version, "policy_hash": row.content_hash}


async def activate(db, user, request):
    await human(db, user, "ADMIN")
    state = await lock_state(db)
    if state.generation != request.expected_generation:
        error(409)
    if request.version is not None:
        row = await db.get(PolicyVersion, request.version)
        if row is None:
            error(404)
        try:
            parsed = Policy.model_validate(row.document)
            if policy_hash(parsed) != row.content_hash or not instant(
                parsed.valid_from
            ) <= clock() < instant(parsed.valid_until):
                error(409)
        except ValueError:
            error(409)
    previous = state.active_version
    state.active_version = request.version
    state.generation += 1
    await audit(
        db,
        user.username,
        "POLICY_ACTIVATED" if request.version else "POLICY_DEACTIVATED",
        "response-security",
        {"previous": previous, "version": request.version, "generation": state.generation},
    )
    await db.flush()
    return {"version": state.active_version, "generation": state.generation}


async def inspect_policy(db, user, version=None):
    await human(db, user)
    state = await db.get(PolicyState, "response-security")
    chosen = version or (state.active_version if state else None)
    row = await db.get(PolicyVersion, chosen) if chosen else None
    if version and row is None:
        error(404)
    return {
        "active_version": state.active_version if state else None,
        "generation": state.generation if state else 0,
        "version": row.version if row else None,
        "policy_hash": row.content_hash if row else None,
        "document": row.document if row else None,
    }


async def source(db, user, request, *, allow_changed_hash=False):
    # Resolve finding first without a lock solely to find the task lock key.
    row = await db.get(Finding, request.finding_id)
    if row is None:
        error(404)
    from intriqo.services.workflow_service import lock_task_workflow
    await lock_task_workflow(db, row.task_id)
    task = await db.scalar(
        select(AgentTask)
        .where(AgentTask.task_id == row.task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    finding = await db.scalar(
        select(Finding)
        .where(Finding.finding_id == row.finding_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None or finding is None:
        error(404)
    if user.role == "AGENT":
        if finding.submitted_by != user.username or "RESPONSE" not in worker_task_types(
            user.username
        ):
            error()
    else:
        await human(db, user)
    if request.task_id != task.task_id or request.incident_id != task.incident_id:
        error()
    reports = [
        r
        for r in finding.evidence or []
        if r.get("attributes", {}).get("schema_version") == "response_report.v1"
    ]
    if len(reports) != 1:
        error(409)
    report = reports[0]["attributes"]
    actions = [
        a
        for a in report.get("actions", [])
        if a.get("action_request_id") == request.action_request_id
    ]
    if len(actions) != 1:
        error(404)
    action = actions[0]
    if digest(action) != request.action_request_hash and not allow_changed_hash:
        error(409)
    return finding, task, report, action


async def sandbox_source(db, event_id, membership):
    from intriqo.config import get_settings
    from intriqo.services.correlation_service import DETERMINISTIC_EVENT_TYPES

    settings = get_settings()
    if not settings.sandbox_execution_enabled or event_id not in membership:
        return None
    return (
        await db.execute(
            select(SecurityEvent.event_type, AuditLog.id.label("audit_id"))
            .join(AuditLog, AuditLog.resource_id == SecurityEvent.event_id)
            .where(
                SecurityEvent.event_id == event_id,
                SecurityEvent.event_type.in_(DETERMINISTIC_EVENT_TYPES),
                SecurityEvent.raw_payload["details"]["detection_source"].astext == "DETERMINISTIC",
                AuditLog.resource_type == "security_event",
                AuditLog.action == audit_service.ACTION_EVENT_INGESTED,
                AuditLog.extra["actor_role"].astext == "AGENT",
                AuditLog.extra["trusted_deterministic"].astext == "true",
                AuditLog.actor.in_(settings.trusted_event_ingestion_actors),
            )
            .order_by(AuditLog.created_at, AuditLog.id)
            .limit(1)
        )
    ).mappings().one_or_none()


async def facts_for(db, finding, task, report, action, now, state):
    # Freeze incident status/severity before recomputing the source report.
    incident = await db.scalar(
        select(Incident)
        .where(Incident.incident_id == task.incident_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    failures = []
    source_valid = True
    # Original finding submission audit proves authenticated provenance after lease clearing.
    submitted = await db.scalar(
        select(AuditLog)
        .where(
            AuditLog.action == "FINDING_SUBMITTED",
            AuditLog.resource_id == finding.finding_id,
            AuditLog.actor == finding.submitted_by,
        )
        .limit(1)
    )
    from intriqo.schemas.response_rules import REPORT_PREFIX

    if submitted is None or (submitted.extra.get("response") or {}).get(
        "report_ref"
    ) != REPORT_PREFIX + digest(report):
        source_valid = False
        failures.append("SUBMISSION_INTEGRITY_INVALID")
    execution = (finding.finding_metadata or {}).get("execution", {})
    identity = execution.get("agent", {})
    valid_identity = (
        bool(submitted)
        and finding.submitted_by is not None
        and "RESPONSE" in worker_task_types(finding.submitted_by)
        and finding.agent_name == "response_agent"
        and task.task_type == "RESPONSE"
        and task.status == "COMPLETED"
        and finding.incident_id == task.incident_id
        and finding.event_id == task.event_id
        and identity.get("agent_id") == "response_agent"
        and identity.get("agent_type") == "RESPONSE"
        and "RESPONSE" in identity.get("capability", {}).get("task_types", [])
        and "response_assess" in identity.get("capability", {}).get("evidence_tools", [])
    )
    try:
        payload = FindingCreate(
            task_id=task.task_id,
            agent_name=finding.agent_name,
            status=finding.status,
            confidence=finding.confidence,
            event_id=finding.event_id,
            incident_id=finding.incident_id,
            evidence=finding.evidence,
            finding_metadata=finding.finding_metadata,
            findings=finding.finding_list,
        )
        await validate_finding_scope(
            db, task, payload, finding.submitted_by or "unverified", evaluation_time=now
        )
        validate_action(action, now)
    except (ValueError, TypeError, KeyError, AttributeError):
        source_valid = False
        failures.append("SOURCE_REVALIDATION_FAILED")
    membership = sorted(
        (
            await db.scalars(
                select(IncidentEvent.event_id).where(IncidentEvent.incident_id == task.incident_id)
            )
        ).all()
    )
    records = {r.get("evidence_ref"): r for r in finding.evidence or [] if r.get("evidence_ref")}
    refs = set(action.get("evidence_refs", []))
    target = action.get("target", {})
    target_valid = False
    if target.get("entity") == "INCIDENT":
        target_valid = target.get(
            "identifier"
        ) == task.incident_id and "ev:v1:cp:incident:" + task.incident_id in target.get(
            "evidence_refs", []
        )
    elif target.get("entity") == "IP":
        import ipaddress

        try:
            value = str(ipaddress.ip_address(target["identifier"]))
            target_valid = value == target["identifier"] and any(
                value
                in {
                    r.get("attributes", {}).get("source_address"),
                    r.get("attributes", {}).get("destination_address"),
                }
                for ref, r in records.items()
                if ref in target.get("evidence_refs", []) and ref.startswith("ev:v1:cp:event:")
            )
        except ValueError:
            pass
    times = []
    for r in records.values():
        if r.get("evidence_ref", "").startswith("ev:v1:cp:event:"):
            try:
                times.append(instant(r["attributes"].get("timestamp")))
            except (ValueError, TypeError):
                failures.append("EVIDENCE_TIME_UNKNOWN")
    assessment = report.get("assessment", {})
    origin = None
    if action["action_type"] == SANDBOX_ACTION:
        origin = await sandbox_source(db, task.event_id, membership)
    facts = Facts(
        identity_valid=valid_identity,
        source_valid=source_valid,
        target_valid=target_valid,
        incident_open=incident is not None
        and incident.status in {"OPEN", "INVESTIGATING", "CONTAINED"},
        evidence_valid=source_valid and bool(refs) and refs <= records.keys(),
        evidence_time=min(times).isoformat() if times else None,
        evidence_count=len(refs & records.keys()),
        evidence_kinds=frozenset(records[ref]["kind"] for ref in refs & records.keys()),
        corroborated=assessment.get("investigation_support") == "DETECTION_REVIEWED"
        and assessment.get("intelligence_quality") == "CURRENT_REVIEWED_ADVERSE",
        contradictions=bool(assessment.get("contradictions")),
        policy_active=state.active_version is not None,
        capabilities=EXECUTION_CAPABILITIES if origin else frozenset(),
        validation_failures=tuple(sorted(set(failures))),
    )
    snapshot = {
        "schema_version": "policy_context.v1",
        "finding_id": finding.finding_id,
        "task_id": task.task_id,
        "incident_id": task.incident_id,
        "submitted_by": finding.submitted_by,
        "report_hash": digest(report),
        "evidence_hashes": sorted(r.get("content_hash", "") for r in records.values()),
        "membership": membership,
        "incident_status": incident.status if incident else None,
        "incident_severity": incident.severity if incident else None,
        "incident_updated_at": incident.updated_at.isoformat() if incident else None,
        "facts": {
            **asdict(facts),
            "capabilities": sorted(facts.capabilities),
            "evidence_kinds": sorted(facts.evidence_kinds),
            "validation_failures": list(facts.validation_failures),
        },
    }
    if action["action_type"] == SANDBOX_ACTION:
        snapshot["sandbox_origin"] = dict(origin) if origin else None
    return facts, snapshot


async def load(db, user, request, now, *, allow_changed_hash=False):
    finding, task, report, action = await source(
        db, user, request, allow_changed_hash=allow_changed_hash
    )
    state = await lock_state(db)
    definition, version = await policy(db, state)
    facts, snapshot = await facts_for(db, finding, task, report, action, now, state)
    return finding, task, report, action, state, definition, version, facts, snapshot


async def approval_state(db, row, action, state, phash, chash, now, creator):
    if row is None:
        return False, False
    if row.status in {"EXPIRED", "INVALIDATED"}:
        return False, False
    if row.status == "REJECTED":
        return False, True
    if row.expires_at <= now:
        row.status = "EXPIRED"
        await audit(
            db,
            "policy-engine",
            "POLICY_APPROVAL_EXPIRED",
            row.approval_id,
            {"request_hash": row.request_hash},
        )
        return False, False
    if (
        row.request_hash != digest(action)
        or row.policy_hash != phash
        or row.context_hash != chash
        or row.policy_generation != state.generation
    ):
        row.status = "INVALIDATED"
        await audit(
            db,
            "policy-engine",
            "POLICY_APPROVAL_INVALIDATED",
            row.approval_id,
            {"request_hash": row.request_hash},
        )
        return False, False
    if row.status == "REJECTED":
        return False, True
    if row.status != "APPROVED":
        return False, False
    reviewer = await db.scalar(
        select(User)
        .where(User.id == row.reviewer_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    allowed = {"ADMIN"} if row.required_role == "ADMIN" else {"ADMIN", "ANALYST"}
    valid = (
        reviewer is not None
        and reviewer.is_active
        and reviewer.role in allowed
        and reviewer.username == row.reviewer_name
        and reviewer.username not in {creator, row.requested_by}
        and reviewer.username not in worker_task_types_identity()
    )
    if not valid:
        row.status = "INVALIDATED"
        await audit(
            db,
            "policy-engine",
            "POLICY_APPROVAL_INVALIDATED",
            row.approval_id,
            {"reason": "REVIEWER_INVALID"},
        )
    return valid, False


def worker_task_types_identity():
    from intriqo.config import get_settings

    s = get_settings()
    return (
        set(s.event_ingestion_actors)
        | set(s.response_agent_actors)
        | set(s.investigation_agent_actors)
        | set(s.threat_intel_agent_actors)
        | set(s.correlation_agent_actors)
    )


async def evaluate_request(db, user, request, *, now=None):
    now = instant(now or clock())
    finding, task, report, action, state, definition, version, facts, snapshot = await load(
        db, user, request, now
    )
    phash = version.content_hash if version else "0" * 64
    chash = digest(snapshot)
    approval = await db.scalar(
        select(PolicyApproval)
        .where(
            PolicyApproval.finding_id == finding.finding_id,
            PolicyApproval.proposal_id == request.action_request_id,
            PolicyApproval.request_hash == request.action_request_hash,
            PolicyApproval.policy_hash == phash,
            PolicyApproval.context_hash == chash,
            PolicyApproval.policy_generation == state.generation,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    approved, rejected = await approval_state(
        db, approval, action, state, phash, chash, now, finding.submitted_by
    )
    facts = replace(facts, approval_valid=approved, approval_rejected=rejected)
    result = evaluate(action, definition, facts, now)
    did = str(uuid.uuid4())
    await audit(
        db,
        user.username,
        "POLICY_EVALUATION_REQUESTED",
        did,
        {
            "finding_id": finding.finding_id,
            "action_request_id": request.action_request_id,
            "request_hash": request.action_request_hash,
        },
    )
    await audit(
        db,
        user.username,
        "POLICY_VALIDATION_RESULT",
        did,
        {
            "identity_valid": facts.identity_valid,
            "source_valid": facts.source_valid,
            "target_valid": facts.target_valid,
            "evidence_valid": facts.evidence_valid,
        },
    )
    await audit(
        db,
        user.username,
        "POLICY_DECISION",
        did,
        {
            "decision": result.decision,
            "reasons": result.reasons,
            "policy_hash": phash,
            "policy_version": version.version if version else "UNAVAILABLE",
            "request_hash": request.action_request_hash,
            "action_request_id": request.action_request_id,
            "generation": state.generation,
        },
    )
    audit_id = await db.scalar(
        select(AuditLog.id).where(AuditLog.resource_id == did, AuditLog.action == "POLICY_DECISION")
    )
    expiry = min(
        instant(action["expires_at"]), instant(definition.valid_until) if definition else now
    )
    if approval:
        expiry = min(expiry, approval.expires_at)
    record = DecisionRecord(
        decision_id=did,
        finding_id=finding.finding_id,
        action_request_id=request.action_request_id,
        action_request_hash=request.action_request_hash,
        task_id=task.task_id,
        incident_id=task.incident_id,
        agent_identity=finding.submitted_by or "UNVERIFIED",
        policy_id="response-security",
        policy_version=version.version if version else "UNAVAILABLE",
        policy_hash=phash,
        policy_generation=state.generation,
        context_hash=chash,
        evaluated_at=now.isoformat(),
        valid_until=expiry.isoformat(),
        result=result,
        approval_id=approval.approval_id if approval else None,
        reviewer_reference=approval.reviewer_id if approved else None,
        audit_reference=audit_id,
    )
    # Snapshot stores only deterministic validation inputs, never generated prose or tokens.
    snapshot = {
        **snapshot,
        "approval_facts": {"approval_valid": approved, "approval_rejected": rejected},
    }
    db.add(
        PolicyDecisionRow(
            decision_id=did,
            finding_id=finding.finding_id,
            proposal_id=request.action_request_id,
            request_hash=request.action_request_hash,
            record=record.model_dump(mode="json"),
            context_snapshot=snapshot,
            created_at=now,
        )
    )
    await db.flush()
    return record.model_dump(mode="json")


async def decision(db, user, decision_id):
    row = await db.get(PolicyDecisionRow, decision_id)
    if row is None:
        error(404)
    await source(db, user, evaluation_request(row.record))
    return row


def evaluation_request(record):
    return EvaluationRequest(**{key: record[key] for key in EvaluationRequest.model_fields})


async def request_review(db, user, decision_id):
    row = await decision(db, user, decision_id)
    request = evaluation_request(row.record)
    now = clock()
    finding, task, report, action, state, definition, version, facts, snapshot = await load(
        db, user, request, now
    )
    now = clock()
    # Historical review-only proposals may be acknowledged even on DENY.
    if (
        definition is None
        or not all(
            (facts.source_valid, facts.identity_valid, facts.target_valid, facts.incident_open)
        )
        or not instant(definition.valid_from) <= now < instant(definition.valid_until)
        or instant(row.record["valid_until"]) <= now
    ):
        error(409)
    result = evaluate(action, definition, facts, now)
    if action["action_type"] == SANDBOX_ACTION and result.decision != "HUMAN_APPROVAL":
        error(409)
    phash = policy_hash(definition)
    chash = digest(snapshot)
    if (
        row.record["action_request_hash"] != digest(action)
        or row.record["policy_hash"] != phash
        or row.record["context_hash"] != chash
        or row.record["policy_generation"] != state.generation
    ):
        error(409)
    existing = await db.scalar(
        select(PolicyApproval)
        .where(
            PolicyApproval.finding_id == finding.finding_id,
            PolicyApproval.proposal_id == request.action_request_id,
            PolicyApproval.request_hash == request.action_request_hash,
            PolicyApproval.policy_hash == phash,
            PolicyApproval.context_hash == chash,
            PolicyApproval.policy_generation == state.generation,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing:
        await approval_state(db, existing, action, state, phash, chash, now, finding.submitted_by)
        await db.flush()
        return await review_view(db, existing, finding, user)
    approval = PolicyApproval(
        approval_id=str(uuid.uuid4()),
        decision_id=decision_id,
        finding_id=finding.finding_id,
        proposal_id=request.action_request_id,
        request_hash=request.action_request_hash,
        policy_hash=phash,
        context_hash=chash,
        policy_generation=state.generation,
        requested_by=user.username,
        required_role=result.reviewer_role,
        status="PENDING",
        expires_at=min(
            instant(action["expires_at"]),
            instant(definition.valid_until),
            now + timedelta(seconds=definition.approval_ttl_seconds),
        ),
        created_at=now,
    )
    db.add(approval)
    await db.flush()
    await audit(
        db,
        user.username,
        "POLICY_APPROVAL_REQUESTED",
        approval.approval_id,
        {
            "decision_id": decision_id,
            "request_hash": approval.request_hash,
            "policy_hash": phash,
            "context_hash": chash,
            "blocked_by": result.reasons,
            "execution_permitted": False,
        },
    )
    return await review_view(db, approval, finding, user)


def approval_view(row, finding, decision, user, *, display_status=None):
    status = display_status or row.status
    author = user.username in {finding.submitted_by, row.requested_by}
    return {
        "approval_id": row.approval_id,
        "finding_id": row.finding_id,
        "incident_id": finding.incident_id,
        "decision_id": row.decision_id,
        "decision_hash": digest(decision.record) if decision else None,
        "sandbox_summary": bool(decision and decision.context_snapshot.get("sandbox_origin")),
        "action_request_id": row.proposal_id,
        "action_request_hash": row.request_hash,
        "policy_hash": row.policy_hash,
        "context_hash": row.context_hash,
        "generation": row.policy_generation,
        "required_role": row.required_role,
        "status": status,
        "requested_by": row.requested_by,
        "created_at": row.created_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "reviewer_reference": row.reviewer_id,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
        "can_review": status == "PENDING" and not author and (
            user.role == "ADMIN" or (user.role == "ANALYST" and row.required_role == "ANALYST")
        ),
        "execution_permitted": False,
    }


async def review_view(db, row, finding, user):
    decision = await db.get(PolicyDecisionRow, row.decision_id) if row.decision_id else None
    return approval_view(row, finding, decision, user)


async def approval_queue(db, user, status, page, page_size):
    await human(db, user)
    state = await db.get(PolicyState, "response-security")
    generation = state.generation if state else 0
    now = clock()
    live = PolicyApproval.status.in_(("PENDING", "APPROVED"))
    effective_status = case(
        (live & (PolicyApproval.expires_at <= now), "EXPIRED"),
        (live & (PolicyApproval.policy_generation != generation), "INVALIDATED"),
        else_=PolicyApproval.status,
    )
    choices = [effective_status == status] if status else []
    if user.role != "ADMIN":
        choices.append(PolicyApproval.required_role == "ANALYST")
    total = await db.scalar(select(func.count()).select_from(PolicyApproval).where(*choices))
    rows = await db.execute(
        select(PolicyApproval, Finding, PolicyDecisionRow, effective_status, SandboxExecution.execution_id)
        .join(Finding, Finding.finding_id == PolicyApproval.finding_id)
        .outerjoin(PolicyDecisionRow, PolicyDecisionRow.decision_id == PolicyApproval.decision_id)
        .outerjoin(SandboxExecution, SandboxExecution.approval_id == PolicyApproval.approval_id)
        .where(*choices)
        .order_by(PolicyApproval.created_at.desc(), PolicyApproval.approval_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return {
        "items": [
            {
                **approval_view(row, finding, decision, user, display_status=effective),
                "execution_id": execution if user.role == "ADMIN" else None,
            }
            for row, finding, decision, effective, execution in rows
        ],
        "total": total, "page": page, "page_size": page_size, "has_next": page * page_size < total,
    }


async def review(db, user, approval_id, request=None):
    row = await db.get(PolicyApproval, approval_id)
    if row is None:
        error(404)
    finding = await db.get(Finding, row.finding_id)
    if finding is None:
        error(404)
    req = EvaluationRequest(
        finding_id=row.finding_id,
        action_request_id=row.proposal_id,
        action_request_hash=row.request_hash,
        task_id=finding.task_id,
        incident_id=finding.incident_id,
    )
    now = clock()
    finding, task, report, action, state, definition, version, facts, snapshot = await load(
        db, user, req, now, allow_changed_hash=True
    )
    row = await db.scalar(
        select(PolicyApproval)
        .where(PolicyApproval.approval_id == approval_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    phash = version.content_hash if version else "0" * 64
    chash = digest(snapshot)
    now = clock()
    await approval_state(db, row, action, state, phash, chash, now, finding.submitted_by)
    view = await review_view(db, row, finding, user)
    if request is None:
        return view
    await human(db, user, row.required_role)
    if (
        user.username in {finding.submitted_by, row.requested_by}
        or user.username in worker_task_types_identity()
    ):
        error()
    if (
        request.action_request_hash != row.request_hash
        or request.policy_hash != row.policy_hash
        or request.context_hash != row.context_hash
        or (
            (request.decision_hash is not None or action["action_type"] == SANDBOX_ACTION)
            and request.decision_hash != view["decision_hash"]
        )
    ):
        error(409)
    if row.status != "PENDING":
        return {**view, "review_recorded": False}
    if (
        not all((facts.identity_valid, facts.source_valid, facts.target_valid, facts.incident_open))
        or definition is None
    ):
        row.status = "INVALIDATED"
        await audit(
            db,
            user.username,
            "POLICY_APPROVAL_INVALIDATED",
            row.approval_id,
            {"reason": "CONTEXT_INVALID"},
        )
        return {**(await review_view(db, row, finding, user)), "review_recorded": False}
    row.status = "APPROVED" if request.choice == "APPROVE" else "REJECTED"
    row.reviewer_id = user.user_id
    row.reviewer_name = user.username
    row.reviewed_at = now
    await audit(
        db,
        user.username,
        "POLICY_APPROVAL_" + row.status,
        row.approval_id,
        {
            "request_hash": row.request_hash,
            "policy_hash": row.policy_hash,
            "context_hash": row.context_hash,
            "decision_id": row.decision_id,
            "execution_permitted": False,
        },
    )
    await db.flush()
    return {**(await review_view(db, row, finding, user)), "review_recorded": True}


async def finding_policy_history(db, user, finding_id, *, page=1, page_size=25):
    """Bounded history discovery; records are historical, never execution tokens."""
    finding = await db.get(Finding, finding_id)
    if finding is None:
        error(404)
    if user.role == "AGENT":
        if finding.submitted_by != user.username or "RESPONSE" not in worker_task_types(
            user.username
        ):
            error()
    else:
        await human(db, user)
    from sqlalchemy import func

    total = await db.scalar(
        select(func.count())
        .select_from(PolicyDecisionRow)
        .where(PolicyDecisionRow.finding_id == finding_id)
    )
    rows = (
        await db.scalars(
            select(PolicyDecisionRow)
            .where(PolicyDecisionRow.finding_id == finding_id)
            .order_by(PolicyDecisionRow.created_at.desc(), PolicyDecisionRow.decision_id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    return {
        "items": [row.record for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "has_next": page * page_size < total,
        "historical_only": True,
    }


async def evaluate_finding(db, user, finding_id):
    # Discover persisted actions on the server; never trust a browser-generated hash.
    await finding_policy_history(db, user, finding_id, page_size=1)
    finding = await db.get(Finding, finding_id)
    reports = [
        r["attributes"]
        for r in finding.evidence
        if r.get("attributes", {}).get("schema_version") == "response_report.v1"
    ]
    if len(reports) != 1:
        error(409)
    from intriqo.policy.contracts import EvaluationRequest

    results = []
    for action in reports[0]["actions"]:
        results.append(
            await evaluate_request(
                db,
                user,
                EvaluationRequest(
                    finding_id=finding_id,
                    task_id=finding.task_id,
                    incident_id=finding.incident_id,
                    action_request_id=action["action_request_id"],
                    action_request_hash=digest(action),
                ),
            )
        )
    return {"items": results, "execution_permitted": False}
