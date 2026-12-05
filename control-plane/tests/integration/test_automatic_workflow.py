"""Automatic progression over real API/PostgreSQL and actual specialist code."""

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.finding import Finding
from intriqo.db.models.policy import PolicyDecisionRow
from intriqo.db.models.workflow import Workflow
from intriqo.services import workflow_service as ws
from tests.integration.test_packet_lifecycle import packets, worker_run
from tests.integration.test_security_hardening import headers


@pytest.fixture
def automatic(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "auto_specialist_workflow", True)
    for kind, subject in zip(
        ("investigation", "threat_intel", "correlation", "response"),
        ("auto-inv", "auto-ti", "auto-cor", "auto-res"),
    ):
        monkeypatch.setattr(settings, kind + "_agent_actors", [subject])
    return dict(zip(ws.KINDS, map(headers, ("auto-inv", "auto-ti", "auto-cor", "auto-res"))))


async def ingest(client, body=None):
    body = body or {
        "event_id": str(uuid.uuid4()),
        "event_type": "PORT_SCAN",
        "severity": "HIGH",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_address": "192.0.2.1",
        "destination_address": "192.0.2.2",
        "details": {"targeted_ports": [80, 443]},
    }
    response = await client.post("/api/v1/events", headers=headers("ids-engine-local"), json=body)
    assert response.status_code == 201, response.text
    return response.json(), body


async def run_stage(client, db, automatic, kind):
    task = await db.scalar(
        select(AgentTask).where(
            AgentTask.task_type == kind,
            AgentTask.workflow_id.is_not(None),
            AgentTask.status == "PENDING",
        )
    )
    assert task, kind
    auth = automatic[kind]
    claim = await client.post("/api/v1/agent-tasks/" + task.task_id + "/claim", headers=auth)
    assert claim.status_code == 200, claim.text
    result = await asyncio.to_thread(
        worker_run,
        client,
        auth,
        asyncio.get_running_loop(),
        task.task_id,
        claim.json()["claim_token"],
    )
    assert result.status in {"SUCCESS", "INCONCLUSIVE"}, (kind, result.error)
    return task.task_id


async def test_real_agents_automatic_chain(client, db, automatic, tmp_path, monkeypatch):
    # Even disabling the legacy manual hook cannot bypass automatic policy evaluation.
    monkeypatch.setattr(get_settings(), "policy_evaluate_on_submission", False)
    events = packets(tmp_path, "scan")
    # helper returns event list plus timings in current packet suite
    if isinstance(events, tuple):
        events = events[0]
    event, body = await ingest(client, events[0])
    assert (
        await client.post("/api/v1/events", headers=headers("ids-engine-local"), json=body)
    ).status_code == 409
    ids = []
    for kind in ws.KINDS:
        ids.append(await run_stage(client, db, automatic, kind))
    workflow = await db.scalar(select(Workflow))
    assert workflow.status == "PARTIAL"
    stages = await ws.stages(db, workflow.workflow_id)
    assert [s.task_id for s in stages] == ids
    assert [s.status for s in stages] == ["SUCCESS", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE"]
    assert [len(s.prerequisites) for s in stages] == [0, 1, 2, 3]
    assert all(s.attempts == 1 for s in stages)
    decisions = list((await db.scalars(select(PolicyDecisionRow))).all())
    assert decisions and all(d.record["result"]["decision"] == "DENY" for d in decisions)
    for _ in range(3):
        await ws.reconcile(db, workflow.workflow_id)
    assert len(list((await db.scalars(select(AgentTask))).all())) == 4


@pytest.mark.parametrize(
    "mode", ["off", "unavailable", "cancel", "closure", "lease", "exhaustion", "permanent", "retry"]
)
async def test_recovery_and_admission(client, db, automatic, analyst_headers, monkeypatch, mode):
    if mode == "off":
        monkeypatch.setattr(get_settings(), "auto_specialist_workflow", False)
    await ingest(client)
    workflow = await db.scalar(select(Workflow))
    if mode == "off":
        assert workflow is None
        assert await db.scalar(select(AgentTask.task_id))
        return
    if mode == "unavailable":
        for _ in range(3):
            await ws.reconcile(db, workflow.workflow_id)
        stage = (await ws.stages(db, workflow.workflow_id))[0]
        assert stage.status == "READY" and stage.attempts == 0
        monkeypatch.setattr(get_settings(), "auto_specialist_workflow", False)
        await run_stage(client, db, automatic, "INVESTIGATION")
        assert (await ws.stages(db, workflow.workflow_id))[1].status == "READY"
        return
    task = await db.scalar(select(AgentTask))
    auth = automatic["INVESTIGATION"]
    claim = await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
    assert claim.status_code == 200, claim.text
    token = claim.json()["claim_token"]
    if mode == "cancel":
        r = await client.post(
            f"/api/v1/workflows/{workflow.workflow_id}/cancel", headers=analyst_headers
        )
        assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    elif mode == "closure":
        r = await client.patch(
            f"/api/v1/incidents/{workflow.incident_id}",
            headers=analyst_headers,
            json={"status": "FALSE_POSITIVE"},
        )
        assert r.status_code == 200, r.text
        assert workflow.status == "CANCELLED"
    elif mode in {"lease", "exhaustion"}:
        stage = (await ws.stages(db, workflow.workflow_id))[0]
        if mode == "exhaustion":
            stage.attempts = workflow.max_attempts
        task.claim_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.flush()
        await ws.reconcile(db, workflow.workflow_id)
        if mode == "lease":
            stale = await client.post(
                f"/api/v1/agent-tasks/{task.task_id}/claim",
                headers={**auth, "X-Claim-Token": token},
            )
            assert stale.status_code == 409
            fresh = await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
            assert fresh.status_code == 200 and fresh.json()["claim_token"] != token
            assert stage.attempts == 2
        else:
            assert workflow.status == "FAILED"
    else:
        r = await client.post(
            "/api/v1/findings",
            headers={**auth, "X-Claim-Token": token},
            json={
                "task_id": task.task_id,
                "agent_name": "investigation_agent",
                "status": "FAILED",
                "confidence": 0,
                "error": {
                    "message": "CONTROL_PLANE_FAILURE" if mode == "retry" else "INVALID_RESULT"
                },
            },
        )
        assert r.status_code == 201, r.text
        if mode == "retry":
            assert (await ws.stages(db, workflow.workflow_id))[0].status == "RETRYABLE_FAILURE"
            await ws.reconcile(db, workflow.workflow_id)
            assert (await ws.stages(db, workflow.workflow_id))[0].task_id != task.task_id
            assert len(list((await db.scalars(select(Finding))).all())) == 1
        else:
            assert workflow.status == "FAILED"
    if mode in {"cancel", "closure", "exhaustion"}:
        r = await client.post(
            "/api/v1/findings",
            headers={**auth, "X-Claim-Token": token},
            json={
                "task_id": task.task_id,
                "agent_name": "investigation_agent",
                "status": "FAILED",
                "confidence": 0,
            },
        )
        assert r.status_code == 409


async def test_scope_and_forgery(client, db, automatic, analyst_headers):
    event, body = await ingest(client)
    workflow = await db.scalar(select(Workflow))
    body["event_id"] = str(uuid.uuid4())
    late, _ = await ingest(client, body)
    assert len(list((await db.scalars(select(Workflow))).all())) == 1
    task = await db.scalar(select(AgentTask).where(AgentTask.workflow_id == workflow.workflow_id))
    for kind in ("THREAT_INTEL", "CORRELATION", "RESPONSE"):
        assert (
            await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=automatic[kind])
        ).status_code == 409
    auth = automatic["INVESTIGATION"]
    claim = await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
    assert claim.status_code == 200
    assert (await client.get("/api/v1/events/" + body["event_id"], headers=auth)).status_code == 403
    incident = (await client.get("/api/v1/incidents/" + workflow.incident_id, headers=auth)).json()
    assert incident["linked_event_ids"] == [workflow.event_id]
    assert (await client.get("/api/v1/workflows", headers=auth)).status_code == 403
    assert (
        await client.post(f"/api/v1/workflows/{workflow.workflow_id}/cancel", headers=auth)
    ).status_code == 403
    assert (
        await client.patch(
            f"/api/v1/agent-tasks/{task.task_id}?override=true",
            headers=analyst_headers,
            json={"status": "COMPLETED"},
        )
    ).status_code == 409
    for ctx in ({"workflow": {"workflow_id": workflow.workflow_id}},):
        assert (
            await client.post(
                "/api/v1/agent-tasks",
                headers=analyst_headers,
                json={"task_type": "RESPONSE", "description": "forged", "context": ctx},
            )
        ).status_code == 422


async def test_concurrent_ingestion_claim_completion_and_schedulers(
    client, db, automatic, isolated_client_factory, monkeypatch
):
    # Independent sessions/connections, not concurrent use of a single AsyncSession.
    _, body = await ingest(client)
    workflow = await db.scalar(select(Workflow))
    await db.commit()
    clients = [await isolated_client_factory() for _ in range(3)]
    duplicate = await asyncio.gather(
        *(c.post("/api/v1/events", headers=headers("ids-engine-local"), json=body) for c in clients)
    )
    assert all(r.status_code == 409 for r in duplicate)
    task = await db.scalar(select(AgentTask))
    auth = automatic["INVESTIGATION"]
    claims = await asyncio.gather(
        *(c.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth) for c in clients)
    )
    assert sorted(r.status_code for r in claims) == [200, 409, 409]
    token = next(r.json()["claim_token"] for r in claims if r.status_code == 200)
    # Capture the actual producer POST before persistence, then race three
    # independently authenticated completions of that exact result.
    import json

    import httpx

    captured = []
    request = clients[0].request

    async def intercept(method, url, **kwargs):
        if method == "POST" and str(url).endswith("/findings"):
            captured.append(json.loads(kwargs["content"]))
            return httpx.Response(503)
        return await request(method, url, **kwargs)

    monkeypatch.setattr(clients[0], "request", intercept)
    await asyncio.to_thread(
        worker_run, clients[0], auth, asyncio.get_running_loop(), task.task_id, token
    )
    monkeypatch.setattr(clients[0], "request", request)
    assert captured
    replies = await asyncio.gather(
        *(
            c.post("/api/v1/findings", headers={**auth, "X-Claim-Token": token}, json=captured[0])
            for c in clients
        )
    )
    assert all(r.status_code == 201 for r in replies), [r.text for r in replies]
    assert len({r.json()["finding_id"] for r in replies}) == 1
    from sqlalchemy.ext.asyncio import async_sessionmaker

    factory = async_sessionmaker(db.bind, expire_on_commit=False)
    await db.commit()

    async def reconcile():
        async with factory() as session:
            async with session.begin():
                await ws.reconcile(session, workflow.workflow_id)

    await asyncio.gather(*(reconcile() for _ in range(5)))
    assert len(list((await db.scalars(select(AgentTask))).all())) == 2
    assert len(list((await db.scalars(select(Finding))).all())) == 1


async def test_completion_rollback_and_reconciliation(client, db, automatic, monkeypatch):
    await ingest(client)
    task = await db.scalar(select(AgentTask))
    auth = automatic["INVESTIGATION"]
    claim = await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
    token = claim.json()["claim_token"]
    await db.commit()
    from intriqo.services import audit_service

    original = audit_service.record_required

    async def unavailable(*args, **kwargs):
        if kwargs.get("action") == "WORKFLOW_STAGE_TRANSITION":
            raise RuntimeError("simulated database/audit interruption")
        return await original(*args, **kwargs)

    monkeypatch.setattr(audit_service, "record_required", unavailable)
    body = {
        "task_id": task.task_id,
        "agent_name": "investigation_agent",
        "status": "FAILED",
        "confidence": 0,
        "error": {"message": "CONTROL_PLANE_FAILURE"},
    }
    response = await client.post(
        "/api/v1/findings", headers={**auth, "X-Claim-Token": token}, json=body
    )
    assert response.status_code == 500
    # Shared fixture does not run get_db rollback; simulate request dependency here.
    await db.rollback()
    monkeypatch.setattr(audit_service, "record_required", original)
    assert await db.scalar(select(Finding)) is None
    response = await client.post(
        "/api/v1/findings", headers={**auth, "X-Claim-Token": token}, json=body
    )
    assert response.status_code == 201, response.text


async def test_invalid_prerequisite_and_retry_exhaustion(client, db, automatic):
    await ingest(client)
    workflow = await db.scalar(select(Workflow))
    for attempt in range(workflow.max_attempts):
        stage = (await ws.stages(db, workflow.workflow_id))[0]
        task_id = stage.task_id
        auth = automatic["INVESTIGATION"]
        claim = await client.post(f"/api/v1/agent-tasks/{task_id}/claim", headers=auth)
        assert claim.status_code == 200
        r = await client.post(
            "/api/v1/findings",
            headers={**auth, "X-Claim-Token": claim.json()["claim_token"]},
            json={
                "task_id": task_id,
                "agent_name": "investigation_agent",
                "status": "FAILED",
                "confidence": 0,
                "error": {"message": "CONTROL_PLANE_FAILURE"},
            },
        )
        assert r.status_code == 201
        await ws.reconcile(db, workflow.workflow_id)
    assert workflow.status == "FAILED"
    assert len(list((await db.scalars(select(AgentTask))).all())) == workflow.max_attempts
    assert len(list((await db.scalars(select(Finding))).all())) == workflow.max_attempts


@pytest.mark.parametrize("corruption", ["prerequisite", "manifest", "stage_type"])
async def test_corrupt_persisted_state_blocks_claim(client, db, automatic, corruption):
    await ingest(client)
    await run_stage(client, db, automatic, "INVESTIGATION")
    workflow = await db.scalar(select(Workflow))
    stage = (await ws.stages(db, workflow.workflow_id))[1]
    task = await db.get(AgentTask, stage.task_id)
    if corruption == "prerequisite":
        stage.prerequisites = [str(uuid.uuid4())]
    elif corruption == "manifest":
        task.context = {**task.context, "workflow": {"workflow_id": workflow.workflow_id}}
    else:
        stage.task_type = "INVALID"
    await db.flush()
    await ws.reconcile(db, workflow.workflow_id)
    assert workflow.status == "BLOCKED"
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{task.task_id}/claim", headers=automatic["THREAT_INTEL"]
        )
    ).status_code == 409


async def test_distinct_identity_and_cross_specialist_submission(
    client, db, automatic, monkeypatch
):
    await ingest(client)
    task = await db.scalar(select(AgentTask))
    auth = automatic["INVESTIGATION"]
    monkeypatch.setattr(get_settings(), "threat_intel_agent_actors", ["auto-inv", "auto-ti"])
    assert (
        await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
    ).status_code == 409
    monkeypatch.setattr(get_settings(), "threat_intel_agent_actors", ["auto-ti"])
    claim = await client.post(f"/api/v1/agent-tasks/{task.task_id}/claim", headers=auth)
    assert claim.status_code == 200
    response = await client.post(
        "/api/v1/findings",
        headers={**automatic["THREAT_INTEL"], "X-Claim-Token": claim.json()["claim_token"]},
        json={
            "task_id": task.task_id,
            "agent_name": "investigation_agent",
            "status": "FAILED",
            "confidence": 0,
        },
    )
    assert response.status_code == 409
    assert await db.scalar(select(Finding)) is None


async def test_required_investigation_projection_cannot_be_omitted(client, db, automatic):
    import copy
    from intriqo.schemas.findings import FindingCreate
    from intriqo.services.finding_integrity import FindingIntegrityError, validate_finding_scope

    await ingest(client)
    await run_stage(client, db, automatic, "INVESTIGATION")
    task_id = await run_stage(client, db, automatic, "THREAT_INTEL")
    task = await db.get(AgentTask, task_id)
    finding = await db.scalar(select(Finding).where(Finding.task_id == task_id))
    metadata = copy.deepcopy(finding.finding_metadata)
    metadata.pop("grounding", None)
    evidence = [
        r
        for r in finding.evidence
        if not r["evidence_ref"].startswith("ev:v1:tool:correlation-finding:")
    ]
    payload = FindingCreate(
        task_id=task_id,
        agent_name=finding.agent_name,
        status=finding.status,
        confidence=finding.confidence,
        evidence=evidence,
        finding_metadata=metadata,
    )
    with pytest.raises(FindingIntegrityError, match="complete persisted prerequisite"):
        await validate_finding_scope(db, task, payload, "auto-ti")
