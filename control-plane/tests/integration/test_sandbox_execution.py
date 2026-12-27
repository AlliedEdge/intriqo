"""Exercise the executor through real response proposals, API and PostgreSQL."""

import asyncio
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from intriqo.config import get_settings
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.policy import SandboxExecution
from intriqo.db.models.user import User
from intriqo.policy.engine import digest
from intriqo.schemas.response_rules import SANDBOX_ACTION
from intriqo.services import audit_service, sandbox_execution
from intriqo.services import policy_service as policy
from tests.integration.test_policy import account, approval, evaluate, review_body
from tests.integration.test_response import execute as run_response

API = "/api/v1"


@pytest.fixture
def ready_proposal(client, db, agent_headers, monkeypatch):
    async def setup(*, trust=True):
        settings = get_settings()
        monkeypatch.setattr(settings, "response_agent_actors", ["review-response"])
        monkeypatch.setattr(
            settings, "trusted_event_ingestion_actors", ["agent_service"] if trust else []
        )
        monkeypatch.setattr(settings, "sandbox_execution_enabled", True)
        admin = await account(db, "sandbox-admin", "ADMIN")
        reviewer = await account(db, "sandbox-reviewer", "ADMIN")
        analyst = await account(db, "sandbox-analyst", "ANALYST")
        worker = await account(db, "review-response", "AGENT")
        now = policy.clock()
        event = await client.post(
            API + "/events",
            headers=agent_headers,
            json={
                "event_id": str(uuid.uuid4()),
                "event_type": "PORT_SCAN",
                "severity": "HIGH",
                "timestamp": now.isoformat(),
                "source_address": "192.0.2.10",
                "destination_address": "192.0.2.11",
                "details": {"targeted_ports": [80, 443]},
            },
        )
        assert event.status_code == 201, event.text
        event = event.json()
        incident = event["linked_incident_ids"][0]
        task = await client.post(
            API + "/agent-tasks",
            headers=admin,
            json={
                "task_type": "RESPONSE",
                "description": "Review fixture",
                "event_id": event["event_id"],
                "incident_id": incident,
            },
        )
        assert task.status_code == 201, task.text
        task = task.json()["task_id"]
        claim = await client.post(f"{API}/agent-tasks/{task}/claim", headers=worker)
        assert claim.status_code == 200, claim.text
        result, _, _ = await asyncio.to_thread(
            run_response,
            client,
            worker,
            asyncio.get_running_loop(),
            task,
            claim.json()["claim_token"],
        )
        assert result.status == "INCONCLUSIVE", result.error
        report = next(
            item["attributes"]
            for item in result.evidence
            if item["attributes"].get("schema_version") == "response_report.v1"
        )
        action = next(a for a in report["actions"] if a["action_type"] == SANDBOX_ACTION)
        findings = await client.get(API + "/findings", headers=admin)
        assert findings.status_code == 200, findings.text
        finding = next(r for r in findings.json()["items"] if r["task_id"] == task)
        request = {
            "finding_id": finding["finding_id"],
            "action_request_id": action["action_request_id"],
            "task_id": task,
            "incident_id": incident,
            "action_request_hash": digest(action),
        }
        definition = {
            "version": "sandbox",
            "valid_from": (now - timedelta(minutes=1)).isoformat(),
            "valid_until": (now + timedelta(hours=1)).isoformat(),
            "rules": [
                {
                    "rule_id": "summary",
                    "actions": [SANDBOX_ACTION],
                    "effect": "HUMAN_APPROVAL",
                    "require_reversible": False,
                    "require_corroboration": False,
                    "reviewer_role": "ADMIN",
                }
            ],
        }
        created = await client.post(API + "/policies/versions", headers=admin, json=definition)
        assert created.status_code == 201, created.text
        active = await client.post(
            API + "/policies/activation",
            headers=admin,
            json={"version": "sandbox", "expected_generation": 0},
        )
        assert active.status_code == 200, active.text
        decision = await evaluate(client, worker, request)
        return admin, reviewer, analyst, worker, decision

    return setup


def execution_body(decision, review=None):
    return {
        "decision_hash": digest(decision),
        "action_request_hash": decision["action_request_hash"],
        "policy_hash": decision["policy_hash"],
        "context_hash": decision["context_hash"],
        "approval_id": review["approval_id"] if review else None,
        "parameters": {"incident_id": decision["incident_id"], "profile": "redacted_summary.v1"},
    }


def execution_route(decision):
    return f"{API}/sandbox/decisions/{decision['decision_id']}/execute"


async def approve(client, auth, review, choice="APPROVE"):
    return await client.post(
        f"{API}/policies/approvals/{review['approval_id']}/review",
        headers=auth,
        json={**review_body(review, choice), "decision_hash": review["decision_hash"]},
    )


async def test_live_queue_approval_and_concurrent_idempotency(
    client, db, ready_proposal, isolated_client_factory
):
    admin, reviewer, analyst, worker, decision = await ready_proposal()
    assert decision["result"]["decision"] == "HUMAN_APPROVAL", decision
    route = execution_route(decision)
    assert (
        await client.post(route, headers=admin, json=execution_body(decision))
    ).status_code == 409
    pending = await approval(client, admin, decision)
    assert pending["decision_hash"] == digest(decision)
    assert pending["incident_id"] == decision["incident_id"]
    assert (await approve(client, admin, pending)).status_code == 403
    assert (await approve(client, analyst, pending)).status_code == 403
    queue = API + "/policies/approvals"
    assert (await client.get(queue)).status_code == 401
    assert (await client.get(queue, headers=worker)).status_code == 403
    assert (await client.get(queue, headers=analyst)).json()["total"] == 0
    (item,) = (await client.get(queue, headers=reviewer)).json()["items"]
    assert item["can_review"] and item["decision_id"] == decision["decision_id"]
    bad_review = {**pending, "decision_hash": "a" * 64}
    assert (await approve(client, reviewer, bad_review)).status_code == 409
    result = await approve(client, reviewer, pending)
    assert result.status_code == 200 and result.json()["status"] == "APPROVED", result.text
    assert (await client.get(queue, headers=reviewer)).json()["total"] == 0
    assert (await client.get(queue + "?state=APPROVED", headers=reviewer)).json()["total"] == 1

    body = execution_body(decision, pending)
    modified = {**body, "parameters": {**body["parameters"], "incident_id": "other-incident"}}
    assert (await client.post(route, headers=admin, json=modified)).status_code == 409
    bad_type = {**body, "parameters": {**body["parameters"], "path": "/tmp/other"}}
    assert (await client.post(route, headers=admin, json=bad_type)).status_code == 422
    for auth in (worker, analyst):
        assert (await client.post(route, headers=auth, json=body)).status_code == 403
    assert (await client.post(route, json=body)).status_code == 401

    peer_one = await isolated_client_factory()
    peer_two = await isolated_client_factory()
    results = await asyncio.gather(
        peer_one.post(route, headers=admin, json=body),
        peer_two.post(route, headers=reviewer, json=body),
    )
    assert [r.status_code for r in results] == [200, 200], [r.text for r in results]
    receipts = [r.json() for r in results]
    assert sorted(r["replayed"] for r in receipts) == [False, True]
    assert len({r["execution_id"] for r in receipts}) == 1
    receipt = receipts[0]
    assert receipt["status"] == "SUCCEEDED" and receipt["revalidated_decision"] == "ALLOW"
    assert receipt["summary"] == {
        "schema_version": "redacted_summary.v1",
        "incident_id": decision["incident_id"],
        "detector": "PORT_SCAN",
        "incident_status": "OPEN",
        "incident_severity": "HIGH",
    }
    previous = await client.get(
        f"{API}/sandbox/executions/{receipt['execution_id']}", headers=admin
    )
    assert (
        previous.status_code == 200 and previous.json()["execution_id"] == receipt["execution_id"]
    )
    (approved_item,) = (await client.get(queue + "?state=APPROVED", headers=reviewer)).json()[
        "items"
    ]
    assert approved_item["execution_id"] == receipt["execution_id"]
    assert await db.scalar(select(func.count()).select_from(SandboxExecution)) == 1
    audits = await db.scalars(
        select(AuditLog).where(
            AuditLog.resource_id == receipt["execution_id"],
            AuditLog.action == "SANDBOX_EXECUTION_SUCCEEDED",
        )
    )
    assert audits.one().extra["decision_hash"] == body["decision_hash"]
    validated = await client.post(
        f"{API}/policies/decisions/{decision['decision_id']}/validate", headers=admin
    )
    assert validated.status_code == 201 and validated.json()["result"]["decision"] == "ALLOW"
    again = validated.json()
    alternate = await client.post(
        execution_route(again), headers=admin, json=execution_body(again, pending)
    )
    assert alternate.status_code == 409, alternate.text


@pytest.mark.parametrize("change", ["expiry", "context", "generation", "reviewer", "reject"])
async def test_stale_or_rejected_review_blocks_execution(
    client, db, ready_proposal, monkeypatch, change
):
    admin, reviewer, _, _, decision = await ready_proposal()
    pending = await approval(client, admin, decision)
    result = await approve(client, reviewer, pending, "REJECT" if change == "reject" else "APPROVE")
    assert result.status_code == 200, result.text
    if change == "expiry":
        later = policy.instant(pending["expires_at"]) + timedelta(seconds=1)
        monkeypatch.setattr(policy, "clock", lambda: later)
        expired = await client.get(API + "/policies/approvals?state=EXPIRED", headers=admin)
        assert expired.json()["total"] == 1
    elif change == "context":
        changed = await client.patch(
            f"{API}/incidents/{decision['incident_id']}",
            headers=admin,
            json={"severity": "CRITICAL"},
        )
        assert changed.status_code == 200, changed.text
    elif change == "generation":
        changed = await client.post(
            API + "/policies/activation",
            headers=admin,
            json={"version": "sandbox", "expected_generation": 1},
        )
        assert changed.status_code == 200, changed.text
    elif change == "reviewer":
        account_row = await db.scalar(select(User).where(User.username == "sandbox-reviewer"))
        account_row.is_active = False
        await db.commit()
    else:
        rejected = await client.get(API + "/policies/approvals?state=REJECTED", headers=admin)
        assert rejected.json()["total"] == 1
    response = await client.post(
        execution_route(decision), headers=admin, json=execution_body(decision, pending)
    )
    assert response.status_code == 409, response.text
    assert await db.scalar(select(func.count()).select_from(SandboxExecution)) == 0


async def test_untrusted_detector_cannot_grant_sandbox_capability(client, db, ready_proposal):
    admin, _, _, _, decision = await ready_proposal(trust=False)
    assert decision["result"]["decision"] == "DENY"
    assert "CAPABILITY_UNSUPPORTED" in decision["result"]["reasons"]
    response = await client.post(
        execution_route(decision), headers=admin, json=execution_body(decision)
    )
    assert response.status_code == 403, response.text
    assert await db.scalar(select(func.count()).select_from(SandboxExecution)) == 0
    # Later enrollment cannot retroactively establish trusted provenance.
    get_settings().trusted_event_ingestion_actors.append("agent_service")
    reevaluated = await client.post(
        f"{API}/policies/decisions/{decision['decision_id']}/validate", headers=admin
    )
    assert reevaluated.status_code == 201
    assert reevaluated.json()["result"]["decision"] == "DENY"


async def test_handler_failure_records_one_failed_attempt(client, db, ready_proposal, monkeypatch):
    admin, reviewer, _, _, decision = await ready_proposal()
    pending = await approval(client, admin, decision)
    assert (await approve(client, reviewer, pending)).status_code == 200

    def fail(*args):
        raise RuntimeError("Simulated failure")

    monkeypatch.setitem(sandbox_execution.HANDLERS, SANDBOX_ACTION, fail)
    req = execution_body(decision, pending)
    first = await client.post(execution_route(decision), headers=admin, json=req)
    assert first.status_code == 200, first.text
    item = first.json()
    assert item["status"] == "FAILED" and item["summary"] is None
    stored = await db.get(SandboxExecution, item["execution_id"])
    assert stored.record["summary"] is None
    second = await client.post(execution_route(decision), headers=admin, json=req)
    assert second.json()["replayed"] and second.json()["execution_id"] == item["execution_id"]
    entry = await db.scalar(
        select(AuditLog).where(
            AuditLog.resource_id == item["execution_id"],
            AuditLog.action == "SANDBOX_EXECUTION_FAILED",
        )
    )
    assert entry.outcome == "FAILURE"


async def test_audit_failure_rolls_back_report_and_receipt(client, db, ready_proposal, monkeypatch):
    admin, reviewer, _, _, decision = await ready_proposal()
    pending = await approval(client, admin, decision)
    assert (await approve(client, reviewer, pending)).status_code == 200
    original = audit_service.record_required

    async def fail_once(db, **entry):
        if entry["resource_type"] == "sandbox_execution":
            raise RuntimeError("Simulated mandatory audit storage failure")
        await original(db, **entry)

    monkeypatch.setattr(audit_service, "record_required", fail_once)
    body = execution_body(decision, pending)
    failed = await client.post(execution_route(decision), headers=admin, json=body)
    assert failed.status_code == 500, failed.text
    assert await db.scalar(select(func.count()).select_from(SandboxExecution)) == 0
    monkeypatch.setattr(audit_service, "record_required", original)
    succeeded = await client.post(execution_route(decision), headers=admin, json=body)
    assert succeeded.status_code == 200 and succeeded.json()["status"] == "SUCCEEDED"


async def test_locked_proposal_times_out_without_output(
    client, db, ready_proposal, isolated_client_factory
):
    admin, reviewer, _, _, decision = await ready_proposal()
    pending = await approval(client, admin, decision)
    assert (await approve(client, reviewer, pending)).status_code == 200
    await db.scalar(
        select(AgentTask.task_id).where(AgentTask.task_id == decision["task_id"]).with_for_update()
    )
    peer = await isolated_client_factory()
    body = execution_body(decision, pending)
    refused = await asyncio.wait_for(
        peer.post(execution_route(decision), headers=admin, json=body), timeout=8
    )
    assert refused.status_code == 503, refused.text
    assert await db.scalar(select(func.count()).select_from(SandboxExecution)) == 0
    await db.rollback()
    succeeded = await peer.post(execution_route(decision), headers=admin, json=body)
    assert succeeded.status_code == 200 and succeeded.json()["status"] == "SUCCEEDED"
