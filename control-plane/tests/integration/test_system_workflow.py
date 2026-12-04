"""All registered specialists through the API/DB, then policy and dashboard reads."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.finding import Finding
from intriqo.db.models.policy import PolicyDecisionRow
from tests.integration.test_policy import account
from tests.integration.test_response import execute, setup


@pytest.mark.parametrize("mode", ["normal", "reasoning"])
async def test_all_specialists_to_dashboard_policy_review(
    client, db, analyst_headers, agent_headers, monkeypatch, mode
):
    monkeypatch.setattr(get_settings(), "policy_evaluate_on_submission", True)
    admin = await account(db, "workflow-admin", "ADMIN")
    reviewer = await account(db, "workflow-reviewer", "ADMIN")
    now = datetime.now(timezone.utc)
    definition = {
        "version": "workflow-v1",
        "valid_from": (now - timedelta(days=1)).isoformat(),
        "valid_until": (now + timedelta(days=1)).isoformat(),
        "rules": [
            {
                "rule_id": "deny",
                "actions": [
                    "REVIEW_INCIDENT",
                    "NOTIFY_ANALYST",
                    "BLOCK_IP",
                    "PRESERVE_EVIDENCE",
                    "INCREASE_MONITORING",
                ],
                "effect": "DENY",
            }
        ],
    }
    assert (
        await client.post("/api/v1/policies/versions", headers=admin, json=definition)
    ).status_code == 201
    assert (
        await client.post(
            "/api/v1/policies/activation",
            headers=admin,
            json={"version": "workflow-v1", "expected_generation": 0},
        )
    ).status_code == 200
    event, incident, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch, True
    )
    result, replay, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, mode
    )
    assert result.status == "INCONCLUSIVE", result.error
    assert replay.metadata["idempotent_replay"]
    finding = await db.scalar(select(Finding).where(Finding.task_id == task))
    report = next(
        r["attributes"]
        for r in finding.evidence
        if r["attributes"].get("schema_version") == "response_report.v1"
    )
    rows = (
        await db.scalars(
            select(PolicyDecisionRow).where(PolicyDecisionRow.finding_id == finding.finding_id)
        )
    ).all()
    assert {r.proposal_id for r in rows} == {a["action_request_id"] for a in report["actions"]}
    assert all(r.record["result"]["decision"] == "DENY" for r in rows)
    for route in (
        f"/events/{event}",
        f"/incidents/{incident}",
        f"/agent-tasks/{task}",
        f"/findings/{finding.finding_id}",
    ):
        assert (await client.get("/api/v1" + route, headers=admin)).status_code == 200
    path = f"/api/v1/policies/findings/{finding.finding_id}/decisions"
    response = await client.get(path, headers=admin, params={"page_size": 1})
    assert response.status_code == 200, response.text
    history = response.json()
    assert history["total"] == len(report["actions"]) and history["historical_only"]
    assert len(history["items"]) == 1
    assert (await client.get(path, headers=agent_headers)).status_code == 403
    assert (await client.get(path, headers=admin, params={"page_size": 101})).status_code == 422
    response = await client.post(
        f"/api/v1/policies/findings/{finding.finding_id}/evaluate", headers=admin
    )
    assert response.status_code == 201, response.text
    assert len(response.json()["items"]) == len(report["actions"])
    # Old fixed-date fixtures intentionally remain stale: review still cannot
    # authorize them, but the valid proposal can receive an explicit disposition.
    decision = response.json()["items"][0]
    pending = await client.post(
        "/api/v1/policies/decisions/" + decision["decision_id"] + "/approval", headers=admin
    )
    assert pending.status_code == 201, pending.text
    review = pending.json()
    body = {k: review[k] for k in ("action_request_hash", "policy_hash", "context_hash")} | {
        "choice": "APPROVE"
    }
    done = await client.post(
        "/api/v1/policies/approvals/" + review["approval_id"] + "/review",
        headers=reviewer,
        json=body,
    )
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "APPROVED" and done.json()["execution_permitted"] is False
    validated = await client.post(
        "/api/v1/policies/decisions/" + decision["decision_id"] + "/validate", headers=admin
    )
    assert validated.status_code == 201 and validated.json()["result"]["decision"] == "DENY"
    audits = await client.get(
        "/api/v1/audit", headers=admin, params={"resource_id": review["approval_id"]}
    )
    assert audits.status_code == 200 and audits.json()["total"] >= 2
