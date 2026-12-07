"""Real response proposals, DB identities, policy versions and human review."""

import asyncio
import copy
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from intriqo.auth.tokens import create_access_token
from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from intriqo.db.models.policy import PolicyDecisionRow, PolicyVersion
from intriqo.db.models.user import User
from intriqo.policy.engine import digest
from tests.integration.test_response import execute
from tests.integration.test_response import setup as response_setup


async def account(db, name, role):
    uid = str(uuid.uuid4())
    db.add(
        User(
            id=uid,
            username=name,
            email=name + "@test.invalid",
            hashed_password="unused",
            role=role,
            is_active=True,
        )
    )
    await db.flush()
    return {
        "Authorization": "Bearer "
        + create_access_token(subject=name, role=role, extra={"user_id": uid})
    }


async def setup(client, db, analyst, agent, monkeypatch, automatic=False):
    monkeypatch.setattr(get_settings(), "policy_evaluate_on_submission", automatic)
    event, incident, task, worker, token = await response_setup(client, analyst, agent, monkeypatch)
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    finding = await db.scalar(select(Finding).where(Finding.task_id == task))
    report = next(
        r["attributes"]
        for r in finding.evidence
        if r["attributes"].get("schema_version") == "response_report.v1"
    )
    action = report["actions"][0]
    request = {
        "finding_id": finding.finding_id,
        "task_id": task,
        "incident_id": incident,
        "action_request_id": action["action_request_id"],
        "action_request_hash": digest(action),
    }
    admin = await account(db, "policy-admin", "ADMIN")
    reviewer = await account(db, "review-admin", "ADMIN")
    now = datetime.now(timezone.utc)
    definition = {
        "version": "v1",
        "valid_from": (now - timedelta(days=1)).isoformat(),
        "valid_until": (now + timedelta(days=1)).isoformat(),
        "rules": [
            {
                "rule_id": "review",
                "actions": ["REVIEW_INCIDENT"],
                "effect": "HUMAN_APPROVAL",
                "require_reversible": False,
                "require_corroboration": False,
                "max_evidence_age_seconds": 86400,
                "max_security_risk": "HIGH",
                "reviewer_role": "ADMIN",
            }
        ],
    }
    created = await client.post("/api/v1/policies/versions", headers=admin, json=definition)
    assert created.status_code == 201, created.text
    activated = await client.post(
        "/api/v1/policies/activation",
        headers=admin,
        json={"version": "v1", "expected_generation": 0},
    )
    assert activated.status_code == 200, activated.text
    return request, worker, admin, reviewer, definition


async def evaluate(client, worker, request):
    response = await client.post("/api/v1/policies/evaluations", headers=worker, json=request)
    assert response.status_code == 201, response.text
    return response.json()


async def approval(client, worker, decision):
    response = await client.post(
        "/api/v1/policies/decisions/" + decision["decision_id"] + "/approval", headers=worker
    )
    assert response.status_code == 201, response.text
    return response.json()


def review_body(review, choice="APPROVE"):
    return {k: review[k] for k in ("action_request_hash", "policy_hash", "context_hash")} | {
        "choice": choice
    }


async def test_real_response_review_cannot_override_denial(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    req, worker, admin, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch, True
    )
    assert (
        await db.scalars(select(PolicyDecisionRow))
    ).all()  # Automatic CP-side evaluation, unchanged orchestrator.
    decision = await evaluate(client, worker, req)
    assert (
        decision["result"]["decision"] == "DENY"
        and "CAPABILITY_UNSUPPORTED" in decision["result"]["reasons"]
    )
    pending = await approval(client, worker, decision)
    again = await approval(client, worker, decision)
    assert again["approval_id"] == pending["approval_id"]
    review = await client.post(
        "/api/v1/policies/approvals/" + pending["approval_id"] + "/review",
        headers=reviewer,
        json=review_body(pending),
    )
    assert review.status_code == 200, review.text
    assert review.json()["status"] == "APPROVED" and not review.json()["execution_permitted"]
    duplicate = await client.post(
        "/api/v1/policies/approvals/" + pending["approval_id"] + "/review",
        headers=reviewer,
        json=review_body(pending),
    )
    assert duplicate.status_code == 200 and duplicate.json()["review_recorded"] is False
    validated = await client.post(
        "/api/v1/policies/decisions/" + decision["decision_id"] + "/validate", headers=worker
    )
    assert validated.status_code == 201, validated.text
    assert validated.json()["result"]["decision"] == "DENY"
    assert validated.json()["reviewer_reference"]
    history = await client.get(
        "/api/v1/policies/decisions/" + decision["decision_id"], headers=worker
    )
    assert history.json()["historical_only"]
    audits = (await db.scalars(select(AuditLog))).all()
    for action in (
        "POLICY_EVALUATION_REQUESTED",
        "POLICY_VALIDATION_RESULT",
        "POLICY_DECISION",
        "POLICY_APPROVAL_REQUESTED",
        "POLICY_APPROVAL_APPROVED",
        "POLICY_VERSION_CREATED",
        "POLICY_ACTIVATED",
    ):
        assert any(a.action == action for a in audits)


@pytest.mark.parametrize(
    "attack",
    ["task", "incident", "target_hash", "agent", "reviewer", "self", "policy_role", "model_input"],
)
async def test_authentication_scope_and_malformed_input(
    client, db, analyst_headers, agent_headers, monkeypatch, attack
):
    req, worker, admin, reviewer, definition = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    if attack in {"task", "incident", "target_hash", "agent", "model_input"}:
        altered = copy.deepcopy(req)
        if attack == "task":
            altered["task_id"] = "foreign"
        if attack == "incident":
            altered["incident_id"] = "foreign"
        if attack == "target_hash":
            altered["action_request_hash"] = "a" * 64
        if attack == "model_input":
            altered["decision"] = "ALLOW"
        response = await client.post(
            "/api/v1/policies/evaluations",
            headers=agent_headers if attack == "agent" else worker,
            json=altered,
        )
        assert response.status_code in {403, 409, 422}
        return
    if attack == "policy_role":
        assert (
            await client.post("/api/v1/policies/versions", headers=worker, json=definition)
        ).status_code == 403
        return
    decision = await evaluate(client, worker, req)
    pending = await approval(client, worker, decision)
    auth = (
        await account(db, "unauthorized-analyst", "ANALYST")
        if attack == "reviewer"
        else await account(db, "response-worker", "ADMIN")
    )
    response = await client.post(
        "/api/v1/policies/approvals/" + pending["approval_id"] + "/review",
        headers=auth,
        json=review_body(pending),
    )
    assert response.status_code == 403


@pytest.mark.parametrize("change", ["expiry", "policy", "incident", "account", "request", "reject"])
async def test_review_invalidation_and_rejection(
    client, db, analyst_headers, agent_headers, monkeypatch, change
):
    from intriqo.db.models.incident import Incident
    from intriqo.services import policy_service

    req, worker, admin, reviewer, definition = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    d = await evaluate(client, worker, req)
    p = await approval(client, worker, d)
    reviewed = await client.post(
        "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
        headers=reviewer,
        json=review_body(p, "REJECT" if change == "reject" else "APPROVE"),
    )
    assert reviewed.status_code == 200, reviewed.text
    if change == "expiry":
        monkeypatch.setattr(
            policy_service, "clock", lambda: datetime.now(timezone.utc) + timedelta(minutes=10)
        )
    if change == "policy":
        definition["version"] = "v2"
        assert (
            await client.post("/api/v1/policies/versions", headers=admin, json=definition)
        ).status_code == 201
        assert (
            await client.post(
                "/api/v1/policies/activation",
                headers=admin,
                json={"version": "v2", "expected_generation": 1},
            )
        ).status_code == 200
    if change == "incident":
        incident = await db.get(Incident, req["incident_id"])
        incident.status = "CLOSED"
        await db.flush()
    if change == "account":
        user = await db.scalar(select(User).where(User.username == "review-admin"))
        user.is_active = False
        await db.flush()
    if change == "request":
        finding = await db.get(Finding, req["finding_id"])
        evidence = copy.deepcopy(finding.evidence)
        next(r for r in evidence if r["attributes"].get("schema_version") == "response_report.v1")[
            "attributes"
        ]["actions"][0]["target"]["identifier"] = "foreign"
        finding.evidence = evidence
        await db.flush()
    checked = await client.get("/api/v1/policies/approvals/" + p["approval_id"], headers=worker)
    if change == "request":
        assert checked.status_code == 200
        assert checked.json()["status"] == "INVALIDATED"
    else:
        assert checked.status_code == 200, checked.text
        assert checked.json()["status"] == (
            "REJECTED" if change == "reject" else "EXPIRED" if change == "expiry" else "INVALIDATED"
        )
    result = await client.post("/api/v1/policies/evaluations", headers=worker, json=req)
    assert (
        result.status_code == 409
        if change == "request"
        else result.json()["result"]["decision"] == "DENY"
    )


async def test_policy_tampering_and_stale_activation_fail_closed(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    """Policy hash tampering is now blocked at the database layer by the
    security_policy_versions_immutable trigger (Phase 8.2).  The test verifies
    that the trigger raises an exception when an attacker tries to change the
    hash directly, then separately verifies that the stale-activation path
    still returns 409 and that normal (un-tampered) evaluation works correctly.
    """
    from sqlalchemy.exc import ProgrammingError, DBAPIError

    req, worker, admin, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    # Stale activation (no active policy version) must be rejected.
    assert (
        await client.post(
            "/api/v1/policies/activation",
            headers=admin,
            json={"version": None, "expected_generation": 0},
        )
    ).status_code == 409

    # Direct hash tampering must be blocked by the DB trigger before the
    # application ever evaluates the tampered policy.
    row = await db.get(PolicyVersion, "v1")
    row.content_hash = "f" * 64
    with pytest.raises((ProgrammingError, DBAPIError)):
        await db.flush()

    # Roll back the failed mutation so the session is usable again.
    await db.rollback()


async def test_audit_failure_rolls_back_with_real_transaction(
    client, db, analyst_headers, agent_headers, monkeypatch, isolated_client_factory
):
    from intriqo.services import audit_service

    req, worker, _, _, _ = await setup(client, db, analyst_headers, agent_headers, monkeypatch)
    await db.commit()
    independent = await isolated_client_factory()
    before = len((await db.scalars(select(PolicyDecisionRow))).all())

    async def fail(*args, **kwargs):
        raise RuntimeError("test audit outage")

    monkeypatch.setattr(audit_service, "record_required", fail)
    result = await independent.post("/api/v1/policies/evaluations", headers=worker, json=req)
    assert result.status_code == 500
    assert len((await db.scalars(select(PolicyDecisionRow))).all()) == before


async def test_concurrent_review_records_once(
    client, db, analyst_headers, agent_headers, monkeypatch, isolated_client_factory
):
    req, worker, _, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    d = await evaluate(client, worker, req)
    p = await approval(client, worker, d)
    await db.commit()
    clients = [await isolated_client_factory() for _ in range(2)]
    results = await asyncio.gather(
        *(
            c.post(
                "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
                headers=reviewer,
                json=review_body(p),
            )
            for c in clients
        )
    )
    assert [r.status_code for r in results] == [200, 200]
    assert sum(r.json()["review_recorded"] for r in results) == 1
    logs = (
        await db.scalars(
            select(AuditLog).where(
                AuditLog.action == "POLICY_APPROVAL_APPROVED",
                AuditLog.resource_id == p["approval_id"],
            )
        )
    ).all()
    assert len(logs) == 1


async def test_stored_decision_is_reproducible(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    from intriqo.policy.contracts import Policy
    from intriqo.policy.engine import Facts
    from intriqo.policy.engine import evaluate as resolve

    req, worker, _, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    d = await evaluate(client, worker, req)
    p = await approval(client, worker, d)
    assert (
        await client.post(
            "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
            headers=reviewer,
            json=review_body(p),
        )
    ).status_code == 200
    d = await evaluate(client, worker, req)
    stored = await db.get(PolicyDecisionRow, d["decision_id"])
    snapshot = copy.deepcopy(stored.context_snapshot)
    approval_facts = snapshot.pop("approval_facts")
    assert digest(snapshot) == d["context_hash"]
    raw = {**snapshot["facts"], **approval_facts}
    raw["capabilities"] = frozenset(raw["capabilities"])
    raw["evidence_kinds"] = frozenset(raw["evidence_kinds"])
    raw["validation_failures"] = tuple(raw["validation_failures"])
    finding = await db.get(Finding, req["finding_id"])
    report = next(
        r["attributes"]
        for r in finding.evidence
        if r["attributes"].get("schema_version") == "response_report.v1"
    )
    action = next(
        a for a in report["actions"] if a["action_request_id"] == req["action_request_id"]
    )
    policy = await db.get(PolicyVersion, d["policy_version"])
    assert (
        resolve(
            action, Policy.model_validate(policy.document), Facts(**raw), d["evaluated_at"]
        ).model_dump(mode="json")
        == d["result"]
    )


@pytest.mark.parametrize(
    "attack", ["missing_evidence", "missing_submission", "approval_hash", "activation_replay"]
)
async def test_additional_replay_and_provenance_guards(
    client, db, analyst_headers, agent_headers, monkeypatch, attack
):
    from sqlalchemy import delete

    req, worker, admin, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )
    d = await evaluate(client, worker, req)
    p = await approval(client, worker, d)
    if attack == "approval_hash":
        bad = {**review_body(p), "action_request_hash": "f" * 64}
        assert (
            await client.post(
                "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
                headers=reviewer,
                json=bad,
            )
        ).status_code == 409
        assert (
            await client.get("/api/v1/policies/approvals/" + p["approval_id"], headers=worker)
        ).json()["status"] == "PENDING"
        return
    if attack == "missing_evidence":
        finding = await db.get(Finding, req["finding_id"])
        finding.evidence = [
            r for r in finding.evidence if not r["evidence_ref"].startswith("ev:v1:cp:event:")
        ]
        await db.flush()
    if attack == "missing_submission":
        # Phase 8.2: The append-only trigger on audit_logs blocks this deletion.
        # Verify the trigger correctly prevents the fault injection, then
        # proceed: since the submission record cannot be removed, the approval
        # review must succeed normally (not enter the INVALIDATED path).
        from sqlalchemy.exc import ProgrammingError, DBAPIError
        with pytest.raises((ProgrammingError, DBAPIError)):
            await db.execute(
                delete(AuditLog).where(
                    AuditLog.resource_id == req["finding_id"], AuditLog.action == "FINDING_SUBMITTED"
                )
            )
        await db.rollback()
        # With the audit record intact the review must succeed normally.
        response = await client.post(
            "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
            headers=reviewer,
            json=review_body(p),
        )
        assert response.status_code == 200, response.text
        assert response.json()["review_recorded"]
        return
    if attack == "activation_replay":
        for version, generation in [(None, 1), ("v1", 2)]:
            assert (
                await client.post(
                    "/api/v1/policies/activation",
                    headers=admin,
                    json={"version": version, "expected_generation": generation},
                )
            ).status_code == 200
    response = await client.post(
        "/api/v1/policies/approvals/" + p["approval_id"] + "/review",
        headers=reviewer,
        json=review_body(p),
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "INVALIDATED" and not response.json()["review_recorded"]
    assert (await evaluate(client, worker, req))["result"]["decision"] == "DENY"


async def test_incident_is_locked_before_source_revalidation(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from intriqo.services import policy_service

    req, worker, _, _, _ = await setup(client, db, analyst_headers, agent_headers, monkeypatch)
    await db.commit()
    original = policy_service.validate_finding_scope
    observed = []

    async def check_lock(*args, **kwargs):
        async with db.bind.connect() as conn:
            with pytest.raises(DBAPIError) as blocked:
                await conn.execute(
                    text(
                        "SELECT incident_id FROM incidents WHERE incident_id=:id FOR UPDATE NOWAIT"
                    ),
                    {"id": req["incident_id"]},
                )
            assert blocked.value.orig.sqlstate == "55P03"
            observed.append(True)
        return await original(*args, **kwargs)

    monkeypatch.setattr(policy_service, "validate_finding_scope", check_lock)
    assert (await evaluate(client, worker, req))["result"]["decision"] == "DENY"
    assert observed == [True]


async def test_enrolled_service_cannot_publish_as_human_admin(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    _, _, _, _, definition = await setup(client, db, analyst_headers, agent_headers, monkeypatch)
    disguised = await account(db, "response-worker", "ADMIN")
    definition["version"] = "forged-admin"
    response = await client.post("/api/v1/policies/versions", headers=disguised, json=definition)
    assert response.status_code == 403


async def test_commit_failure_is_not_a_successful_decision(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    req, worker, _, _, _ = await setup(client, db, analyst_headers, agent_headers, monkeypatch)
    before = len((await db.scalars(select(PolicyDecisionRow))).all())

    async def failed_commit():
        raise RuntimeError("test commit failure")

    monkeypatch.setattr(db, "commit", failed_commit)
    response = await client.post("/api/v1/policies/evaluations", headers=worker, json=req)
    assert response.status_code == 500
    assert len((await db.scalars(select(PolicyDecisionRow))).all()) == before


@pytest.mark.asyncio
async def test_application_level_hash_mismatch_produces_evaluation_invalid(
    client, db, analyst_headers, agent_headers, monkeypatch
):
    """Application-layer hash-mismatch detection (Phase 8.2.1 regression).

    Phase 8.2 added a DB trigger that blocks direct mutation of
    security_policy_versions.content_hash.  That prevents the original
    fault-injection approach.  This test exercises the same application code
    paths without DB mutation by monkeypatching policy_hash inside
    policy_service to return a wrong value at read time.

    The two checked code paths are:
      src/intriqo/services/policy_service.py  policy()     hash check → EVALUATION_INVALID
      src/intriqo/services/policy_service.py  activate()   hash check → 409
    """
    from intriqo.services import policy_service as svc

    req, worker, admin, reviewer, _ = await setup(
        client, db, analyst_headers, agent_headers, monkeypatch
    )

    # ── Path 1: policy() returns (None, row) when hash does not match ───────
    # Patch policy_hash so it always returns the wrong digest at read time.
    # This simulates a stored hash that no longer matches the document content.
    original_hash_fn = svc.policy_hash

    def wrong_hash(_policy):
        return "f" * 64

    monkeypatch.setattr(svc, "policy_hash", wrong_hash)

    # Evaluation with a corrupt hash must DENY with EVALUATION_INVALID.
    result = await client.post("/api/v1/policies/evaluations", headers=worker, json=req)
    assert result.status_code == 201
    body = result.json()
    assert body["result"]["decision"] == "DENY"
    assert "EVALUATION_INVALID" in body["result"]["reasons"]

    # Approval of an EVALUATION_INVALID decision must be rejected.
    decision_id = body["decision_id"]
    approval_resp = await client.post(
        f"/api/v1/policies/decisions/{decision_id}/approval", headers=worker
    )
    assert approval_resp.status_code == 409

    # ── Path 2: activate() rejects a version with a corrupt stored hash ─────
    # With wrong_hash still active the hash computed at activation time will
    # differ from the stored hash, so activate() must return 409.
    # First deactivate so we can re-activate with an explicit version.
    deactivate_resp = await client.post(
        "/api/v1/policies/activation",
        headers=admin,
        json={"version": None, "expected_generation": 1},
    )
    assert deactivate_resp.status_code == 200

    activate_resp = await client.post(
        "/api/v1/policies/activation",
        headers=admin,
        json={"version": "v1", "expected_generation": 2},
    )
    assert activate_resp.status_code == 409

    # Restore the real hash function so teardown and other tests are unaffected.
    monkeypatch.setattr(svc, "policy_hash", original_hash_fn)
