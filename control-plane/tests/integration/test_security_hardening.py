"""Real PostgreSQL/HTTP authorization and cross-runtime contract regressions."""
from __future__ import annotations

import asyncio
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from intriqo.auth.tokens import create_access_token
from intriqo.db.models.agent_task import AgentTask
from intriqo.db.models.finding import Finding

# Tests load the real producer contract; the service never imports agent code.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/src"))
from intriqo_agents.investigation.evidence import (
    normalize_persisted_event,
    normalize_persisted_incident,
)
from intriqo_agents.state.evidence import EvidenceRecord, GroundingAssessment


def headers(subject):
    return {"Authorization": "Bearer " + create_access_token(subject, "AGENT")}


async def chain(client, analyst_headers, worker_headers, *, offset="1"):
    event = {"event_id": str(uuid.uuid4()), "event_type": "PORT_SCAN", "severity": "HIGH",
             "timestamp": "2026-12-03T00:00:00Z", "source_address": f"10.0.{offset}.1",
             "destination_address": f"10.0.{offset}.2", "details": {"targeted_ports": [80, 443]}}
    result = await client.post("/api/v1/events", headers=analyst_headers, json=event)
    assert result.status_code == 201, result.text
    incident_id = result.json()["linked_incident_ids"][0]
    task = await client.post("/api/v1/agent-tasks", headers=analyst_headers, json={
        "task_type": "INVESTIGATION", "description": "Investigate", "event_id": event["event_id"],
        "incident_id": incident_id})
    assert task.status_code == 201, task.text
    task_id = task.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{task_id}/claim", headers=worker_headers)
    assert claim.status_code == 200, claim.text
    return event["event_id"], incident_id, task_id, {**worker_headers, "X-Claim-Token": claim.json()["claim_token"]}


def payload(task_id, evidence=()):
    return {"task_id": task_id, "agent_name": "investigator", "status": "SUCCESS",
            "confidence": 0.9, "evidence": list(evidence)}


@pytest.mark.parametrize("field", ["event_id", "incident_id", "severity", "source", "evidence_event", "evidence_incident", "evidence_task", "evidence_ref"])
async def test_cross_scope_submission_rejected(client, analyst_headers, agent_headers, db, field):
    event_a, incident_a, task_a, lease = await chain(client, analyst_headers, agent_headers)
    event_b, incident_b, task_b, _ = await chain(client, analyst_headers, agent_headers, offset="2")
    body = payload(task_a)
    if field in {"event_id", "incident_id", "severity", "source"}:
        body[field] = {"event_id": event_b, "incident_id": incident_b,
                       "severity": "CRITICAL", "source": "ML"}[field]
    elif field == "evidence_ref":
        body["evidence"] = [normalize_persisted_event({"event_id": event_b}).to_dict()]
    else:
        key = {"evidence_event": "event_id", "evidence_incident": "incident_id", "evidence_task": "task_id"}[field]
        body["evidence"] = [{key: {"event_id": event_b, "incident_id": incident_b, "task_id": task_b}[key]}]
    response = await client.post("/api/v1/findings", headers=lease, json=body)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "FINDING_INTEGRITY_ERROR"
    assert (await db.scalars(select(Finding))).all() == []
    assert (await db.get(AgentTask, task_a)).status == "IN_PROGRESS"


@pytest.mark.parametrize("kind", ["EVENT", "RELATED_EVENT", "INCIDENT", "TOOL_RESULT", "OBSERVATION"])
async def test_every_evidence_type_persists_and_reparses(client, analyst_headers, agent_headers, kind):
    event, incident, task, lease = await chain(client, analyst_headers, agent_headers)
    if kind in {"EVENT", "RELATED_EVENT"}:
        record = EvidenceRecord(f"ev:v1:cp:event:{event}", kind, "CONTROL_PLANE", {"event_id": event})
    elif kind == "INCIDENT":
        record = normalize_persisted_incident({"incident_id": incident})
    elif kind == "TOOL_RESULT":
        record = EvidenceRecord("ev:v1:tool:review:" + "a" * 64, kind, "DETERMINISTIC_TOOL", {"request": {}, "result": {"ok": True}})
    else:
        record = EvidenceRecord("ev:v1:test:fixture:observation", kind, "TEST_FIXTURE", {"unicode": "測定", "v": 1.0})
    body = payload(task, [record.to_dict()])
    body["finding_metadata"] = {"grounding": GroundingAssessment(
        evidence_refs=(record.evidence_ref,), deduplicated_evidence_count=1).to_dict()}
    submitted = await client.post("/api/v1/findings", headers=lease, json=body)
    assert submitted.status_code == 201, submitted.text
    fetched = await client.get(f"/api/v1/findings/{submitted.json()['finding_id']}", headers=agent_headers)
    assert fetched.status_code == 200
    assert EvidenceRecord.from_dict(fetched.json()["evidence"][0]) == record
    assert GroundingAssessment.from_dict(fetched.json()["finding_metadata"]["grounding"]).evidence_refs == (record.evidence_ref,)
    assert fetched.json()["evidence_annotations"] == []


@pytest.mark.parametrize("mutation", ["bad_hash", "unknown_field", "collision", "foreign_grounding", "unknown_version"])
async def test_invalid_evidence_rejected(client, analyst_headers, agent_headers, mutation, caplog):
    event, _, task, lease = await chain(client, analyst_headers, agent_headers)
    record = normalize_persisted_event({"event_id": event, "value": 1})
    body = payload(task, [record.to_dict()])
    if mutation == "bad_hash":
        body["evidence"][0]["attributes"]["value"] = 2
    elif mutation == "unknown_field":
        body["evidence"][0]["extra"] = True
    elif mutation == "collision":
        body["evidence"].append(normalize_persisted_event({"event_id": event, "value": 2}).to_dict())
    else:
        grounding = GroundingAssessment(evidence_refs=(record.evidence_ref,), deduplicated_evidence_count=1).to_dict()
        if mutation == "foreign_grounding":
            grounding["evidence_refs"] = ["ev:v1:cp:event:foreign"]
        else:
            grounding["schema_version"] = "investigation_evidence.v999"
        body["finding_metadata"] = {"grounding": grounding}
    response = await client.post("/api/v1/findings", headers=lease, json=body)
    assert response.status_code == 409, response.text
    assert "finding_integrity_rejected" in caplog.text


async def test_scoped_reads_and_enrollment(client, analyst_headers, agent_headers, other_agent_headers):
    worker = headers("investigation-agent-local")
    event, incident, task, lease = await chain(client, analyst_headers, worker)
    foreign, foreign_incident, other_task, _ = await chain(client, analyst_headers, other_agent_headers, offset="2")
    for path in (f"events/{event}", f"incidents/{incident}", f"agent-tasks/{task}", f"findings?task_id={task}"):
        assert (await client.get("/api/v1/" + path, headers=worker)).status_code == 200
    for path in ("events", "findings", f"events/{foreign}", f"incidents/{foreign_incident}", f"agent-tasks/{other_task}", f"findings?task_id={other_task}"):
        assert (await client.get("/api/v1/" + path, headers=worker)).status_code == 403
    # Worker cannot inject; unenrolled services cannot poll or claim; ingester cannot work.
    event_payload = {"event_id": str(uuid.uuid4()), "event_type": "PORT_SCAN", "severity": "HIGH", "timestamp": "2026-12-03T00:00:00Z", "source_address": "a", "destination_address": "b"}
    assert (await client.post("/api/v1/events", headers=worker, json=event_payload)).status_code == 403
    for identity in ("unregistered", "ids-engine-local"):
        assert (await client.get("/api/v1/agent-tasks", headers=headers(identity))).status_code == 403
        assert (await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=headers(identity))).status_code == 403
    submitted = await client.post("/api/v1/findings", headers=lease, json=payload(task))
    assert submitted.status_code == 201
    # Completing the task revokes evidence reads but retains own-result reconciliation.
    assert (await client.get(f"/api/v1/events/{event}", headers=worker)).status_code == 403
    assert (await client.get(f"/api/v1/findings?task_id={task}", headers=worker)).status_code == 200
    assert (await client.get(f"/api/v1/findings/{submitted.json()['finding_id']}", headers=other_agent_headers)).status_code == 403


async def test_queue_is_redacted_and_unsupported_types_unclaimable(client, analyst_headers, agent_headers):
    for kind in ("INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"):
        created = await client.post("/api/v1/agent-tasks", headers=analyst_headers, json={
            "task_type": kind, "description": "private", "context": {"secret": "private"}, "idempotency_key": kind})
        task = created.json()["task_id"]
        if kind != "INVESTIGATION":
            assert (await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=agent_headers)).status_code == 409
    listed = (await client.get("/api/v1/agent-tasks", headers=agent_headers)).json()
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["context"] == {} and item["description"] == "Investigation available"
    assert item["idempotency_key"] is None


@pytest.mark.parametrize("conflicting", [False, True])
async def test_concurrent_evidence_submissions(client, db, isolated_client_factory, analyst_headers, agent_headers, conflicting):
    event, _, task, lease = await chain(client, analyst_headers, agent_headers)
    await db.commit()
    first = normalize_persisted_event({"event_id": event, "value": 1}).to_dict()
    second = normalize_persisted_event({"event_id": event, "value": 2 if conflicting else 1}).to_dict()
    one, two = await isolated_client_factory(), await isolated_client_factory()
    responses = await asyncio.gather(one.post("/api/v1/findings", headers=lease, json=payload(task, [first])),
                                     two.post("/api/v1/findings", headers=lease, json=payload(task, [second])))
    assert sorted(r.status_code for r in responses) == ([201, 409] if conflicting else [201, 201])
    findings = (await db.scalars(select(Finding).where(Finding.task_id == task))).all()
    assert len(findings) == 1
    assert findings[0].evidence in ([first], [second])


async def test_historical_augmented_record_adapter_is_lossless(client, db, analyst_headers, agent_headers):
    event, incident, task, lease = await chain(client, analyst_headers, agent_headers)
    record = normalize_persisted_event({"event_id": event}).to_dict()
    response = await client.post("/api/v1/findings", headers=lease, json=payload(task, [record]))
    finding = await db.get(Finding, response.json()["finding_id"])
    annotations = {"event_id": event, "incident_id": incident, "source": "DETERMINISTIC", "severity": "HIGH"}
    finding.evidence = [{**record, **annotations}]
    await db.flush()
    fetched = await client.get(f"/api/v1/findings/{finding.finding_id}", headers=analyst_headers)
    assert fetched.json()["evidence"] == [record]
    assert fetched.json()["evidence_annotations"] == [{"index": 0, "fields": annotations}]
    assert EvidenceRecord.from_dict(fetched.json()["evidence"][0]).to_dict() == record


def test_packaged_schema_matches_public_contract():
    root = Path(__file__).resolve().parents[3]
    assert (root / "contracts/agents/investigation_evidence_v1.json").read_bytes() == (root / "control-plane/src/intriqo/schemas/evidence_v1.json").read_bytes()


async def test_real_investigator_http_persistence_round_trip(client, analyst_headers, agent_headers):
    """Run the actual sync investigator against the ASGI API and PostgreSQL."""
    import httpx
    from intriqo_agents.control_plane.client import ControlPlaneClient
    from intriqo_agents.investigation.agent import InvestigationAgent

    event, incident, task, lease = await chain(client, analyst_headers, agent_headers)
    loop = asyncio.get_running_loop()

    class Bridge(httpx.BaseTransport):
        def handle_request(self, request):
            async def forward():
                response = await client.request(request.method, str(request.url),
                    headers=dict(request.headers), content=request.content)
                return httpx.Response(response.status_code, headers=response.headers,
                                      content=response.content, request=request)
            return asyncio.run_coroutine_threadsafe(forward(), loop).result(timeout=15)

    def execute():
        with ControlPlaneClient(base_url="http://test", token=agent_headers["Authorization"][7:], transport=Bridge()) as cp:
            return InvestigationAgent().execute_task(task, cp, lease["X-Claim-Token"])

    result = await asyncio.to_thread(execute)
    assert result.status == "INCONCLUSIVE", result.to_dict()
    findings = await client.get(f"/api/v1/findings?task_id={task}", headers=agent_headers)
    finding = findings.json()["items"][0]
    assert finding["status"] == result.status
    parsed = [EvidenceRecord.from_dict(record) for record in finding["evidence"]]
    assert {record.evidence_ref for record in parsed} == {f"ev:v1:cp:event:{event}", f"ev:v1:cp:incident:{incident}"}
    assert finding["finding_metadata"]["duplicate_evidence_receipts"]
    GroundingAssessment.from_dict(finding["finding_metadata"]["grounding"])


@pytest.mark.parametrize("role", [None, "UNKNOWN", ""])
async def test_missing_or_invalid_signed_role_is_rejected(client, role):
    from jose import jwt
    from intriqo.config import get_settings
    # The issuer now forbids overriding reserved claims. Construct the malicious
    # signed fixture directly so this still exercises decoder/API rejection.
    payload = jwt.get_unverified_claims(create_access_token("test", "ANALYST"))
    payload["role"] = role
    token = jwt.encode(payload, get_settings().jwt_secret_key, algorithm="HS256")
    response = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
    assert response.status_code == 401


async def test_valid_ids_with_invalid_task_membership_are_rejected(client, analyst_headers, agent_headers, db):
    event, _, task, lease = await chain(client, analyst_headers, agent_headers)
    _, foreign_incident, _, _ = await chain(client, analyst_headers, agent_headers, offset="2")
    assigned = await db.get(AgentTask, task)
    assigned.incident_id = foreign_incident
    await db.flush()
    response = await client.post("/api/v1/findings", headers=lease, json=payload(task))
    assert response.status_code == 409
    assert "not a member" in response.json()["error"]["message"]
