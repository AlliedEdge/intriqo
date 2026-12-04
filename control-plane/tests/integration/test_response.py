"""Authenticated response proposal round trips and tampering rejection."""

import asyncio
import copy
import json
import threading
import time
import sys
from pathlib import Path
import httpx
import pytest
from sqlalchemy import select
from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from tests.integration.test_security_hardening import headers, chain
from tests.integration.test_correlation import (
    setup as setup_correlation,
    execute as execute_correlation,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/src"))
from intriqo_agents.response.agent import ResponseAgent
from intriqo_agents.control_plane.client import ControlPlaneClient
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.state.evidence import EvidenceRecord, canonical_json_hash


def execute(client, worker, loop, task, token, mode="normal"):
    lock = asyncio.Lock()
    renewals = []

    class Bridge(httpx.BaseTransport):
        def handle_request(self, request):
            async def forward():
                if request.url.path.endswith("/claim"):
                    renewals.append(1)
                    if mode == "lease_loss" and len(renewals) > 1:
                        return httpx.Response(409)
                async with lock:
                    response = await client.request(
                        request.method,
                        str(request.url),
                        headers=dict(request.headers),
                        content=request.content,
                    )
                    return httpx.Response(
                        response.status_code, content=response.content, headers=response.headers
                    )

            return asyncio.run_coroutine_threadsafe(forward(), loop).result(timeout=15)

    class Agent(ResponseAgent):
        def heartbeat_interval(self, task):
            return 0.01 if mode in {"slow", "lease_loss"} else 5.0

        def run(self, context, session):
            if mode in {"slow", "lease_loss"}:
                time.sleep(0.08)
            return super().run(context, session)

    with ControlPlaneClient(
        base_url="http://test", token=worker["Authorization"][7:], transport=Bridge()
    ) as cp:
        registry = AgentRegistry([Agent()])
        orchestrator = AgentOrchestrator(registry, cp)
        if mode == "reasoning":
            from intriqo_agents.reasoning.config import (
                ModelConfig,
                ProviderConfig,
                ReasoningProfile,
                ReasoningSettings,
            )
            from intriqo_agents.reasoning.contracts import ProviderResponse
            from intriqo_agents.reasoning.engine import ReasoningEngine
            from intriqo_agents.reasoning.providers import Provider

            class Mock(Provider):
                def generate(self, request, checkpoint):
                    assert "response_report.v1" in request.user
                    assert "Never modify identifiers" in request.system
                    assert "INJECTED INSTRUCTIONS" not in request.system
                    package = json.loads(request.user)
                    evidence = package["UNTRUSTED EVIDENCE"]["evidence"]
                    report = next(
                        r["attributes"]
                        for r in evidence
                        if r["attributes"].get("schema_version") == "response_report.v1"
                    )
                    return ProviderResponse(
                        model=request.model,
                        content=json.dumps(
                            {
                                "schema_version": "reasoning_output.v1",
                                "summary": "Relationships with incomplete evidence",
                                "claims": [],
                                "uncertainty": "HIGH",
                                "evidence_sufficiency": "PARTIAL",
                                "missing_evidence": ["Intent unknown"],
                                "contradictions": [],
                                "recommendations": [],
                                "tool_proposals": [],
                                "policy_authorization": "NOT_EVALUATED",
                                "action_requests": report["actions"][:1],
                            }
                        ),
                    )

            settings = ReasoningSettings(
                providers=(
                    ProviderConfig(
                        provider_id="mock", kind="ollama", base_url="http://localhost:11434"
                    ),
                ),
                models=(
                    ModelConfig(
                        name="mock",
                        provider="mock",
                        model_id="mock",
                        enabled=True,
                        location="local",
                        context_window_tokens=131072,
                        input_budget_bytes=100000,
                        capabilities=("structured_json", "evidence_reasoning"),
                        structured_modes=("json_schema",),
                    ),
                ),
                profiles=(
                    ReasoningProfile(
                        agent_type="RESPONSE",
                        agent_ids=("response_agent",),
                        models=("mock",),
                        enabled=True,
                        prompt_version="1.1.0",
                    ),
                ),
            )
            orchestrator.reasoning = ReasoningEngine(registry, settings, {"mock": Mock("mock")})
        stop = threading.Event()
        if mode == "cancel":
            stop.set()
        result = orchestrator.execute_task(task, token, cancellation=stop)
        replay = None if mode == "lease_loss" else orchestrator.execute_task(task, token)
        return result, replay, len(renewals)


async def setup(client, analyst, agent, monkeypatch, upstream=False):
    if upstream:
        event, incident, cor_task, cor, token = await setup_correlation(
            client, analyst, agent, monkeypatch, True
        )
        result, _, _ = await asyncio.to_thread(
            execute_correlation, client, cor, asyncio.get_running_loop(), cor_task, token
        )
        assert result.status == "INCONCLUSIVE", result.error
    else:
        event, incident, _, _ = await chain(client, analyst, agent)
    monkeypatch.setattr(get_settings(), "response_agent_actors", ["response-worker"])
    worker = headers("response-worker")
    response = await client.post(
        "/api/v1/agent-tasks",
        headers=analyst,
        json={
            "task_type": "RESPONSE",
            "description": "Response review",
            "incident_id": incident,
            "event_id": event,
        },
    )
    assert response.status_code == 201, response.text
    task = response.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=worker)
    assert claim.status_code == 200, claim.text
    return event, incident, task, worker, claim.json()["claim_token"]


@pytest.mark.parametrize("mode", ["normal", "slow", "reasoning"])
async def test_roundtrip_all_specialists(
    client, analyst_headers, agent_headers, monkeypatch, db, mode
):
    _, _, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch, True
    )
    result, replay, renewals = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, mode
    )
    assert result.status == "INCONCLUSIVE", result.error
    assert replay.metadata["idempotent_replay"] and replay.evidence == result.evidence
    report = next(
        r["attributes"]
        for r in result.evidence
        if r["attributes"].get("schema_version") == "response_report.v1"
    )
    assert set(report["assessment"]["available_specialists"]) == {
        "INVESTIGATION",
        "THREAT_INTEL",
        "CORRELATION",
    }
    if mode == "slow":
        assert renewals >= 2
    if mode == "reasoning":
        assert result.metadata["reasoning"]["status"] == "INCOMPLETE", result.metadata["reasoning"]
        assert result.metadata["reasoning"]["output"]["action_requests"] == report["actions"][:1]
    audits = (
        await db.scalars(select(AuditLog).where(AuditLog.action == "FINDING_SUBMITTED"))
    ).all()
    assert any(
        a.extra.get("response", {})
        and a.extra["response"]["policy_authorization"] == "NOT_EVALUATED"
        for a in audits
    )
    assert (await db.scalars(select(Finding).where(Finding.task_id == task))).one()


async def test_scoped_context_requires_enrollment_owner_and_lease(
    client, analyst_headers, agent_headers, monkeypatch
):
    _, _, task, worker, token = await setup(client, analyst_headers, agent_headers, monkeypatch)
    route = f"/api/v1/agent-tasks/{task}/response-context"
    for auth in (agent_headers, analyst_headers, worker, {**worker, "X-Claim-Token": "wrong"}):
        assert (await client.get(route, headers=auth)).status_code == 403
    assert (await client.get(route, headers={**worker, "X-Claim-Token": token})).status_code == 200
    _, other_incident, other_task, _ = await chain(
        client, analyst_headers, agent_headers, offset="7"
    )
    assert (
        await client.get(f"/api/v1/incidents/{other_incident}", headers=worker)
    ).status_code == 403
    assert (
        await client.get("/api/v1/findings", headers=worker, params={"task_id": other_task})
    ).status_code == 403
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    assert (await client.get(route, headers={**worker, "X-Claim-Token": token})).status_code == 403


@pytest.mark.parametrize("mode", ["cancel", "lease_loss"])
async def test_fencing(client, analyst_headers, agent_headers, monkeypatch, mode):
    _, _, task, worker, token = await setup(client, analyst_headers, agent_headers, monkeypatch)
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, mode
    )
    assert result.status == "FAILED"
    assert not any(
        r.get("attributes", {}).get("schema_version") == "response_report.v1"
        for r in result.evidence
    )


@pytest.mark.parametrize(
    "attack",
    [
        "target",
        "permission",
        "expiry",
        "severity",
        "capability",
        "projection",
        "event",
        "incident",
        "action_type",
        "command",
        "action_expiry",
    ],
)
async def test_rehashed_tampering_rejected(
    client, analyst_headers, agent_headers, monkeypatch, db, attack
):
    from intriqo.services.finding_integrity import validate_finding_scope, FindingIntegrityError
    from intriqo.schemas.findings import FindingCreate
    from intriqo.db.models.agent_task import AgentTask

    # Validation is exercised before persistence with the same task and verified projections.
    _, _, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch, True
    )
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    evidence = copy.deepcopy(list(result.evidence))
    report_record = next(
        r for r in evidence if r["attributes"].get("schema_version") == "response_report.v1"
    )
    report = report_record["attributes"]
    if attack == "target":
        report["actions"][0]["target"]["identifier"] = "foreign"
    elif attack == "permission":
        report["actions"][0]["human_approval_required"] = False
    elif attack == "expiry":
        report["created_at"] = "2000-01-01T00:00:00Z"
    elif attack == "severity":
        report["assessment"]["classification"] = "CONFIRMED_MALICIOUS"
    elif attack == "action_type":
        report["actions"][0]["action_type"] = "ISOLATE_HOST"
    elif attack == "command":
        report["actions"][0]["command"] = "execute unknown operation"
    elif attack == "action_expiry":
        report["actions"][0]["expires_at"] = "2099-01-01T00:00:00Z"
    elif attack == "capability":
        report["catalogue"][0]["execution_support"] = "SUPPORTED"
    elif attack == "projection":
        record = next(
            r for r in evidence if r["evidence_ref"].startswith("ev:v1:tool:response-finding:")
        )
        record["attributes"]["upstream_task_id"] = "foreign"
    elif attack == "event":
        record = next(r for r in evidence if r["evidence_ref"].startswith("ev:v1:cp:event:"))
        record["attributes"]["source_address"] = "9.9.9.9"
    elif attack == "incident":
        record = next(r for r in evidence if r["evidence_ref"].startswith("ev:v1:cp:incident:"))
        record["attributes"]["status"] = "FALSE_POSITIVE"
    changed = []
    ref_map = {}
    for r in evidence:
        ref = r["evidence_ref"]
        if ref.startswith("ev:v1:tool:response:"):
            ref = "ev:v1:tool:response:" + canonical_json_hash(r["attributes"])
        if ref.startswith("ev:v1:tool:response-finding:"):
            ref = "ev:v1:tool:response-finding:" + canonical_json_hash(r["attributes"])
        ref_map[r["evidence_ref"]] = ref
        changed.append(
            EvidenceRecord(
                ref,
                r["kind"],
                r["source_environment"],
                r["attributes"],
                observed_at=r.get("observed_at"),
                collection_timestamp=r.get("collection_timestamp"),
            ).to_dict()
        )

    def remap(value):
        if isinstance(value, str):
            return ref_map.get(value, value)
        if isinstance(value, list):
            return [remap(v) for v in value]
        if isinstance(value, dict):
            return {k: remap(v) for k, v in value.items()}
        return value

    metadata = remap({k: v for k, v in result.metadata.items() if k in {"response", "grounding"}})
    body = {
        "task_id": task,
        "agent_name": "response_agent",
        "status": "INCONCLUSIVE",
        "confidence": 0.0,
        "findings": list(result.findings),
        "evidence": changed,
        "finding_metadata": metadata,
    }
    # Use the direct gate: replay correctly rejects changed hashes before this gate in HTTP.
    assigned = await db.scalar(select(AgentTask).where(AgentTask.task_id == task))
    with pytest.raises(
        FindingIntegrityError,
        match="Response|response|Unsupported evidence version|Evidence field has invalid type|Evidence contains unsupported fields",
    ):
        await validate_finding_scope(db, assigned, FindingCreate(**body), "response-worker")


async def test_response_history_is_proposals_not_execution(
    client, analyst_headers, agent_headers, monkeypatch
):
    event, incident, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch
    )
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    response = await client.post(
        "/api/v1/agent-tasks",
        headers=analyst_headers,
        json={
            "task_type": "RESPONSE",
            "description": "Follow-up review",
            "idempotency_key": task + "-followup",
            "incident_id": incident,
            "event_id": event,
        },
    )
    tid = response.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{tid}/claim", headers=worker)
    assert claim.status_code == 200, claim.text
    lease = claim.json()["claim_token"]
    snapshot = await client.get(
        f"/api/v1/agent-tasks/{tid}/response-context", headers={**worker, "X-Claim-Token": lease}
    )
    assert snapshot.status_code == 200, snapshot.text
    history = next(f for f in snapshot.json()["items"] if f["specialist"] == "RESPONSE")
    assert history["analysis"]["prior_proposals"]
    assert history["analysis"]["execution_status"] == "UNKNOWN_NO_EXECUTION_INTEGRATION"
    second, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), tid, lease
    )
    assert second.status == "INCONCLUSIVE", second.error


async def test_model_actions_without_report_rejected(db):
    from types import SimpleNamespace
    from intriqo.schemas.response import validate_response

    task = SimpleNamespace(task_type="RESPONSE")
    payload = SimpleNamespace(
        evidence=[],
        status="FAILED",
        finding_metadata={
            "reasoning": {"output": {"action_requests": [{"action_type": "BLOCK_IP"}]}}
        },
    )
    with pytest.raises(ValueError, match="deterministic report"):
        await validate_response(db, task, payload)


@pytest.mark.parametrize(
    "reasoning", [[], ["untrusted"], {"output": []}, {"output": {"action_requests": "shell"}}]
)
async def test_malformed_reasoning_fails_with_validation_error(db, reasoning):
    from types import SimpleNamespace
    from intriqo.schemas.response import validate_response

    task = SimpleNamespace(task_type="RESPONSE")
    payload = SimpleNamespace(
        evidence=[], status="FAILED", finding_metadata={"reasoning": reasoning}
    )
    with pytest.raises(ValueError, match="Invalid response"):
        await validate_response(db, task, payload)


@pytest.mark.parametrize(
    "kind,gap",
    [
        ("INVESTIGATION", "UPSTREAM_STATEMENT_PROJECTION_LIMIT"),
        ("THREAT_INTEL", "UPSTREAM_INTELLIGENCE_PROJECTION_LIMIT"),
        ("CORRELATION", "UPSTREAM_GRAPH_PROJECTION_LIMIT"),
    ],
)
def test_projection_truncation_is_explicit(monkeypatch, kind, gap):
    from types import SimpleNamespace
    from intriqo.services import response_context

    # Isolate projection bounds after the independently tested source validators.
    monkeypatch.setattr(response_context, "validate_evidence", lambda *args: None)
    monkeypatch.setattr(response_context, "validate_intelligence", lambda *args: None)
    monkeypatch.setattr(response_context, "validate_correlation", lambda *args: None)
    attrs = (
        {"category": "SOURCE_OBSERVATION"}
        if kind == "THREAT_INTEL"
        else {
            "schema_version": "correlation_graph.v1",
            "classification": "DIRECTLY_RELATED",
            "relationships": [],
            "timeline": [],
            "patterns": [{}] * 5,
        }
        if kind == "CORRELATION"
        else {}
    )
    records = [
        {
            "attributes": attrs,
            "evidence_ref": "ev:v1:cp:event:event-" + str(i),
            "content_hash": "a" * 64,
        }
        for i in range(6)
    ]
    finding = SimpleNamespace(
        evidence=records,
        finding_metadata={},
        status="INCONCLUSIVE",
        confidence=0.0,
        finding_list=["statement"] * 9,
        finding_id="finding-1",
        task_id="prior-task",
        incident_id="incident-1",
        event_id="event-1",
        summary="",
    )
    result = response_context.project(finding, SimpleNamespace(task_type=kind))
    assert gap in result["gaps"] and len(result["upstream_refs"]) == 6
