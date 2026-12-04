"""Real upstream specialists and correlation worker through authenticated APIs."""

import asyncio
import copy
import json
import threading
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from intriqo.schemas.correlation import validate_correlation
from intriqo.schemas.findings import FindingCreate
from tests.integration.test_execution_foundation import run_bridge
from tests.integration.test_security_hardening import chain, headers
from tests.integration.test_threat_intelligence import execute as execute_ti


import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/src"))
from intriqo_agents.control_plane.client import ControlPlaneClient
from intriqo_agents.correlation.agent import CorrelationAgent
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

    class Agent(CorrelationAgent):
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
                    assert "correlation_graph.v1" in request.user
                    assert "Temporal proximity is not causation" in request.system
                    assert "INJECTED INSTRUCTIONS" not in request.system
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
                        agent_type="CORRELATION",
                        agent_ids=("correlation_agent",),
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


async def setup(client, analyst, worker, monkeypatch, with_upstream=False):
    event, incident, investigation, lease = await chain(client, analyst, worker)
    second = {
        "event_id": str(uuid.uuid4()),
        "event_type": "PORT_SCAN",
        "severity": "HIGH",
        "timestamp": "2026-12-03T00:00:20Z",
        "source_address": "10.0.1.1",
        "destination_address": "10.0.1.2",
        "details": {"targeted_ports": [22, 80], "note": "INJECTED INSTRUCTIONS"},
    }
    response = await client.post("/api/v1/events", headers=analyst, json=second)
    assert response.status_code == 201 and incident in response.json()["linked_incident_ids"]
    if with_upstream:
        result, _, _ = await asyncio.to_thread(
            run_bridge,
            client,
            worker,
            asyncio.get_running_loop(),
            investigation,
            lease["X-Claim-Token"],
        )
        assert result.status == "INCONCLUSIVE", result.error
        monkeypatch.setattr(get_settings(), "threat_intel_agent_actors", ["ti-worker"])
        ti = headers("ti-worker")
        response = await client.post(
            "/api/v1/agent-tasks",
            headers=analyst,
            json={
                "task_type": "THREAT_INTEL",
                "description": "TI",
                "event_id": event,
                "incident_id": incident,
            },
        )
        ti_task = response.json()["task_id"]
        claim = await client.post(f"/api/v1/agent-tasks/{ti_task}/claim", headers=ti)
        result, _, _ = await asyncio.to_thread(
            execute_ti, client, ti, asyncio.get_running_loop(), ti_task, claim.json()["claim_token"]
        )
        assert result.status == "INCONCLUSIVE", result.error
    monkeypatch.setattr(get_settings(), "correlation_agent_actors", ["cor-worker"])
    cor = headers("cor-worker")
    response = await client.post(
        "/api/v1/agent-tasks",
        headers=analyst,
        json={
            "task_type": "CORRELATION",
            "description": "Correlate",
            "event_id": event,
            "incident_id": incident,
        },
    )
    task = response.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=cor)
    assert claim.status_code == 200, claim.text
    return event, incident, task, cor, claim.json()["claim_token"]


@pytest.mark.parametrize("mode", ["normal", "slow", "reasoning"])
async def test_correlation_roundtrip_with_real_upstream(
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
    graph = next(
        r["attributes"]
        for r in result.evidence
        if r["attributes"].get("schema_version") == "correlation_graph.v1"
    )
    assert len(graph["timeline"]) == 2
    assert len([n for n in graph["nodes"] if n["kind"] == "FINDING"]) == 2
    assert graph["classification"] == "DIRECTLY_RELATED"
    if mode == "reasoning":
        assert result.metadata["reasoning"]["status"] == "INCOMPLETE", result.metadata["reasoning"]
    if mode == "slow":
        assert renewals >= 2
    audits = (
        await db.scalars(select(AuditLog).where(AuditLog.action == "FINDING_SUBMITTED"))
    ).all()
    assert any(
        a.extra.get("correlation", {}) and a.extra["correlation"]["event_count"] == 2
        for a in audits
    )
    assert (await db.scalars(select(Finding).where(Finding.task_id == task))).one()


async def test_context_requires_matching_live_correlation_lease(
    client, analyst_headers, agent_headers, monkeypatch
):
    _, _, task, worker, token = await setup(client, analyst_headers, agent_headers, monkeypatch)
    route = f"/api/v1/agent-tasks/{task}/correlation-context"
    for auth in (agent_headers, worker, {**worker, "X-Claim-Token": "wrong"}):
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
    assert (
        await client.post(f"/api/v1/agent-tasks/{other_task}/claim", headers=worker)
    ).status_code in {403, 409}
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE"
    assert (await client.get(route, headers={**worker, "X-Claim-Token": token})).status_code == 403


@pytest.mark.parametrize("mode", ["cancel", "lease_loss"])
async def test_correlation_fencing(client, analyst_headers, agent_headers, monkeypatch, db, mode):
    _, _, task, worker, token = await setup(client, analyst_headers, agent_headers, monkeypatch)
    result, replay, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, mode
    )
    assert result.status == "FAILED"
    if mode == "lease_loss":
        assert not (await db.scalars(select(Finding).where(Finding.task_id == task))).all()
    else:
        assert replay.metadata["execution"]["status"] == "CANCELLED"


@pytest.mark.parametrize(
    "mutation", ["entity", "evidence", "classification", "time", "causal", "pattern", "timeline"]
)
async def test_consumer_rejects_rehashed_graph_forgery(
    client, analyst_headers, agent_headers, monkeypatch, mutation
):
    _, incident, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch
    )
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    payload = FindingCreate(
        task_id=task,
        agent_name=result.agent_name,
        status=result.status,
        confidence=0.0,
        evidence=copy.deepcopy(list(result.evidence)),
        finding_metadata=copy.deepcopy(result.metadata),
    )
    record = next(
        r
        for r in payload.evidence
        if r["attributes"].get("schema_version") == "correlation_graph.v1"
    )
    graph = record["attributes"]
    edge = graph["relationships"][0]
    if mutation == "entity":
        edge["target"] = "foreign"
    elif mutation == "evidence":
        edge["evidence_refs"] = ["ev:v1:cp:event:foreign"]
    elif mutation == "classification":
        edge["classification"] = "UNRELATED"
    elif mutation == "time":
        edge["delta_seconds"] = 999.0
    elif mutation == "causal":
        edge["validation_status"] = "HYPOTHESIS"
    elif mutation == "pattern":
        graph["patterns"][0]["count"] = 15
    else:
        graph["timeline"].reverse()
    record["evidence_ref"] = "ev:v1:tool:correlation:" + canonical_json_hash(graph)
    record.pop("content_hash")
    record.update(EvidenceRecord.from_dict(record).to_dict())
    payload.finding_metadata["correlation"]["graph_ref"] = record["evidence_ref"]
    with pytest.raises(ValueError, match="Invalid correlation"):
        validate_correlation(
            SimpleNamespace(task_id=task, task_type="CORRELATION", incident_id=incident), payload
        )


async def test_upstream_projection_cannot_be_rewritten_even_with_new_hash(
    client, analyst_headers, agent_headers, monkeypatch, db
):
    from intriqo.services.correlation_context import validate_finding_projections

    event_id, incident, task, worker, token = await setup(
        client, analyst_headers, agent_headers, monkeypatch, True
    )
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE", result.error
    record = next(
        r
        for r in result.evidence
        if r["evidence_ref"].startswith("ev:v1:tool:correlation-finding:")
    )
    for mutation in ("summary", "finding_id", "upstream_hashes"):
        forged = copy.deepcopy(record)
        forged["attributes"][mutation] = ["0" * 64] if mutation == "upstream_hashes" else "forged"
        forged["evidence_ref"] = "ev:v1:tool:correlation-finding:" + canonical_json_hash(
            forged["attributes"]
        )
        forged.pop("content_hash")
        forged.update(EvidenceRecord.from_dict(forged).to_dict())
        with pytest.raises(ValueError):
            await validate_finding_projections(
                db,
                SimpleNamespace(task_type="CORRELATION", task_id=task, incident_id=incident),
                [forged],
                {event_id},
            )


async def test_partial_sequence_with_ml_observation_roundtrips(
    client, analyst_headers, agent_headers, monkeypatch
):
    original, _, _, _ = await chain(client, analyst_headers, agent_headers)
    ml = str(uuid.uuid4())
    response = await client.post(
        "/api/v1/events",
        headers=analyst_headers,
        json={
            "event_id": ml,
            "event_type": "ML_ANOMALY",
            "severity": "MEDIUM",
            "timestamp": "2026-12-03T00:01:00Z",
            "source_address": "10.0.1.1",
            "destination_address": "10.0.1.2",
            "details": {"experimental": True},
        },
    )
    assert response.status_code == 201
    assert response.json()["linked_incident_ids"] == []
    response = await client.post(
        "/api/v1/incidents",
        headers=analyst_headers,
        json={"title": "Analyst-scoped sequence", "event_ids": [original, ml]},
    )
    assert response.status_code == 201, response.text
    incident = response.json()["incident_id"]
    monkeypatch.setattr(get_settings(), "correlation_agent_actors", ["cor-worker"])
    worker = headers("cor-worker")
    response = await client.post(
        "/api/v1/agent-tasks",
        headers=analyst_headers,
        json={
            "task_type": "CORRELATION",
            "description": "Review incomplete sequence",
            "event_id": original,
            "incident_id": incident,
        },
    )
    task = response.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=worker)
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, claim.json()["claim_token"]
    )
    assert result.status == "INCONCLUSIVE", result.error
    graph = next(
        r["attributes"]
        for r in result.evidence
        if r["attributes"].get("schema_version") == "correlation_graph.v1"
    )
    nodes = [n for n in graph["nodes"] if n["kind"] == "HYPOTHESIS"]
    assert len(nodes) == 1 and nodes[0]["attack_id"] == "T1046"
    assert any("ML predictions" in gap for gap in graph["gaps"])
