"""Real specialist → authenticated API → PostgreSQL, with explicit enrollment."""

import asyncio
import copy
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from intriqo.schemas.findings import FindingCreate
from intriqo.schemas.threat_intelligence import validate_intelligence
from tests.integration.test_security_hardening import chain, headers

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/src"))
from intriqo_agents.control_plane.client import ControlPlaneClient
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.threat_intel.agent import ThreatIntelligenceAgent
from intriqo_agents.threat_intel.contracts import Observation, SourceInfo
from intriqo_agents.threat_intel.sources import IntelligenceSource, SourceError, SourceRegistry


class MockSource(IntelligenceSource):
    def __init__(self, mode="valid"):
        super().__init__(
            SourceInfo(
                source_id="mock-intel",
                source_type="LOCAL",
                supported_types=["IPV4"],
                independence_group="mock",
                reliability="REVIEWED",
            )
        )
        self.mode = mode

    def lookup(self, indicator, checkpoint, timeout_seconds):
        if self.mode == "slow":
            time.sleep(0.06)
            checkpoint()
        if self.mode == "unavailable":
            raise SourceError()
        return [
            Observation(
                source_id=self.info.source_id,
                kind=indicator.kind,
                indicator=indicator.normalized,
                source_reference="mock-record",
                verdict="MALICIOUS",
                supporting_observation="Unverified current behavior",
                updated_at="2026-12-03T00:00:00Z",
            )
        ]


async def assigned(client, analyst_headers, agent_headers, monkeypatch):
    event, incident, _, _ = await chain(client, analyst_headers, agent_headers)
    monkeypatch.setattr(get_settings(), "threat_intel_agent_actors", ["ti-worker"])
    worker = headers("ti-worker")
    response = await client.post(
        "/api/v1/agent-tasks",
        headers=analyst_headers,
        json={
            "task_type": "THREAT_INTEL",
            "description": "Review observed indicators",
            "event_id": event,
            "incident_id": incident,
        },
    )
    assert response.status_code == 201
    task = response.json()["task_id"]
    claim = await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=worker)
    assert claim.status_code == 200
    return event, incident, task, worker, claim.json()["claim_token"]


def execute(client, worker, loop, task, token, mode="valid", lose_lease=False, cancel=False):
    lock = asyncio.Lock()
    claims = []

    class Bridge(httpx.BaseTransport):
        def handle_request(self, request):
            async def forward():
                if request.url.path.endswith("/claim"):
                    claims.append(1)
                    if lose_lease and len(claims) >= 2:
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

    class Agent(ThreatIntelligenceAgent):
        def heartbeat_interval(self, task):
            return 0.01 if mode == "slow" else 5.0

    with ControlPlaneClient(
        base_url="http://test", token=worker["Authorization"][7:], transport=Bridge()
    ) as cp:
        agent = Agent(SourceRegistry([MockSource(mode)]))
        registry = AgentRegistry([agent])
        orchestrator = AgentOrchestrator(registry, cp)
        cancellation = threading.Event()
        if cancel:
            cancellation.set()
        result = orchestrator.execute_task(task, token, cancellation=cancellation)
        replay = None if lose_lease else orchestrator.execute_task(task, token)
        return result, replay, len(claims)


@pytest.mark.parametrize("mode", ["valid", "unavailable", "slow"])
async def test_intelligence_roundtrip(
    client, analyst_headers, agent_headers, monkeypatch, db, mode
):
    _, _, task, worker, token = await assigned(client, analyst_headers, agent_headers, monkeypatch)
    result, replay, claims = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, mode
    )
    assert result.status == "INCONCLUSIVE", result.error
    assert replay.metadata["idempotent_replay"]
    report = result.metadata["threat_intelligence"]
    assert report["reasoning_mode"] == "NOT_PERFORMED_DISABLED"
    assert report == replay.metadata["threat_intelligence"]
    finding = (await db.scalars(select(Finding).where(Finding.task_id == task))).one()
    assert finding.finding_metadata["threat_intelligence"] == report
    audits = (
        await db.scalars(select(AuditLog).where(AuditLog.action == "FINDING_SUBMITTED"))
    ).all()
    assert audits[-1].extra["threat_intelligence"]["indicator_count"] == 2
    if mode == "slow":
        assert claims >= 2


async def test_enrollment_is_type_specific(client, analyst_headers, agent_headers, monkeypatch):
    _, _, task, worker, token = await assigned(client, analyst_headers, agent_headers, monkeypatch)
    assert (
        await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=agent_headers)
    ).status_code in {403, 409}
    other_event, other_incident, investigation, _ = await chain(
        client, analyst_headers, agent_headers, offset="7"
    )
    assert (
        await client.post(f"/api/v1/agent-tasks/{investigation}/claim", headers=worker)
    ).status_code in {403, 409}
    assert (await client.get(f"/api/v1/events/{other_event}", headers=worker)).status_code == 403
    assert (
        await client.get(f"/api/v1/incidents/{other_incident}", headers=worker)
    ).status_code == 403
    queue = await client.get("/api/v1/agent-tasks", headers=worker)
    assert all(item["task_type"] == "THREAT_INTEL" for item in queue.json()["items"])
    assert (
        await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=headers("unenrolled"))
    ).status_code == 403


async def test_intelligence_lease_loss_blocks_persistence(
    client, analyst_headers, agent_headers, monkeypatch, db
):
    _, _, task, worker, token = await assigned(client, analyst_headers, agent_headers, monkeypatch)
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, "slow", True
    )
    assert result.status == "FAILED"
    assert not (await db.scalars(select(Finding).where(Finding.task_id == task))).all()


async def test_intelligence_cancel_preserves_execution_contract(
    client, analyst_headers, agent_headers, monkeypatch
):
    _, _, task, worker, token = await assigned(client, analyst_headers, agent_headers, monkeypatch)
    result, replay, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token, cancel=True
    )
    assert result.metadata["execution_status"] == "CANCELLED"
    assert replay.metadata["execution"]["status"] == "CANCELLED"


@pytest.mark.parametrize(
    "mutation",
    [
        "task",
        "parent",
        "indicator",
        "classification",
        "mapping",
        "source",
        "strength",
        "omitted_support",
    ],
)
async def test_independent_consumer_rejects_forged_intelligence(
    client, analyst_headers, agent_headers, monkeypatch, db, mutation
):
    from types import SimpleNamespace

    _, incident, task, worker, token = await assigned(
        client, analyst_headers, agent_headers, monkeypatch
    )
    result, _, _ = await asyncio.to_thread(
        execute, client, worker, asyncio.get_running_loop(), task, token
    )
    assert result.status == "INCONCLUSIVE"
    payload = FindingCreate(
        task_id=task,
        agent_name=result.agent_name,
        status=result.status,
        confidence=result.confidence,
        evidence=copy.deepcopy(list(result.evidence)),
        finding_metadata=copy.deepcopy(result.metadata),
    )
    record = next(
        r for r in payload.evidence if r["attributes"].get("category") == "DERIVED_ASSESSMENT"
    )
    if mutation == "task":
        record["attributes"]["task_id"] = "foreign"
    elif mutation == "parent":
        record["attributes"]["parent_refs"] = ["ev:v1:cp:event:foreign"]
    elif mutation == "indicator":
        record["attributes"]["indicator"]["original"] = "9.9.9.9"
    elif mutation == "classification":
        record["attributes"]["assessment"]["classification"] = "MALICIOUS"
    elif mutation == "strength":
        record["attributes"]["assessment"]["evidence_strength"] = "CORROBORATED"
    elif mutation == "omitted_support":
        record["attributes"]["assessment"]["evidence_refs"] = record["attributes"]["indicator"][
            "evidence_refs"
        ]
        record["attributes"]["assessment"]["classification"] = "INSUFFICIENT_EVIDENCE"
        record["attributes"]["assessment"]["evidence_strength"] = "NONE"
    elif mutation == "mapping":
        record["attributes"]["mappings"][0]["attack_id"] = "T9999"
    elif mutation == "source":
        record = next(
            r for r in payload.evidence if r["attributes"].get("category") == "SOURCE_OBSERVATION"
        )
        record["attributes"]["observation"]["source_id"] = "impostor"
    # Recompute both hashes to prove rejection is more than a digest check.
    from intriqo_agents.state.evidence import EvidenceRecord, canonical_json_hash

    previous = record["evidence_ref"]
    record["evidence_ref"] = "ev:v1:tool:threat-intel:" + canonical_json_hash(record["attributes"])
    record.pop("content_hash")
    record.update(EvidenceRecord.from_dict(record).to_dict())
    report = payload.finding_metadata["threat_intelligence"]
    report["intelligence_refs"] = [
        record["evidence_ref"] if ref == previous else ref for ref in report["intelligence_refs"]
    ]
    if mutation in {"classification", "strength", "omitted_support"}:
        report["assessments"][0] = copy.deepcopy(record["attributes"]["assessment"])
    with pytest.raises(ValueError, match="Invalid threat intelligence"):
        validate_intelligence(
            SimpleNamespace(task_type="THREAT_INTEL", task_id=task, incident_id=incident), payload
        )
