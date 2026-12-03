"""Real orchestrator → investigator → authenticated API → PostgreSQL."""

import asyncio
import copy
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.finding import Finding
from tests.integration.test_security_hardening import chain

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agents/src"))
from intriqo_agents.control_plane.client import ControlPlaneClient
from intriqo_agents.investigation.agent import InvestigationAgent
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.state.evidence import EvidenceRecord


def run_bridge(
    client,
    agent_headers,
    loop,
    task,
    token,
    *,
    cancel=False,
    lose_ack=False,
    slow=False,
    lose_lease=False,
    reasoning_mode=None,
):
    claim_calls = []
    # The test dependency uses one AsyncSession; real requests use separate sessions.
    request_lock = asyncio.Lock()

    class Bridge(httpx.BaseTransport):
        def handle_request(self, request):
            async def forward():
                if request.url.path.endswith("/claim"):
                    claim_calls.append(1)
                    if lose_lease and len(claim_calls) >= 2:
                        return httpx.Response(409, request=request)
                async with request_lock:
                    response = await client.request(
                        request.method,
                        str(request.url),
                        headers=dict(request.headers),
                        content=request.content,
                    )
                if (
                    lose_ack
                    and request.method == "POST"
                    and request.url.path == "/api/v1/findings"
                    and response.status_code == 201
                ):
                    return httpx.Response(503, request=request)
                return httpx.Response(
                    response.status_code,
                    headers=response.headers,
                    content=response.content,
                    request=request,
                )

            return asyncio.run_coroutine_threadsafe(forward(), loop).result(timeout=15)

    with ControlPlaneClient(
        base_url="http://test", token=agent_headers["Authorization"][7:], transport=Bridge()
    ) as cp:

        class SlowInvestigator(InvestigationAgent):
            def _investigate_control_plane_event(self, task):
                time.sleep(0.08)

        agent = SlowInvestigator(heartbeat_interval=0.01) if slow else InvestigationAgent()
        orchestrator = AgentOrchestrator(AgentRegistry([agent]), cp)
        if reasoning_mode is not None:
            import json

            from intriqo_agents.reasoning.config import (
                ModelConfig,
                ProviderConfig,
                ReasoningProfile,
                ReasoningSettings,
            )
            from intriqo_agents.reasoning.contracts import ProviderResponse
            from intriqo_agents.reasoning.engine import ReasoningEngine
            from intriqo_agents.reasoning.providers import Provider, ProviderError

            class MockReasoningProvider(Provider):
                def generate(self, request, checkpoint):
                    if reasoning_mode == "timeout":
                        raise ProviderError("TIMEOUT")
                    if reasoning_mode == "slow":
                        time.sleep(0.08)
                        checkpoint()
                        assert len(claim_calls) >= 2
                    return ProviderResponse(model=request.model, content=json.dumps({
                        "schema_version": "reasoning_output.v1", "summary": "Review with evidence gaps",
                        "claims": [], "uncertainty": "HIGH", "evidence_sufficiency": "PARTIAL",
                        "missing_evidence": ["Additional corroboration needed"],
                        "contradictions": ["Unresolved conflicting observations"],
                        "recommendations": [], "tool_proposals": [], "policy_authorization": "NOT_EVALUATED",
                    }))
            from intriqo_agents.contracts.execution import AgentType
            identity = orchestrator.registry.resolve(AgentType.INVESTIGATION, AgentType.INVESTIGATION).identity
            settings = ReasoningSettings(
                providers=(ProviderConfig(provider_id="mock", kind="ollama", base_url="http://localhost:11434"),),
                models=(ModelConfig(name="mock", provider="mock", model_id="mock", enabled=True,
                                    location="local", context_window_tokens=65536, input_budget_bytes=30000,
                                    capabilities=("structured_json", "evidence_reasoning"), structured_modes=("json_schema",)),),
                profiles=(ReasoningProfile(agent_type="INVESTIGATION", agent_ids=(identity.agent_id,), models=("mock",), enabled=True),))
            orchestrator.reasoning = ReasoningEngine(orchestrator.registry, settings, {"mock": MockReasoningProvider("mock")})
        stop = threading.Event()
        if cancel:
            stop.set()
        result = orchestrator.execute_task(task, token, cancellation=stop)
        replay = None if lose_lease else orchestrator.execute_task(task, token)
        return result, replay, orchestrator.metrics.snapshot()


@pytest.mark.parametrize("lose_ack", [False, True])
async def test_orchestrated_investigator_persists_partial_and_replays(
    client, analyst_headers, agent_headers, db, lose_ack
):
    event, incident, task, lease = await chain(client, analyst_headers, agent_headers)
    result, replay, metrics = await asyncio.to_thread(
        run_bridge,
        client,
        agent_headers,
        asyncio.get_running_loop(),
        task,
        lease["X-Claim-Token"],
        lose_ack=lose_ack,
    )
    assert result.status == "INCONCLUSIVE", result.to_dict()
    assert replay.status == "INCONCLUSIVE" and replay.metadata["idempotent_replay"]
    receipt = result.metadata["execution"]
    assert receipt["status"] == "PARTIAL_SUCCESS" and receipt["trace_id"] == task
    assert metrics["partial_success_rate"] == 1.0
    if lose_ack:
        assert metrics["retries"] == 1
    rows = (await db.scalars(select(Finding).where(Finding.task_id == task))).all()
    assert len(rows) == 1
    assert rows[0].finding_metadata["execution"]["status"] == "PARTIAL_SUCCESS"
    assert {EvidenceRecord.from_dict(r).evidence_ref for r in rows[0].evidence} == {
        f"ev:v1:cp:event:{event}",
        f"ev:v1:cp:incident:{incident}",
    }
    audits = (
        await db.scalars(select(AuditLog).where(AuditLog.action == "FINDING_SUBMITTED"))
    ).all()
    assert len(audits) == 1
    assert audits[0].extra["execution"]["trace_id"] == task


async def test_cancelled_execution_persists_explicit_outcome(
    client, analyst_headers, agent_headers, db
):
    _, _, task, lease = await chain(client, analyst_headers, agent_headers)
    result, replay, _ = await asyncio.to_thread(
        run_bridge,
        client,
        agent_headers,
        asyncio.get_running_loop(),
        task,
        lease["X-Claim-Token"],
        cancel=True,
    )
    assert result.metadata["execution_status"] == "CANCELLED"
    finding = (await db.scalars(select(Finding).where(Finding.task_id == task))).one()
    assert finding.status == "FAILED"
    assert finding.finding_metadata["execution"]["status"] == "CANCELLED"
    assert replay.metadata["execution"]["status"] == "CANCELLED"


@pytest.mark.parametrize(
    "mutation",
    [
        "task",
        "agent",
        "type",
        "status",
        "trace",
        "version",
        "tool",
        "duration",
        "evidence",
        "extra",
    ],
)
async def test_server_rejects_forged_execution_receipt(
    client, analyst_headers, agent_headers, mutation
):
    _, _, task, lease = await chain(client, analyst_headers, agent_headers)
    await asyncio.to_thread(
        run_bridge, client, agent_headers, asyncio.get_running_loop(), task, lease["X-Claim-Token"]
    )
    response = await client.get(f"/api/v1/findings?task_id={task}", headers=agent_headers)
    accepted = response.json()["items"][0]
    body = {
        key: copy.deepcopy(accepted[key])
        for key in (
            "task_id",
            "agent_name",
            "status",
            "confidence",
            "evidence",
            "findings",
            "finding_metadata",
            "event_id",
            "incident_id",
        )
    }
    receipt = body["finding_metadata"]["execution"]
    if mutation == "task":
        receipt["task_id"] = "foreign"
    elif mutation == "agent":
        receipt["agent"]["agent_id"] = "foreign"
    elif mutation == "type":
        receipt["agent"]["agent_type"] = "RESPONSE"
    elif mutation == "status":
        receipt["status"] = "SUCCESS"
    elif mutation == "trace":
        receipt["trace_id"] = "foreign"
    elif mutation == "version":
        receipt["schema_version"] = "future"
    elif mutation == "tool":
        receipt["agent"]["capability"]["evidence_tools"].append("shell")
    elif mutation == "duration":
        receipt["duration_seconds"] = -1
    elif mutation == "evidence":
        receipt["evidence_refs"].append("ev:v1:cp:event:foreign")
    else:
        receipt["admin"] = True
    retry = await client.post("/api/v1/findings", headers=lease, json=body)
    assert retry.status_code == 409, retry.text


@pytest.mark.parametrize("lose_lease", [False, True])
async def test_heartbeat_during_real_investigation(
    client, analyst_headers, agent_headers, db, lose_lease
):
    _, _, task, lease = await chain(client, analyst_headers, agent_headers)
    result, _, metrics = await asyncio.to_thread(
        run_bridge,
        client,
        agent_headers,
        asyncio.get_running_loop(),
        task,
        lease["X-Claim-Token"],
        slow=True,
        lose_lease=lose_lease,
    )
    rows = (await db.scalars(select(Finding).where(Finding.task_id == task))).all()
    if lose_lease:
        assert result.status == "FAILED" and result.metadata["lease_unsafe"]
        assert not rows and metrics["lease_renewal_failures"] == 1
    else:
        assert result.status == "INCONCLUSIVE" and len(rows) == 1
        claims = (
            await db.scalars(
                select(AuditLog).where(
                    AuditLog.resource_id == task, AuditLog.action == "TASK_CLAIMED"
                )
            )
        ).all()
        assert len(claims) >= 3  # initial claim, preflight proof, background renewal


def test_public_execution_schema_matches_service_model():
    import json

    from intriqo.schemas.execution import ExecutionReceipt

    root = Path(__file__).resolve().parents[3]
    schema = json.loads((root / "contracts/agents/agent_execution_v1.json").read_text())
    schema.pop("$schema")
    schema.pop("$id")
    assert schema == ExecutionReceipt.model_json_schema()


@pytest.mark.parametrize("mode", ["valid", "timeout", "slow"])
async def test_reasoning_preserves_real_investigator_and_roundtrips(client, analyst_headers, agent_headers, db, mode):
    _, _, task, lease = await chain(client, analyst_headers, agent_headers)
    result, replay, _ = await asyncio.to_thread(
        run_bridge, client, agent_headers, asyncio.get_running_loop(), task,
        lease["X-Claim-Token"], reasoning_mode=mode, slow=mode == "slow")
    assert result.status == "INCONCLUSIVE", result.to_dict()
    receipt = result.metadata["reasoning"]
    assert receipt["status"] == ("TIMED_OUT" if mode == "timeout" else "INCOMPLETE"), receipt
    assert replay.metadata["reasoning"] == receipt
    finding = (await db.scalars(select(Finding).where(Finding.task_id == task))).one()
    assert finding.finding_metadata["reasoning"] == receipt
    assert finding.finding_metadata["grounding"]

    audit = (await db.scalars(select(AuditLog).where(AuditLog.action == "FINDING_SUBMITTED"))).one()
    assert audit.extra["reasoning"]["request_id"] == receipt["request_id"]
    assert "output" not in audit.extra["reasoning"]
