"""Offline packet fixtures → real C++ → API/Postgres → all four real agents.

No packets are transmitted. Set INTRIQO_ENGINE_BINARY to a freshly built engine.
"""

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from intriqo.config import get_settings
from intriqo.db.models.finding import Finding
from intriqo.db.models.policy import PolicyDecisionRow
from tests.integration.test_policy import account
from tests.integration.test_security_hardening import headers

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agents/src"))
# ruff: noqa: E402
from intriqo_agents.control_plane.client import ControlPlaneClient
from intriqo_agents.correlation.agent import CorrelationAgent
from intriqo_agents.investigation.agent import InvestigationAgent
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.response.agent import ResponseAgent
from intriqo_agents.threat_intel.agent import ThreatIntelligenceAgent


def worker_run(client, auth, loop, task, token):
    lock = asyncio.Lock()

    class Bridge(httpx.BaseTransport):
        def handle_request(self, request):
            async def forward():
                async with lock:
                    r = await client.request(
                        request.method,
                        str(request.url),
                        headers=dict(request.headers),
                        content=request.content,
                    )
                    return httpx.Response(r.status_code, content=r.content, headers=r.headers)

            return asyncio.run_coroutine_threadsafe(forward(), loop).result(timeout=20)

    with ControlPlaneClient(
        base_url="http://test", token=auth["Authorization"][7:], transport=Bridge()
    ) as cp:
        registry = AgentRegistry(
            [InvestigationAgent(), ThreatIntelligenceAgent(), CorrelationAgent(), ResponseAgent()]
        )
        return AgentOrchestrator(registry, cp).execute_task(task, token)


def packets(tmp_path, scenario):
    engine = os.environ.get("INTRIQO_ENGINE_BINARY")
    if not engine:
        pytest.skip("Explicit built INTRIQO_ENGINE_BINARY required for packet lifecycle")
    spec = importlib.util.spec_from_file_location(
        "phase7_packets", ROOT / "engine/tests/fixtures/syn_flood_fixture.py"
    )
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    commands = []
    if scenario in {"scan", "multi", "insufficient"}:
        commands.append(["--synthetic", "--synthetic-packets", "20"])
    if scenario in {"syn", "multi"}:
        pcap = tmp_path / "syn.pcap"
        fixture.write_syn_flood_pcap(pcap)
        commands.append(["--pcap", str(pcap)])
    if scenario == "benign":
        pcap = tmp_path / "benign.pcap"
        fixture.write_completed_handshake_pcap(pcap, count=120)
        commands.append(["--pcap", str(pcap)])
    if scenario == "ml":
        inputs = tmp_path / "input"
        outputs = tmp_path / "output"
        inputs.mkdir()
        outputs.mkdir()
        features = inputs / "features.jsonl"
        run = subprocess.run(
            [
                engine,
                "--synthetic",
                "--synthetic-packets",
                "10000",
                "--synthetic-unique-ports",
                "1",
                "--feature-schema",
                "flow_features.v2",
                "--feature-output",
                str(features),
                "--output",
                str(inputs / "detections.jsonl"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert run.returncode == 0, run.stderr
        artifacts = ROOT / "ml/artifacts/models/controlled-v2/isolation-forest-v2"
        env = {k: v for k, v in os.environ.items() if not k.startswith("INTRIQO_")}
        env.update(
            PYTHONPATH=str(ROOT / "ml/src"),
            INTRIQO_ML_ENABLED="true",
            INTRIQO_ML_MODEL_PATH=str(artifacts / "model.joblib"),
            INTRIQO_ML_THRESHOLD_PATH=str(artifacts / "threshold.json"),
            INTRIQO_ML_FEATURE_SCHEMA_PATH=str(artifacts / "feature_schema.json"),
        )
        started = time.perf_counter()
        run = subprocess.run(
            [
                os.environ.get("INTRIQO_ML_TEST_PYTHON", "python3"),
                "-m",
                "intriqo_ml.ml_worker",
                str(features),
                "--output",
                str(outputs / "events.jsonl"),
                "--ledger",
                str(outputs / "ledger.sqlite"),
                "--stats",
                str(outputs / "stats.json"),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert run.returncode == 0, run.stderr
        stats = json.loads((outputs / "stats.json").read_text())
        assert stats["inference_count"] == stats["anomalies"] == 1
        return [json.loads(line) for line in (outputs / "events.jsonl").read_text().splitlines()], [
            time.perf_counter() - started
        ]
    events = []
    durations = []
    for i, args in enumerate(commands):
        output = tmp_path / f"events-{i}.jsonl"
        started = time.perf_counter()
        run = subprocess.run(
            [engine, *args, "--output", str(output)], capture_output=True, text=True, timeout=30
        )
        durations.append(time.perf_counter() - started)
        assert run.returncode == 0, run.stderr
        events.extend(json.loads(line) for line in output.read_text().splitlines())
    return events, durations


@pytest.mark.parametrize("scenario", ["scan", "syn", "multi", "benign", "insufficient", "ml"])
async def test_packet_to_policy_lifecycle(
    client, db, analyst_headers, monkeypatch, tmp_path, scenario
):
    events, durations = await asyncio.to_thread(packets, tmp_path, scenario)
    if scenario == "benign":
        assert events == []
        return
    expected = (
        {"PORT_SCAN"}
        if scenario in {"scan", "insufficient"}
        else {"SYN_FLOOD"}
        if scenario == "syn"
        else {"PORT_SCAN", "SYN_FLOOD"}
    )
    if scenario == "ml":
        expected = {"ML_ANOMALY"}
    assert {e["event_type"] for e in events} == expected
    settings = get_settings()
    monkeypatch.setattr(settings, "policy_evaluate_on_submission", True)
    monkeypatch.setattr(settings, "event_ingestion_actors", ["packet-ingester"])
    monkeypatch.setattr(settings, "trusted_event_ingestion_actors", ["packet-ingester"])
    for setting, subject in [
        ("investigation_agent_actors", "investigator"),
        ("threat_intel_agent_actors", "intelligence"),
        ("correlation_agent_actors", "correlator"),
        ("response_agent_actors", "responder"),
    ]:
        monkeypatch.setattr(settings, setting, [subject])
    ingester = headers("packet-ingester")
    ingested = []
    for event in events:
        if scenario == "insufficient":
            # Explicit fault-injection copy; never claim it is complete detector evidence.
            event["details"] = {}
        r = await client.post("/api/v1/events", headers=ingester, json=event)
        assert r.status_code == 201, r.text
        ingested.append(r.json())
        assert (
            await client.post("/api/v1/events", headers=ingester, json=event)
        ).status_code == 409
    # Multi-detector incident assembly is an explicit analyst operation, not an
    # invented automatic cross-detector correlation feature.
    r = await client.post(
        "/api/v1/incidents",
        headers=analyst_headers,
        json={
            "title": "Synthetic " + scenario,
            "severity": "HIGH",
            "event_ids": [e["event_id"] for e in events],
        },
    )
    assert r.status_code == 201, r.text
    incident = r.json()["incident_id"]
    event = events[0]["event_id"]
    stage_times = {}
    for kind, subject in [
        ("INVESTIGATION", "investigator"),
        ("THREAT_INTEL", "intelligence"),
        ("CORRELATION", "correlator"),
        ("RESPONSE", "responder"),
    ]:
        started = time.perf_counter()
        r = await client.post(
            "/api/v1/agent-tasks",
            headers=analyst_headers,
            json={
                "task_type": kind,
                "description": "Synthetic lifecycle " + scenario,
                "event_id": event,
                "incident_id": incident,
            },
        )
        assert r.status_code == 201, r.text
        task = r.json()["task_id"]
        auth = headers(subject)
        claim = await client.post(f"/api/v1/agent-tasks/{task}/claim", headers=auth)
        assert claim.status_code == 200, claim.text
        result = await asyncio.to_thread(
            worker_run, client, auth, asyncio.get_running_loop(), task, claim.json()["claim_token"]
        )
        assert result.status in {"SUCCESS", "INCONCLUSIVE"}, result.error
        stage_times[kind] = time.perf_counter() - started
        assert (
            "reasoning" not in result.metadata
            or result.metadata["reasoning"]["status"] != "SUCCESS"
        )
    finding = await db.scalar(select(Finding).where(Finding.task_id == task))
    report = next(
        r["attributes"]
        for r in finding.evidence
        if r["attributes"].get("schema_version") == "response_report.v1"
    )
    assert report["assessment"]["classification"] != "CONFIRMED_MALICIOUS"
    decisions = (
        await db.scalars(
            select(PolicyDecisionRow).where(PolicyDecisionRow.finding_id == finding.finding_id)
        )
    ).all()
    assert len(decisions) == len(report["actions"]) > 0
    assert all(d.record["result"]["decision"] == "DENY" for d in decisions)
    assert all(a["execution_support"] == "UNSUPPORTED" for a in report["actions"])
    admin = await account(db, "packet-review-reader", "ADMIN")
    visible = await client.get(
        f"/api/v1/policies/findings/{finding.finding_id}/decisions", headers=admin
    )
    assert visible.status_code == 200 and visible.json()["total"] == len(decisions)
    output = os.environ.get("INTRIQO_EVALUATION_OUTPUT")
    if output:
        with open(output, "a") as stream:
            stream.write(
                json.dumps(
                    {
                        "scenario": scenario,
                        "cpp_process_seconds": durations,
                        "stage_seconds": stage_times,
                        "events": len(events),
                        "decisions": len(decisions),
                    }
                )
                + "\n"
            )


async def test_cpp_http_sink_to_authenticated_ingestion(client, monkeypatch, tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    engine = os.environ.get("INTRIQO_ENGINE_BINARY")
    if not engine:
        pytest.skip("Explicit built INTRIQO_ENGINE_BINARY required")
    settings = get_settings()
    monkeypatch.setattr(settings, "event_ingestion_actors", ["cpp-http-ingester"])
    monkeypatch.setattr(settings, "trusted_event_ingestion_actors", ["cpp-http-ingester"])
    token = headers("cpp-http-ingester")["Authorization"][7:]
    loop = asyncio.get_running_loop()
    accepted = []
    responses = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))

            async def forward():
                response = await client.post(
                    self.path,
                    headers={
                        "Authorization": self.headers.get("Authorization", ""),
                        "Content-Type": self.headers.get(
                            "Content-Type", "application/octet-stream"
                        ),
                    },
                    content=body,
                )
                responses.append((response.status_code, response.text))
                if response.status_code == 201:
                    accepted.append(response.json())
                return response

            response = asyncio.run_coroutine_threadsafe(forward(), loop).result(timeout=20)
            self.send_response(response.status_code)
            self.end_headers()
            self.wfile.write(response.content)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith("INTRIQO_")}
        env["INTRIQO_CONTROL_PLANE_TOKEN"] = token
        command = [
            engine,
            "--synthetic",
            "--sink",
            "http",
            "--control-plane-url",
            f"http://127.0.0.1:{server.server_port}",
        ]
        run = await asyncio.to_thread(
            subprocess.run, command, env=env, capture_output=True, text=True, timeout=30
        )
        assert run.returncode == 0, (run.stderr, responses)
        assert (
            len(accepted) == 1
            and accepted[0]["linked_incident_ids"]
            and accepted[0]["linked_task_ids"]
        )
        env["INTRIQO_CONTROL_PLANE_TOKEN"] = "invalid-test-token"
        rejected = await asyncio.to_thread(
            subprocess.run, command, env=env, capture_output=True, text=True, timeout=30
        )
        assert rejected.returncode != 0 and len(accepted) == 1
    finally:
        await asyncio.to_thread(server.shutdown)
        server.server_close()
        thread.join(timeout=2)
