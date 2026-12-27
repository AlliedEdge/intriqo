"""Frozen research observations have no incident or task authority."""

import hashlib
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from intriqo.auth.tokens import create_access_token
from intriqo.config import get_settings
from intriqo.schemas.classification import MANIFEST, THRESHOLD

EVENTS = "/api/v1/events"
pytestmark = pytest.mark.asyncio


def payload():
    identity = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    return dict(
        event_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "intriqo:ML_CLASSIFICATION:" + identity)),
        event_type="ML_CLASSIFICATION",
        severity="LOW",
        timestamp=datetime.now(timezone.utc).isoformat(),
        source_address="withheld",
        destination_address="withheld",
        description="Shadow classification",
        details=dict(
            schema="intriqo.shadow.v1",
            role="RESEARCH_ONLY",
            shadow=True,
            ordinal=1,
            observation_id=identity,
            run_id=uuid.uuid4().hex,
            feature_contract="F1-no-IAT.v1",
            context_epoch=1,
            manifest_sha256=MANIFEST,
            candidate="A",
            budget="0.001",
            threshold=THRESHOLD,
            backend="rf_cpu+xgb_cuda+lstm_l16_cuda",
            scores=dict(rf=0.25, xgb=0.5, l16=0.75),
            combined=0.5,
            decision=True,
            length=1,
            cold_start=True,
            valid=True,
            reason=None,
            processing_ms=2.0,
            inference_ms=1.0,
            queue_ms=1.0,
            batch_size=1,
        ),
    )


@pytest.fixture
def enrolled(monkeypatch):
    actor = "shadow-test"
    monkeypatch.setattr(get_settings(), "event_ingestion_actors", ["ids-engine-local", actor])
    monkeypatch.setattr(get_settings(), "ml_classification_actors", [actor])
    token = create_access_token(actor, "AGENT", {"user_id": "worker-1"})
    return dict(Authorization=f"Bearer {token}")


async def test_authenticated_isolated_receipt(
    client, db, enrolled, analyst_headers, trusted_engine_headers
):
    row = payload()
    eid = row["event_id"]
    for headers, expected in [({}, 401), (analyst_headers, 403), (trusted_engine_headers, 403)]:
        assert (await client.post(EVENTS, json=row, headers=headers)).status_code == expected
    assert (
        await client.post(EVENTS, json=dict(row, event_type="SYN_FLOOD"), headers=enrolled)
    ).status_code == 403
    created = await client.post(EVENTS, json=row, headers=enrolled)
    assert created.status_code == 201, created.text
    assert (await client.post(EVENTS, json=row, headers=enrolled)).status_code == 409
    assert (await client.get(EVENTS + "/" + eid, headers=enrolled)).json()["details"] == row[
        "details"
    ]
    assert (await client.get(EVENTS, headers=analyst_headers)).json()["total"] == 0
    explicit = await client.get(
        EVENTS, params={"event_type": "ML_CLASSIFICATION"}, headers=analyst_headers
    )
    assert explicit.json()["total"] == 1
    assert (await client.get(EVENTS, headers=enrolled)).status_code == 403
    assert (
        await client.post(
            "/api/v1/incidents",
            headers=analyst_headers,
            json={"title": "review", "event_ids": [eid]},
        )
    ).status_code == 422
    assert (
        await client.post(
            "/api/v1/agent-tasks",
            headers=analyst_headers,
            json={"task_type": "RESPONSE", "description": "review", "event_id": eid},
        )
    ).status_code == 422
    for table in (
        "incidents",
        "incident_events",
        "agent_tasks",
        "agent_workflows",
        "findings",
        "policy_decisions",
    ):
        assert not await db.scalar(text(f"SELECT count(*) FROM {table}"))
    assert (
        await db.scalar(
            text(
                "SELECT count(*) FROM audit_logs WHERE action='EVENT_INGESTED' AND actor='shadow-test'"
            )
        )
        == 1
    )


@pytest.mark.parametrize(
    "change",
    [
        {"threshold": 0.5},
        {"decision": False},
        {"combined": 0.625},
        {"shadow": False},
        {"valid": False},
        {"scores": {"rf": 1, "xgb": -1, "l16": 0}},
        {"length": 17},
        {"role": "APPROVED"},
        {"cold_start": False},
        {"backend": "cpu"},
        {"manifest_sha256": "0" * 64},
        {"feature_contract": "v0"},
        {"action": "DENY"},
    ],
)
async def test_contradictory_receipt(client, enrolled, change):
    event = payload()
    event["details"].update(change)
    result = await client.post(EVENTS, json=event, headers=enrolled)
    assert result.status_code == 422, result.text


async def test_abstention_and_worker_state(
    client, enrolled, analyst_headers, trusted_engine_headers
):
    event = payload()
    event["details"].update(
        reason="backend_unavailable",
        valid=False,
        inference_ms=None,
        length=None,
        cold_start=None,
        scores=None,
        decision=None,
        combined=None,
        batch_size=0,
    )
    response = await client.post(EVENTS, json=event, headers=enrolled)
    assert response.status_code == 201, response.text
    assert response.json()["details"]["decision"] is None
    path = EVENTS + "/ml-status"
    body = dict(
        run_id=event["details"]["run_id"], state="UNAVAILABLE", delivery_failures=0, drops=2
    )
    assert (await client.post(path, headers=trusted_engine_headers, json=body)).status_code == 403
    assert (await client.post(path, headers=enrolled, json=body)).status_code == 200
    assert (await client.get(path, headers=analyst_headers)).json()["state"] == "UNAVAILABLE"
    assert (await client.get(path, headers=enrolled)).status_code == 403
