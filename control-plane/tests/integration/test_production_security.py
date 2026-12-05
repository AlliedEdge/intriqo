"""Production admission and authoritative identity checks on disposable PostgreSQL."""

import secrets
import time
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from jose import JWTError, jwt
from pydantic import ValidationError

from intriqo.api.app import create_app
from intriqo.auth.tokens import create_access_token, decode_access_token
from intriqo.config import Settings, get_settings
from intriqo.db.models.user import User
from intriqo.db.session import get_db


def secure_settings(**overrides):
    values = dict(
        app_env="production",
        jwt_secret_key=secrets.token_urlsafe(48),
        database_url="postgresql+asyncpg://runtime@127.0.0.1/test",
        runtime_database_user="runtime",
        investigation_agent_actors=["inv"],
        threat_intel_agent_actors=["ti"],
        correlation_agent_actors=["cor"],
        response_agent_actors=["res"],
        event_ingestion_actors=["engine"],
        trusted_event_ingestion_actors=["engine"],
        trusted_hosts=["test", "127.0.0.1"],
        require_email_verification=False,
        _env_file=None,
    )
    values.update(overrides)
    return Settings(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"jwt_secret_key": ""},
        {"jwt_secret_key": "CHANGE_ME_IN_PRODUCTION"},
        {"jwt_secret_key": "A" * 64},
        {"database_url": "nonsense"},
        {"database_url": "postgresql+asyncpg://runtime@remote.example/test"},
        {"database_url": "postgresql+asyncpg://runtime@127.0.0.1/test?sslmode=disable"},
        {"cors_allow_origins": ["*"]},
        {"public_registration": True},
        {"jwt_access_token_expire_minutes": 0},
        {"jwt_algorithm": "HS512"},
        {"trusted_proxy_ips": ["*"]},
        {"debug": True},
        {"investigation_agent_actors": ["engine"]},
        {"policy_evaluate_on_submission": False},
        {"auto_specialist_workflow": True, "threat_intel_agent_actors": []},
    ],
)
def test_insecure_config_rejected(overrides):
    with pytest.raises(ValidationError):
        secure_settings(**overrides)


def test_valid_config_redacted():
    settings = secure_settings()
    assert settings.jwt_secret_key not in repr(settings)
    assert settings.database_url not in repr(settings)


@pytest.fixture
def production(monkeypatch):
    settings = get_settings()
    secure = secure_settings()
    for field in type(secure).model_fields:
        monkeypatch.setattr(settings, field, getattr(secure, field))
    return settings


@pytest.mark.parametrize(
    "claim,value",
    [
        ("purpose", "password_reset"),
        ("iss", "other"),
        ("aud", "other"),
        ("role", ["ADMIN"]),
        ("sub", ""),
        ("iat", "invalid"),
        ("iat", int(time.time()) + 3600),
        ("nbf", int(time.time()) + 3600),
        ("exp", 1),
        ("auth_version", True),
        ("scope", "human"),
    ],
)
def test_claims_fail_closed(production, claim, value):
    token = create_access_token("alice", "ADMIN", {"user_id": "id"})
    payload = jwt.get_unverified_claims(token)
    payload[claim] = value
    altered = jwt.encode(payload, production.jwt_secret_key, algorithm="HS256")
    with pytest.raises(JWTError):
        decode_access_token(altered)


@pytest.mark.asyncio
async def test_live_revocation_and_service_separation(db, production):
    human = User(
        id=str(uuid.uuid4()),
        username="alice",
        email="alice@example.invalid",
        hashed_password="disabled",
        role="ADMIN",
        is_active=True,
    )
    worker = User(
        id=str(uuid.uuid4()),
        username="inv",
        email="inv@example.invalid",
        hashed_password="disabled",
        role="AGENT",
        is_active=True,
    )
    db.add_all([human, worker])
    await db.commit()
    app = create_app()

    async def session():
        yield db

    app.dependency_overrides[get_db] = session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        human_token = create_access_token("alice", "ADMIN", {"user_id": human.id})
        headers = {"Authorization": "Bearer " + human_token}
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 200
        human.role = "ANALYST"
        await db.commit()
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
        human.role = "ADMIN"
        human.is_active = False
        await db.commit()
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
        human.is_active = True
        human.auth_version += 1
        await db.commit()
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
        worker_headers = {
            "Authorization": "Bearer " + create_access_token("inv", "AGENT", {"user_id": worker.id})
        }
        assert (await client.get("/api/v1/auth/me", headers=worker_headers)).status_code == 200
        assert (
            await client.post("/api/v1/workflows/unknown/cancel", headers=worker_headers)
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/policies/approvals/unknown/review", headers=worker_headers, json={}
            )
        ).status_code == 403
        forged = {
            "Authorization": "Bearer " + create_access_token("inv", "ADMIN", {"user_id": worker.id})
        }
        assert (await client.get("/api/v1/auth/me", headers=forged)).status_code == 401
        production.investigation_agent_actors = []
        assert (await client.get("/api/v1/auth/me", headers=worker_headers)).status_code == 401
        assert (
            await client.post(
                "/api/v1/auth/register",
                json={"username": "new", "email": "new@example.com", "password": "LongSecret!123"},
            )
        ).status_code == 403


@pytest.mark.asyncio
async def test_streaming_limits_and_network(production):
    production.request_rate_per_minute = 10
    app = create_app()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (
            await client.get("/live", headers={"X-Forwarded-For": "1.2.3.4"})
        ).status_code == 400
        assert (await client.get("/live", headers={"Host": "evil.example"})).status_code == 400
        cors = await client.options(
            "/api/v1/auth/login",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
        )
        assert cors.status_code == 400

        async def stream():
            for _ in range(34):
                yield b"a" * 65536

        oversized = await client.post("/api/v1/auth/login", content=stream())
        assert oversized.status_code == 413
        replies = [await client.get("/live") for _ in range(12)]
        assert replies[-1].status_code == 429


def test_event_and_evidence_limits(production):
    from intriqo.schemas.events import SecurityEventCreate
    from intriqo.schemas.findings import FindingCreate

    with pytest.raises(ValidationError):
        SecurityEventCreate(
            event_id="e",
            event_type="TEST",
            severity="HIGH",
            timestamp="2026-12-04T00:00:00Z",
            source_address="a",
            destination_address="b",
            details={"data": "a" * 65536},
        )
    with pytest.raises(ValidationError):
        FindingCreate(
            task_id="t", agent_name="a", status="FAILED", confidence=0, evidence=[{}] * 257
        )


def test_driver_verified_tls(monkeypatch):
    import ssl

    from intriqo.db import session

    calls = []
    monkeypatch.setattr(session, "create_async_engine", lambda *a, **k: calls.append((a, k)))
    session._build_engine("postgresql+asyncpg://runtime@remote.example/test?sslmode=verify-full")
    context = calls[0][1]["connect_args"]["ssl"]
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    with pytest.raises(ValueError):
        session._build_engine("postgresql+asyncpg://runtime@remote.example/test?sslmode=require")


@pytest.mark.asyncio
async def test_operator_issuance_revocation_and_private_output(db, tmp_path):
    import os
    import stat
    import subprocess
    import sys
    from pathlib import Path

    from sqlalchemy import select

    root = Path(__file__).resolve().parents[3]
    env = {
        **os.environ,
        "APP_ENV": "test",
        "DATABASE_URL": os.environ["TEST_DATABASE_URL"],
        "JWT_SECRET_KEY": get_settings().jwt_secret_key,
        "INVESTIGATION_AGENT_ACTORS": '["issuance-worker"]',
    }

    def command(action, *extra):
        return subprocess.run(
            [
                sys.executable,
                str(root / "scripts/identity-admin.py"),
                action,
                "--subject",
                "issuance-worker",
                *map(str, extra),
            ],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=15,
        )

    assert (
        command("provision", "--role", "AGENT", "--email", "issuer@example.invalid").returncode == 0
    )
    output = tmp_path / "worker.jwt"
    issued = command("issue", "--output", output)
    assert issued.returncode == 0, issued.stderr
    token = output.read_text().strip()
    claims = decode_access_token(token)
    assert claims["purpose"] == "service_access" and claims["scope"] == ["INVESTIGATION"]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert token not in issued.stdout + issued.stderr
    assert command("issue", "--output", output).returncode == 1
    assert output.read_text().strip() == token
    assert command("revoke").returncode == 0
    user = await db.scalar(select(User).where(User.username == "issuance-worker"))
    assert not user.is_active and user.auth_version == 1
    assert command("issue", "--output", tmp_path / "revoked.jwt").returncode == 1


@pytest.mark.asyncio
async def test_error_logs_do_not_reveal_evidence(production, caplog):
    app = create_app()

    @app.get("/injected-error")
    async def injected():
        raise RuntimeError("private-evidence-do-not-log")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/injected-error")
    assert response.status_code == 500
    assert "private-evidence-do-not-log" not in response.text + caplog.text


@pytest.mark.asyncio
async def test_readiness_incorrect_revision_and_stale_reconciliation(db, monkeypatch):
    from sqlalchemy import text

    from intriqo.api import readiness
    from intriqo.services import workflow_service

    async with db.bind.begin() as conn:
        await conn.execute(
            text("CREATE TABLE IF NOT EXISTS alembic_version(version_num varchar(32))")
        )
        await conn.execute(text("DELETE FROM alembic_version"))
        await conn.execute(text("INSERT INTO alembic_version VALUES ('0010')"))
    monkeypatch.setattr(readiness, "get_engine", lambda: db.bind)
    monkeypatch.setattr(readiness, "_cache", None)
    monkeypatch.setattr(workflow_service, "last_successful_sweep", float("-inf"))
    result = await readiness.check_readiness()
    assert result["database"] == "ok"
    assert result["migrations"] == "error" and result["reconciliation"] == "error"
    async with db.bind.begin() as conn:
        await conn.execute(text("DROP TABLE alembic_version"))


@pytest.mark.asyncio
async def test_body_timeout_and_concurrency_release(monkeypatch):
    import asyncio
    from intriqo.api.admission import AdmissionMiddleware
    settings = get_settings()
    monkeypatch.setattr(settings, "request_concurrency", 1)
    monkeypatch.setattr(settings, "request_body_timeout_seconds", 0.05)
    entered = asyncio.Event()
    replies = []

    async def unused_app(scope, receive, send):
        raise AssertionError("Incomplete body must not reach the application")

    async def slow_receive():
        entered.set()
        await asyncio.Event().wait()

    async def send(message):
        if message["type"] == "http.response.start":
            replies.append(message["status"])

    scope = {"type": "http", "method": "POST", "path": "/api/v1/events", "headers": [], "client": ("127.0.0.1", 1)}
    admission = AdmissionMiddleware(unused_app, settings)
    first = asyncio.create_task(admission(scope, slow_receive, send))
    await entered.wait()
    await admission(scope, slow_receive, send)
    await first
    assert replies == [503, 408]
    assert admission.active == 0


def test_expiry_boundary_and_serialization(production, monkeypatch):
    from intriqo.auth import tokens
    boundary = int(time.time())
    monkeypatch.setattr(tokens.time, "time", lambda: boundary)
    payload = jwt.get_unverified_claims(create_access_token("alice", "ADMIN", {"user_id": "a"}))
    payload["iat"] -= 10
    payload["nbf"] -= 10
    payload["exp"] = boundary
    encoded = jwt.encode(payload, production.jwt_secret_key, algorithm="HS256")
    with pytest.raises(JWTError):
        decode_access_token(encoded)
    serialized = production.model_dump_json()
    assert production.jwt_secret_key not in serialized
    assert production.database_url not in serialized
