"""Shared test fixtures.

Integration tests require an explicit disposable TEST_DATABASE_URL.
They never fall back to the development database.

Isolation strategy:
  - A fresh engine + session are created per test (function scope).
  - This avoids asyncpg "operation in progress" and event-loop scope conflicts.
  - After each test, rows are removed via DELETE (not TRUNCATE, which requires
    exclusive locks that may conflict with open connections).
  - ssl=False is passed via connect_args — the Docker Postgres has no TLS cert
    and asyncpg will otherwise try to load certs from ~/.postgresql/ which may
    not exist or may be permission-denied.
"""

from __future__ import annotations

import os

# Force verification off for all tests regardless of what .env contains.
# A real Resend key in .env would otherwise make _verification_required()
# return True and break every register→login integration test.
os.environ.setdefault("APP_ENV", "test")
os.environ["REQUIRE_EMAIL_VERIFICATION"] = "false"

# Bust the lru_cache so the patched env vars take effect before any import
# of intriqo.config happens during test collection.
import sys

if "intriqo.config" in sys.modules:
    from intriqo.config import get_settings
    get_settings.cache_clear()

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from intriqo.api.app import create_app
from intriqo.auth.tokens import create_access_token
from intriqo.config import get_settings
from intriqo.db.base import Base
from intriqo.db.session import get_db

# ── Database URL ──────────────────────────────────────────────────────────────
TEST_DB_URL = os.environ.get("TEST_DATABASE_URL")

_ENGINE_KWARGS = {
    "echo": False,
    "pool_pre_ping": True,
    "connect_args": {"ssl": False},
}

# DELETE order respects FK constraints (children before parents).
# auth_tokens is cascaded on user delete but listed explicitly so the
# scalar_one() query in test_account_recovery_api never sees leftover rows
# from a prior test that registered a user in a different session.
_DELETE_TABLES = [
    "policy_approvals",
    "policy_decisions",
    "security_policy_state",
    "security_policy_versions",
    "audit_logs",
    "findings",
    "agent_tasks",
    "incident_events",
    "incidents",
    "security_events",
    "auth_tokens",
    "users",
]


@pytest.fixture(autouse=True)
def enroll_test_services(monkeypatch):
    # Historical fixtures exercise ingestion and work with one identity. Explicit
    # dual enrollment is test-only; production defaults keep these separate.
    settings = get_settings()
    monkeypatch.setattr(settings, "investigation_agent_actors",
                        ["agent_service", "other_agent_service", "investigation-agent-local"])
    monkeypatch.setattr(settings, "event_ingestion_actors", ["ids-engine-local", "agent_service"])


@pytest_asyncio.fixture
async def db():
    """Per-test async DB session.

    Schema is created if it doesn't exist. After each test, all rows are
    removed via DELETE so the next test starts with a clean slate.
    """
    if not TEST_DB_URL:
        pytest.skip("Explicit disposable TEST_DATABASE_URL required")
    engine = create_async_engine(TEST_DB_URL, **_ENGINE_KWARGS)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as session:
        yield session
        # Ensure the session is cleanly closed before we delete rows
        await session.close()

    # Cleanup: delete all rows in dependency order
    async with engine.begin() as conn:
        for table in _DELETE_TABLES:
            await conn.execute(text(f"DELETE FROM {table}"))

    await engine.dispose()


@pytest_asyncio.fixture
async def client(db):
    """HTTP test client wired to the per-test DB session."""
    app = create_app()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test"
    ) as c:
        yield c


@pytest_asyncio.fixture
async def isolated_client_factory(db):
    """Create independent HTTP clients for real concurrent DB requests."""
    resources = []

    async def make_client():
        engine = create_async_engine(TEST_DB_URL, **_ENGINE_KWARGS)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        session = factory()
        app = create_app()

        async def override_get_db():
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        app.dependency_overrides[get_db] = override_get_db
        client = AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test")
        resources.append((client, session, engine))
        return client

    yield make_client

    for client, session, engine in resources:
        await client.aclose()
        await session.close()
        await engine.dispose()


# ── Pre-made JWT tokens ───────────────────────────────────────────────────────
@pytest.fixture
def analyst_token():
    return create_access_token(
        subject="analyst_user", role="ANALYST", extra={"user_id": "user-analyst-1"}
    )


@pytest.fixture
def agent_token():
    return create_access_token(
        subject="agent_service", role="AGENT", extra={"user_id": "user-agent-1"}
    )


@pytest.fixture
def admin_token():
    return create_access_token(
        subject="admin_user", role="ADMIN", extra={"user_id": "user-admin-1"}
    )


@pytest.fixture
def analyst_headers(analyst_token):
    return {"Authorization": f"Bearer {analyst_token}"}


@pytest.fixture
def agent_headers(agent_token):
    return {"Authorization": f"Bearer {agent_token}"}


@pytest.fixture
def trusted_engine_headers():
    token = create_access_token(
        subject="ids-engine-local", role="AGENT", extra={"user_id": "user-engine-local"}
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def trusted_engine_analyst_headers():
    token = create_access_token(
        subject="ids-engine-local", role="ANALYST", extra={"user_id": "user-analyst-engine-name"}
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def other_agent_headers():
    token = create_access_token(
        subject="other_agent_service", role="AGENT", extra={"user_id": "user-agent-2"}
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


# ── Canonical sample payload matching contracts/events/security_event_v1.json ─
SAMPLE_EVENT_PAYLOAD = {
    "event_id": "3f4a8b2e-1234-4c5d-9ef0-abcdef012345",
    "event_type": "PORT_SCAN",
    "severity": "HIGH",
    "timestamp": "2026-10-01T12:00:00.000Z",
    "source_address": "10.0.0.10",
    "destination_address": "10.0.0.20",
    "description": "Port scan detected from 10.0.0.10 targeting 10.0.0.20",
    "details": {
        "scanned_ports": 1024,
        "scan_rate_pps": 500,
        "detection_threshold": 100,
    },
}
