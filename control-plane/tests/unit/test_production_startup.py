"""Actual Uvicorn/factory imports cannot bypass fail-closed production settings."""

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "case", ["missing", "placeholder", "database", "cors", "lifetime", "malformed_environment"]
)
@pytest.mark.parametrize("entry", ["uvicorn", "factory"])
def test_process_rejects_insecure_configuration(tmp_path, case, entry):
    signing = secrets.token_urlsafe(48)
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": str(ROOT / "src"),
        "APP_ENV": "production",
        "JWT_SECRET_KEY": signing,
        "DATABASE_URL": "postgresql+asyncpg://runtime@127.0.0.1/test",
        "RUNTIME_DATABASE_USER": "runtime",
        "INVESTIGATION_AGENT_ACTORS": '["inv"]',
        "EVENT_INGESTION_ACTORS": '["engine"]',
        "TRUSTED_EVENT_INGESTION_ACTORS": '["engine"]',
    }
    marker = "private-value-do-not-log"
    if case == "missing":
        del env["JWT_SECRET_KEY"]
    elif case == "placeholder":
        env["JWT_SECRET_KEY"] = "CHANGE_ME_IN_PRODUCTION"
    elif case == "database":
        env["DATABASE_URL"] = f"postgresql+asyncpg://runtime:{marker}@remote.example/test"
    elif case == "cors":
        env["CORS_ALLOW_ORIGINS"] = json.dumps(["*"])
    elif case == "lifetime":
        env["JWT_ACCESS_TOKEN_EXPIRE_MINUTES"] = "0"
    else:
        env["EVENT_INGESTION_ACTORS"] = marker
    command = (
        [
            sys.executable,
            "-m",
            "uvicorn",
            "intriqo.api.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ]
        if entry == "uvicorn"
        else [sys.executable, "-c", "from intriqo.api.app import create_app; create_app()"]
    )
    result = subprocess.run(
        command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15
    )
    assert "Invalid configuration" in result.stderr
    assert result.returncode != 0
    assert "Application startup complete" not in result.stderr
    assert signing not in result.stderr and marker not in result.stderr
