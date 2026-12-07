#!/usr/bin/env python3
"""Launch the existing agent with only its worker credential and runtime settings.

This removes inherited signing keys, database credentials and ingestion tokens.
It is environment isolation, not an OS sandbox; deploy under a dedicated UID.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_ALLOWED = frozenset({"PATH", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR",
                      "INTRIQO_AGENT_TOKEN", "INTRIQO_CONTROL_PLANE_URL",
                      "INTRIQO_AGENT_HEARTBEAT_SECONDS", "INTRIQO_LLM_CONFIG",
                      "INTRIQO_LLM_OPENAI_API_KEY", "INTRIQO_TI_CONFIG", "INTRIQO_CORRELATION_CONFIG",
                      "INTRIQO_CREDENTIAL_FILE"})


def worker_environment(source):
    environment = {name: value for name, value in source.items() if name in _ALLOWED}
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "agents/src")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONUNBUFFERED"] = "1"
    return environment


def main():
    if not os.environ.get("INTRIQO_AGENT_TOKEN"):
        raise SystemExit("INTRIQO_AGENT_TOKEN is required for the worker")
    os.execve(sys.executable, [sys.executable, "-m", "intriqo_agents.orchestrator.main",
                              *sys.argv[1:]], worker_environment(os.environ))


if __name__ == "__main__":
    main()
