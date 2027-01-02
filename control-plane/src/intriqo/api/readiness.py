"""Cheap cached dependency checks. No credentials or exception details leave this module.

Phase 8.4 additions (informational operational signals, NOT startup gates):
  - credential_expiry: seconds remaining on monitored service credentials.
  - spool state: pending/quarantined depth, disk pressure, delivery failures.

The startup/readiness GATE (what makes /ready return 503) covers only the core
dependency checks: database, migrations, privileges, security, reconciliation.
The Phase 8.4 signals are exposed for monitoring under "signals" and never block
startup — a credential nearing expiry is an operational warning for the renewal
supervisor to act on, not a reason to refuse to serve.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import pathlib
import time as _time
from time import monotonic

from anyio import fail_after
from sqlalchemy import text

from intriqo.config import get_settings
from intriqo.db.session import get_engine

_cache = None
_checked = 0.0
_lock = asyncio.Lock()

# Core checks that gate readiness.  Phase 8.4 signals are excluded.
_CORE_KEYS = ("database", "migrations", "privileges", "security", "reconciliation")


# ---------------------------------------------------------------------------
# Credential expiry helpers (Phase 8.4)
# ---------------------------------------------------------------------------

def _token_remaining_seconds(token: str) -> float | None:
    """Return seconds until a JWT expires, or None on parse failure.
    Never raises.  Does not verify the signature.
    """
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        padded = parts[1] + "=" * (4 - len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            return None
        return float(exp) - _time.time()
    except Exception:
        return None


def _credential_file_remaining(path: str) -> float | None:
    """Read a KEY=VALUE credential file and return seconds until the token expires.

    Phase 8.6A RESTRICTION: This function is now used ONLY for the engine
    ingester credential (the one the API's own ingestion path depends on).
    Worker JWT expiry is reported via the renewal supervisor's sanitized
    status file, never by reading worker credential files directly.
    """
    try:
        p = pathlib.Path(path)
        if p.is_symlink() or not p.is_file():
            return None
        raw = p.read_text()
        for line in raw.splitlines():
            line = line.strip()
            # KEY=VALUE format
            if "=" in line and not line.startswith("#"):
                token = line.split("=", 1)[1]
                remaining = _token_remaining_seconds(token)
                if remaining is not None:
                    return remaining
    except Exception:
        pass
    return None


def _engine_credential_remaining() -> float | None:
    """Return the engine ingester credential's remaining lifetime.

    Phase 8.6A: reads ONLY the engine credential file (not worker JWTs).
    Worker expiry comes from the renewal status file via _read_renew_status().
    """
    engine_cred = os.environ.get("INTRIQO_ENGINE_CREDENTIAL_FILE", "")
    if not engine_cred:
        return None
    return _credential_file_remaining(engine_cred)


# ---------------------------------------------------------------------------
# Spool status helpers (Phase 8.4)
# ---------------------------------------------------------------------------

def _read_spool_status() -> dict:
    """Read the spool status JSON file.  Returns {} if unavailable."""
    path = os.environ.get("INTRIQO_SPOOL_STATUS_FILE", "/run/intriqo/spool/spool-status.json")
    try:
        p = pathlib.Path(path)
        if p.is_file() and not p.is_symlink():
            return json.loads(p.read_text())
    except Exception:
        pass
    return {}


def _read_renew_status() -> dict:
    """Read the renewal supervisor status JSON file.  Returns {} if unavailable.

    Phase 8.6A: the renewal supervisor publishes per-subject sanitized
    metadata including credential expiry timestamps.  The API reports
    worker credential state from this file without reading raw JWTs.

    Published fields (all sanitized, no token values):
      supervisor_pid, last_cycle_at, subjects, last_renewed{subject:ts},
      failed_subjects[], cycle_failures, credential_expiry{subject:seconds},
      min_expiry_seconds
    """
    path = os.environ.get("INTRIQO_RENEW_STATUS_FILE", "/run/intriqo/renew/renew-status.json")
    try:
        p = pathlib.Path(path)
        if p.is_file() and not p.is_symlink():
            data = json.loads(p.read_text())
            # Confirm the file is fresh (supervisor ran within last 5 × interval).
            last_cycle = data.get("last_cycle_at", 0)
            age = _time.time() - last_cycle
            data["_age_seconds"] = round(age, 1)
            data["_stale"] = age > 300  # 5 minutes
            return data
    except Exception:
        pass
    return {}


# ---------------------------------------------------------------------------
# Main readiness check
# ---------------------------------------------------------------------------

async def check_readiness():
    """Return the core dependency checks (gates readiness)."""
    global _cache, _checked
    async with _lock:
        if _cache is not None and monotonic() - _checked < 2:
            return dict(_cache)
        checks = dict(
            database="error",
            migrations="unknown",
            privileges="unknown",
            security="ok",
            reconciliation="unknown",
        )
        try:
            with fail_after(3):
                async with get_engine().connect() as conn:
                    await conn.execute(text("SELECT 1"))
                    checks["database"] = "ok"
                    revision = await conn.scalar(text("SELECT version_num FROM alembic_version"))
                    checks["migrations"] = "ok" if revision == "0012" else "error"
                    if get_settings().app_env == "production":
                        role = (
                            await conn.execute(
                                text(
                                    "SELECT current_user, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname=current_user"
                                )
                            )
                        ).one()
                        safe = role[0] == get_settings().runtime_database_user and not any(role[1:])
                        for table in (
                            "users",
                            "auth_tokens",
                            "security_events",
                            "incidents",
                            "incident_events",
                            "agent_tasks",
                            "findings",
                            "agent_workflows",
                            "agent_workflow_stages",
                            "audit_logs",
                            "security_policy_versions",
                            "policy_decisions",
                            "security_policy_state",
                            "policy_approvals",
                            "sandbox_executions",
                        ):
                            owned = await conn.scalar(
                                text(
                                    "SELECT pg_has_role(current_user, relowner, 'MEMBER') FROM pg_class WHERE oid=to_regclass(:table)"
                                ),
                                {"table": table},
                            )
                            allowed = await conn.scalar(
                                text("SELECT has_table_privilege(current_user, :table, 'SELECT')"),
                                {"table": table},
                            )
                            insert = await conn.scalar(
                                text("SELECT has_table_privilege(current_user, :table, 'INSERT')"),
                                {"table": table},
                            )
                            safe = safe and owned is False and allowed is True and insert is True
                            if table not in {
                                "audit_logs",
                                "security_policy_versions",
                                "policy_decisions",
                                "sandbox_executions",
                            }:
                                update = await conn.scalar(
                                    text(
                                        "SELECT has_table_privilege(current_user, :table, 'UPDATE')"
                                    ),
                                    {"table": table},
                                )
                                safe = safe and update is True
                        for table in (
                            "audit_logs", "security_policy_versions", "policy_decisions",
                            "sandbox_executions",
                        ):
                            mutable = await conn.scalar(
                                text(
                                    "SELECT has_table_privilege(current_user, :table, 'UPDATE,DELETE,TRUNCATE')"
                                ),
                                {"table": table},
                            )
                            safe = safe and not mutable
                        triggers = await conn.scalar(
                            text(
                                "SELECT count(*) FROM pg_trigger WHERE (tgenabled='A' AND tgname IN ('audit_logs_no_mutation', 'security_policy_versions_immutable', 'policy_decisions_immutable', 'policy_review_guard', 'policy_review_no_delete', 'sandbox_executions_immutable')) OR (tgenabled IN ('A','O') AND tgname='findings_task_scope')"
                            )
                        )
                        safe = safe and triggers == 7
                        checks["privileges"] = "ok" if safe else "error"
                    else:
                        checks["privileges"] = "ok"
        except Exception:
            pass

        from intriqo.services import workflow_service

        age = monotonic() - workflow_service.last_successful_sweep
        checks["reconciliation"] = (
            "ok" if age < max(15, get_settings().workflow_reconcile_seconds * 3) else "error"
        )
        _cache, _checked = checks, monotonic()
        return dict(checks)


def operational_signals() -> dict:
    """Return Phase 8.4/8.5/8.6A informational signals.  Never gates readiness.

    Computed fresh on every call (cheap file reads, no DB, no caching).

    Phase 8.6A credential isolation:
    - Engine ingester expiry: read from INTRIQO_ENGINE_CREDENTIAL_FILE (the
      API's own ingestion credential — necessary direct read).
    - Worker credential expiry: read from the renewal supervisor's sanitized
      status file (INTRIQO_RENEW_STATUS_FILE).  The API does NOT read raw
      worker JWT files.
    """
    signals: dict = {}

    # --- credential expiry (engine from file; workers from renewal status) ---
    try:
        engine_remaining = _engine_credential_remaining()
        renew = _read_renew_status()
        worker_min = renew.get("min_expiry_seconds")
        # Overall expiry = minimum of engine and worker expiries
        candidates = [v for v in (engine_remaining, worker_min) if v is not None]
        remaining = min(candidates) if candidates else None

        if remaining is None:
            signals["credential_expiry"] = "unknown"
        elif remaining < 0:
            signals["credential_expiry"] = "error"   # already expired
        elif remaining < 60:
            signals["credential_expiry"] = "warning"  # expiring soon
        else:
            signals["credential_expiry"] = "ok"
        signals["credential_expiry_seconds"] = (
            round(remaining, 1) if remaining is not None else None
        )
        signals["engine_credential_expiry_seconds"] = (
            round(engine_remaining, 1) if engine_remaining is not None else None
        )
        signals["worker_credential_min_expiry_seconds"] = worker_min
    except Exception:
        signals["credential_expiry"] = "unknown"

    # --- spool status ---
    try:
        spool = _read_spool_status()
        if not spool:
            signals["spool"] = "unknown"
        else:
            pending = spool.get("pending", 0)
            quarantined = spool.get("quarantined", 0)
            disk_pressure = spool.get("disk_pressure", False)
            oldest = spool.get("oldest_pending_age_seconds")
            input_file_warn = spool.get("input_file_warn", False)
            quarantine_warn = spool.get("quarantine_warn", False)
            if disk_pressure or quarantined > 0 or input_file_warn or quarantine_warn:
                signals["spool"] = "warning"
            elif oldest is not None and oldest > 300:
                signals["spool"] = "warning"
            else:
                signals["spool"] = "ok"
            if os.getenv("INTRIQO_RUNTIME_HEALTH"):
                from intriqo.api.runtime_health import worker_state
                if worker_state("spool", _time.time()) != "ready":
                    signals["spool"] = "warning"
            signals["spool_backpressure"] = spool.get("backpressure", False)
            signals["spool_input_backlog_bytes"] = spool.get("input_backlog_bytes", 0)
            signals["spool_rejected_inputs"] = spool.get("rejected_input", 0)
            signals["spool_pending"] = pending
            signals["spool_quarantined"] = quarantined
            signals["spool_disk_pressure"] = disk_pressure
            signals["spool_oldest_age_seconds"] = oldest
            signals["spool_delivery_failures"] = spool.get("delivery_failures", 0)
            signals["spool_input_file_warn"] = input_file_warn
            signals["spool_db_size_bytes"] = spool.get("db_size_bytes")
    except Exception:
        signals["spool"] = "unknown"

    # --- renewal supervisor status (Phase 8.5) ---
    try:
        renew = _read_renew_status()
        if not renew:
            signals["renewal"] = "unknown"
        else:
            failed = renew.get("failed_subjects") or []
            cycle_failures = renew.get("cycle_failures", 0)
            stale = renew.get("_stale", False)
            if stale:
                signals["renewal"] = "stale"
            elif failed or cycle_failures > 0:
                signals["renewal"] = "warning"
            else:
                signals["renewal"] = "ok"
            signals["renewal_last_cycle_age_seconds"] = renew.get("_age_seconds")
            signals["renewal_failed_subjects"] = failed
            signals["renewal_cycle_failures"] = cycle_failures
    except Exception:
        signals["renewal"] = "unknown"

    return signals
