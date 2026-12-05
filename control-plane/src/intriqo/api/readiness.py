"""Cheap cached dependency checks. No credentials or exception details leave this module."""

import asyncio
from time import monotonic

from sqlalchemy import text

from intriqo.config import get_settings
from intriqo.db.session import get_engine

_cache = None
_checked = 0.0
_lock = asyncio.Lock()


async def check_readiness():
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
            async with asyncio.timeout(3):
                async with get_engine().connect() as conn:
                    await conn.execute(text("SELECT 1"))
                    checks["database"] = "ok"
                    revision = await conn.scalar(text("SELECT version_num FROM alembic_version"))
                    checks["migrations"] = "ok" if revision == "0011" else "error"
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
                            }:
                                update = await conn.scalar(
                                    text(
                                        "SELECT has_table_privilege(current_user, :table, 'UPDATE')"
                                    ),
                                    {"table": table},
                                )
                                safe = safe and update is True
                        for table in ("audit_logs", "security_policy_versions", "policy_decisions"):
                            mutable = await conn.scalar(
                                text(
                                    "SELECT has_table_privilege(current_user, :table, 'UPDATE,DELETE,TRUNCATE')"
                                ),
                                {"table": table},
                            )
                            safe = safe and not mutable
                        triggers = await conn.scalar(
                            text(
                                "SELECT count(*) FROM pg_trigger WHERE (tgenabled='A' AND tgname IN ('audit_logs_no_mutation', 'security_policy_versions_immutable', 'policy_decisions_immutable', 'policy_review_guard', 'policy_review_no_delete')) OR (tgenabled IN ('A','O') AND tgname='findings_task_scope')"
                            )
                        )
                        safe = safe and triggers == 6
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
