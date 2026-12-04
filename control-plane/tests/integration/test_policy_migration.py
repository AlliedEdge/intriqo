"""Policy history and review guards on a real Alembic-migrated database."""

import logging
from pathlib import Path

import psycopg2
import pytest
from psycopg2 import sql

from alembic import command
from tests.integration.test_security_migration import migrated_database  # noqa: F401


@pytest.fixture(autouse=True)
def restore_logging_after_embedded_alembic():
    # Alembic normally runs in a separate process. Its fileConfig disables the
    # already-created application loggers when invoked in this pytest process.
    states = [
        (logger, logger.disabled)
        for logger in logging.root.manager.loggerDict.values()
        if isinstance(logger, logging.Logger)
    ]
    yield
    for logger, disabled in states:
        logger.disabled = disabled


def test_policy_history_review_guards_and_downgrade(migrated_database):  # noqa: F811
    conn, config, _, role = migrated_database
    with conn.cursor() as c:
        c.execute(
            "INSERT INTO agent_tasks(task_id, task_type, description, priority, status, context, created_at, updated_at) VALUES ('task', 'RESPONSE', 'test', 'HIGH', 'COMPLETED', '{}', now(), now())"
        )
        c.execute(
            "INSERT INTO findings(finding_id,task_id,agent_name,status,confidence,findings,evidence,metadata,provenance,created_at) VALUES ('finding','task','response_agent','INCONCLUSIVE',0,'[]','[]','{}','{}',now())"
        )
        c.execute(
            "INSERT INTO security_policy_versions VALUES ('v1',repeat('a',64),'{}','operator',now())"
        )
        c.execute(
            "INSERT INTO policy_decisions VALUES ('decision','finding','proposal',repeat('b',64),'{}','{}',now())"
        )
        c.execute(
            "INSERT INTO policy_approvals(approval_id,finding_id,proposal_id,request_hash,policy_hash,context_hash,policy_generation,requested_by,required_role,status,expires_at,created_at) VALUES ('review','finding','proposal',repeat('b',64),repeat('a',64),repeat('c',64),1,'agent','ADMIN','PENDING',now()+interval '5 minutes',now())"
        )
        with pytest.raises(psycopg2.errors.CheckViolation):
            c.execute(
                "INSERT INTO policy_approvals SELECT 'forged',finding_id,proposal_id,request_hash,policy_hash,context_hash,policy_generation,requested_by,required_role,'APPROVED',reviewer_id,reviewer_name,reviewed_at,expires_at,created_at FROM policy_approvals"
            )
        for table in ("security_policy_versions", "policy_decisions"):
            for query in (
                f"UPDATE {table} SET created_at=now()",
                f"DELETE FROM {table}",
                f"TRUNCATE {table} CASCADE",
            ):
                with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                    c.execute(query)
        for query in (
            "UPDATE policy_approvals SET request_hash=repeat('d',64)",
            "UPDATE policy_approvals SET status='APPROVED'",
            "UPDATE policy_approvals SET required_role='ANALYST'",
        ):
            with pytest.raises(psycopg2.errors.CheckViolation):
                c.execute(query)
        c.execute(
            "UPDATE policy_approvals SET status='APPROVED',reviewer_id='human',reviewer_name='reviewer',reviewed_at=now()"
        )
        with pytest.raises(psycopg2.errors.CheckViolation):
            c.execute("UPDATE policy_approvals SET status='REJECTED'")
        c.execute("UPDATE policy_approvals SET status='INVALIDATED'")
        with pytest.raises(psycopg2.errors.CheckViolation):
            c.execute("UPDATE policy_approvals SET status='APPROVED'")
        c.execute("SET session_replication_role=replica")
        for query in (
            "DELETE FROM policy_approvals",
            "DELETE FROM policy_decisions",
            "DELETE FROM security_policy_versions",
        ):
            with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                c.execute(query)
        c.execute("SET session_replication_role=origin")
        grants = (
            Path(__file__).resolve().parents[3] / "infrastructure/postgres/runtime-role.sql"
        ).read_text()
        c.execute(grants.replace("intriqo_runtime", role))
        c.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
        for query in (
            "DELETE FROM policy_approvals",
            "UPDATE policy_decisions SET record='{}'",
            "ALTER TABLE policy_approvals DISABLE TRIGGER ALL",
        ):
            with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                c.execute(query)
        c.execute("RESET ROLE")
    command.downgrade(config, "0008")
    with conn.cursor() as c:
        c.execute("SELECT action FROM audit_logs WHERE id='old'")
        assert c.fetchone() == ("OLD",)
        c.execute("SELECT finding_id FROM findings")
        assert c.fetchone() == ("finding",)
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            c.execute("DELETE FROM audit_logs")
    command.upgrade(config, "head")
    with conn.cursor() as c:
        c.execute("SELECT count(*) FROM policy_decisions")
        assert c.fetchone() == (0,)
