"""Upgrade/downgrade against a separate disposable PostgreSQL database."""
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg2
import pytest
from alembic.config import Config
from psycopg2 import sql
from sqlalchemy.engine import make_url

from alembic import command
from intriqo.config import get_settings


@pytest.fixture
def migrated_database(monkeypatch):
    if not os.environ.get("TEST_DATABASE_URL"):
        pytest.skip("Explicit disposable TEST_DATABASE_URL required")
    url = make_url(os.environ["TEST_DATABASE_URL"])
    name = "intriqo_migration_" + uuid.uuid4().hex[:12]
    role = "intriqo_runtime_" + uuid.uuid4().hex[:12]
    maintenance = psycopg2.connect(url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False))
    maintenance.autocommit = True
    with maintenance.cursor() as cursor:
        cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        cursor.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION").format(sql.Identifier(role)))
    db_url = url.set(database=name)
    monkeypatch.setattr(get_settings(), "database_url", db_url.render_as_string(hide_password=False))
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "alembic"))
    dsn = db_url.set(drivername="postgresql").render_as_string(hide_password=False)
    connection = None
    try:
        command.upgrade(config, "0007")
        connection = psycopg2.connect(dsn)
        connection.autocommit = True
        with connection.cursor() as cursor:
            cursor.execute("INSERT INTO audit_logs VALUES ('old', 'operator', 'OLD', 'test', 'old', 'SUCCESS', NULL, '{}', now())")
        command.upgrade(config, "head")
        yield connection, config, dsn, role
    finally:
        if connection is not None:
            connection.close()
        with maintenance.cursor() as cursor:
            cursor.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))
            cursor.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
        maintenance.close()


def test_audit_upgrade_downgrade_preserves_history_and_blocks_all_mutations(migrated_database):
    connection, config, dsn, role = migrated_database
    with connection.cursor() as cursor:
        cursor.execute("SELECT action FROM audit_logs WHERE id='old'")
        assert cursor.fetchone() == ("OLD",)
        for statement in ("UPDATE audit_logs SET action='changed'", "DELETE FROM audit_logs", "TRUNCATE audit_logs", "TRUNCATE audit_logs CASCADE"):
            with pytest.raises(psycopg2.errors.InsufficientPrivilege, match="append-only"):
                cursor.execute(statement)
        cursor.execute("SET session_replication_role = replica")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege, match="append-only"):
            cursor.execute("DELETE FROM audit_logs")
        cursor.execute("SET session_replication_role = origin")
        role_sql = (Path(__file__).resolve().parents[3] /
                    "infrastructure/postgres/runtime-role.sql").read_text()
        cursor.execute(role_sql.replace("intriqo_runtime", role))
        cursor.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
        cursor.execute("INSERT INTO audit_logs VALUES ('runtime', 'runtime', 'APPEND', 'test', repeat('x', 128), 'SUCCESS', NULL, '{}', now())")
        for statement in ("DELETE FROM audit_logs", "UPDATE audit_logs SET action='changed'", "TRUNCATE audit_logs", "ALTER TABLE audit_logs DISABLE TRIGGER ALL", "DROP TABLE audit_logs"):
            with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                cursor.execute(statement)
        cursor.execute("RESET ROLE")
    def append(index):
        with psycopg2.connect(dsn) as writer:
            with writer.cursor() as cursor:
                cursor.execute("INSERT INTO audit_logs VALUES (%s, 'worker', 'APPEND', 'test', %s, 'SUCCESS', NULL, '{}', now())", (str(index), str(index)))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(append, range(12)))
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM audit_logs")
        assert cursor.fetchone()[0] == 14
    command.downgrade(config, "0007")
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM audit_logs")
        assert cursor.fetchone()[0] == 14
        cursor.execute("SELECT length(resource_id) FROM audit_logs WHERE id='runtime'")
        assert cursor.fetchone()[0] == 128
        cursor.execute("UPDATE audit_logs SET action='OLD' WHERE id='old'")
    command.upgrade(config, "head")
    with connection.cursor() as cursor:
        with pytest.raises(psycopg2.errors.InsufficientPrivilege, match="append-only"):
            cursor.execute("DELETE FROM audit_logs")


def test_database_rejects_cross_task_finding_even_without_service(migrated_database):
    connection, _, _, _ = migrated_database
    with connection.cursor() as cursor:
        cursor.execute("INSERT INTO agent_tasks(task_id, task_type, description, priority, status, context, created_at, updated_at) VALUES ('task', 'INVESTIGATION', 'test', 'HIGH', 'PENDING', '{}', now(), now())")
        cursor.execute("INSERT INTO security_events(event_id, event_type, severity, timestamp, source_address, destination_address, raw_payload, ingested_at) VALUES ('foreign', 'PORT_SCAN', 'HIGH', now(), 'a', 'b', '{}', now())")
        statement = """INSERT INTO findings(finding_id, task_id, agent_name, status, confidence, findings,
                          evidence, metadata, provenance, created_at, event_id)
                       VALUES ('finding', 'task', 'worker', 'SUCCESS', 0.5, '[]', '[]', '{}', '{}', now(), %s)"""
        with pytest.raises(psycopg2.errors.CheckViolation, match="scope must match task"):
            cursor.execute(statement, ('foreign',))
        cursor.execute(statement, (None,))
        with pytest.raises(psycopg2.errors.CheckViolation, match="scope must match task"):
            cursor.execute("UPDATE findings SET event_id='foreign'")
