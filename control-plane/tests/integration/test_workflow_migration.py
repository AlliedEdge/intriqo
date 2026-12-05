"""0010 preserves history, enforces uniqueness, and refuses destructive rollback."""

import psycopg2
import pytest

from alembic import command
from tests.integration.test_policy_migration import (
    restore_logging_after_embedded_alembic,  # noqa: F401
)
from tests.integration.test_security_migration import migrated_database  # noqa: F401


def test_workflow_migration(migrated_database):  # noqa: F811
    conn, config, _, _ = migrated_database
    command.downgrade(config, "0009")
    command.upgrade(config, "0010")
    with conn.cursor() as c:
        c.execute("SELECT action FROM audit_logs WHERE id='old'")
        assert c.fetchone() == ("OLD",)
        c.execute(
            "INSERT INTO security_events(event_id,event_type,severity,timestamp,source_address,destination_address,raw_payload,ingested_at) VALUES ('event','PORT_SCAN','HIGH',now(),'a','b','{}',now())"
        )
        c.execute(
            "INSERT INTO incidents(incident_id,title,description,status,severity,metadata,created_at,updated_at) VALUES ('incident','test','','OPEN','HIGH','{}',now(),now())"
        )
        c.execute(
            "INSERT INTO agent_workflows VALUES ('workflow','incident','event',1,'ACTIVE',3,'TEST',now(),now())"
        )
        with pytest.raises(psycopg2.errors.UniqueViolation):
            c.execute(
                "INSERT INTO agent_workflows VALUES ('duplicate','incident','event',1,'ACTIVE',3,'TEST',now(),now())"
            )
        with pytest.raises(psycopg2.errors.CheckViolation):
            c.execute("UPDATE agent_workflows SET max_attempts=100")
        c.execute(
            "INSERT INTO agent_workflow_stages VALUES ('workflow',0,'INVESTIGATION','PENDING',NULL,NULL,'[]',0,'TEST',now())"
        )
        with pytest.raises(psycopg2.errors.UniqueViolation):
            c.execute(
                "INSERT INTO agent_workflow_stages VALUES ('workflow',0,'INVESTIGATION','PENDING',NULL,NULL,'[]',0,'TEST',now())"
            )
    with pytest.raises(RuntimeError, match="Workflow history exists"):
        command.downgrade(config, "0009")
    with conn.cursor() as c:
        c.execute("SELECT count(*) FROM agent_workflow_stages")
        assert c.fetchone() == (1,)
        c.execute("SELECT action FROM audit_logs WHERE id='old'")
        assert c.fetchone() == ("OLD",)
