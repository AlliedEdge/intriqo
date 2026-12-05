"""Revocation migration preserves prior history and refuses unsafe rollback."""

import pytest

from alembic import command
from tests.integration.test_policy_migration import restore_logging_after_embedded_alembic  # noqa: F401
from tests.integration.test_security_migration import migrated_database  # noqa: F401


def test_identity_migration(migrated_database):  # noqa: F811
    conn, config, _, _ = migrated_database
    command.upgrade(config, "0011")
    with conn.cursor() as c:
        c.execute(
            "INSERT INTO users(id,username,email,hashed_password,role,is_active,created_at,updated_at) VALUES ('identity','operator','operator@example.invalid','disabled','ADMIN',true,now(),now())"
        )
        c.execute("SELECT auth_version FROM users WHERE id='identity'")
        assert c.fetchone() == (0,)
    command.downgrade(config, "0010")
    command.upgrade(config, "0011")
    with conn.cursor() as c:
        c.execute("SELECT action FROM audit_logs WHERE id='old'")
        assert c.fetchone() == ("OLD",)
        c.execute("UPDATE users SET auth_version=1 WHERE id='identity'")
    with pytest.raises(RuntimeError, match="Cannot remove used"):
        command.downgrade(config, "0010")
    with conn.cursor() as c:
        c.execute("SELECT auth_version FROM users WHERE id='identity'")
        assert c.fetchone() == (1,)
