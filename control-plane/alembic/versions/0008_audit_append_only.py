"""Enforce append-only audit rows against ordinary SQL writes.

Revision ID: 0008
Revises: 0007

Owners/superusers can deliberately drop this protection; use a separate
non-owner runtime role. No history is rewritten and no cryptographic guarantee
is claimed. ALWAYS triggers also fire under session_replication_role=replica.
"""
import sqlalchemy as sa

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("audit_logs", "resource_id", type_=sa.String(256), existing_type=sa.String(36))
    op.execute("""
        CREATE FUNCTION intriqo_reject_audit_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only' USING ERRCODE = '42501';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER audit_logs_no_mutation
        BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
        FOR EACH STATEMENT EXECUTE FUNCTION intriqo_reject_audit_mutation()
    """)
    op.execute("ALTER TABLE audit_logs ENABLE ALWAYS TRIGGER audit_logs_no_mutation")
    op.execute("""
        CREATE FUNCTION intriqo_check_finding_scope() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE assigned public.agent_tasks%ROWTYPE;
        BEGIN
            SELECT * INTO assigned FROM public.agent_tasks WHERE task_id = NEW.task_id FOR SHARE;
            IF NOT FOUND OR NEW.event_id IS DISTINCT FROM assigned.event_id
                         OR NEW.incident_id IS DISTINCT FROM assigned.incident_id THEN
                RAISE EXCEPTION 'finding scope must match task' USING ERRCODE = '23514';
            END IF;
            IF NEW.event_id IS NOT NULL AND NEW.incident_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM public.incident_events WHERE event_id = NEW.event_id
                                                  AND incident_id = NEW.incident_id
            ) THEN
                RAISE EXCEPTION 'task event must belong to incident' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER findings_task_scope BEFORE INSERT OR UPDATE ON findings
        FOR EACH ROW EXECUTE FUNCTION intriqo_check_finding_scope()
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER findings_task_scope ON findings")
    op.execute("DROP FUNCTION intriqo_check_finding_scope()")
    op.execute("DROP TRIGGER audit_logs_no_mutation ON audit_logs")
    op.execute("DROP FUNCTION intriqo_reject_audit_mutation()")

# Downgrade deliberately retains widened resource_id to avoid truncating audit history.
