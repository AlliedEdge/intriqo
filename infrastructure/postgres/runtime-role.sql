-- Run once as the migration owner in the intended database, then provision a
-- separate LOGIN member of this NOLOGIN role through your secret manager.
-- Never give the runtime login membership of the migration owner/superuser.
-- No passwords are stored here; historical ownership is unchanged.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_runtime') THEN
        CREATE ROLE intriqo_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END $$;
GRANT USAGE ON SCHEMA public TO intriqo_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    users, auth_tokens, security_events, incidents, incident_events, agent_tasks, findings
    TO intriqo_runtime;
GRANT SELECT, INSERT ON audit_logs TO intriqo_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM intriqo_runtime;
-- Do not add blanket default privileges for future tables. Review each addition.
-- Phase 6: run after migration 0009. Immutable histories have no DML mutation grant.
GRANT SELECT, INSERT ON security_policy_versions, policy_decisions TO intriqo_runtime;
GRANT SELECT, INSERT, UPDATE ON security_policy_state, policy_approvals TO intriqo_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON security_policy_versions, policy_decisions FROM intriqo_runtime;
REVOKE DELETE, TRUNCATE ON policy_approvals FROM intriqo_runtime;

-- Phase 8.1: optional tables, so this script still supports a 0009 rehearsal.
DO $$ BEGIN
    IF to_regclass('public.agent_workflows') IS NOT NULL THEN
        GRANT SELECT, INSERT, UPDATE ON agent_workflows, agent_workflow_stages TO intriqo_runtime;
    END IF;
    IF to_regclass('public.sandbox_executions') IS NOT NULL THEN
        GRANT SELECT, INSERT ON sandbox_executions TO intriqo_runtime;
        REVOKE UPDATE, DELETE, TRUNCATE ON sandbox_executions FROM intriqo_runtime;
    END IF;
END $$;

-- Read only migration version for readiness checks.
GRANT SELECT ON alembic_version TO intriqo_runtime;
