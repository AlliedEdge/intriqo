"""Versioned security policy decisions and one-shot human reviews.

Revision ID: 0009
Revises: 0008
No application database is migrated by importing this module.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "security_policy_versions",
        sa.Column("version", sa.String(128), primary_key=True),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("document", postgresql.JSONB(), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "security_policy_state",
        sa.Column("policy_id", sa.String(128), primary_key=True),
        sa.Column(
            "active_version", sa.String(128), sa.ForeignKey("security_policy_versions.version")
        ),
        sa.Column("generation", sa.Integer(), nullable=False),
    )
    op.create_table(
        "policy_decisions",
        sa.Column("decision_id", sa.String(36), primary_key=True),
        sa.Column(
            "finding_id", sa.String(36), sa.ForeignKey("findings.finding_id"), nullable=False
        ),
        sa.Column("proposal_id", sa.String(128), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("record", postgresql.JSONB(), nullable=False),
        sa.Column("context_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_policy_decisions_finding_id", "policy_decisions", ["finding_id"])
    op.create_index("ix_policy_decisions_proposal_id", "policy_decisions", ["proposal_id"])
    op.create_table(
        "policy_approvals",
        sa.Column("approval_id", sa.String(36), primary_key=True),
        sa.Column(
            "finding_id", sa.String(36), sa.ForeignKey("findings.finding_id"), nullable=False
        ),
        sa.Column("proposal_id", sa.String(128), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("policy_hash", sa.String(64), nullable=False),
        sa.Column("context_hash", sa.String(64), nullable=False),
        sa.Column("policy_generation", sa.Integer(), nullable=False),
        sa.Column("requested_by", sa.String(128), nullable=False),
        sa.Column("required_role", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reviewer_id", sa.String(36)),
        sa.Column("reviewer_name", sa.String(128)),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "finding_id",
            "proposal_id",
            "request_hash",
            "policy_hash",
            "context_hash",
            "policy_generation",
            name="uq_policy_review_binding",
        ),
        sa.CheckConstraint(
            "status IN ('PENDING','APPROVED','REJECTED','EXPIRED','INVALIDATED')",
            name="ck_policy_review_status",
        ),
    )
    for table in ("security_policy_versions", "policy_decisions"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION intriqo_reject_audit_mutation()"
        )
        op.execute(f"ALTER TABLE {table} ENABLE ALWAYS TRIGGER {table}_immutable")
    op.execute("""CREATE FUNCTION intriqo_guard_policy_review() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_OP = 'INSERT' THEN
        IF NEW.status != 'PENDING' OR NEW.reviewer_id IS NOT NULL OR NEW.reviewer_name IS NOT NULL OR NEW.reviewed_at IS NOT NULL OR NEW.expires_at <= NEW.created_at OR NEW.required_role NOT IN ('ADMIN','ANALYST') OR NEW.policy_generation < 0 THEN
          RAISE EXCEPTION 'review must start pending with a valid binding' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
      END IF;
      IF (to_jsonb(NEW) - ARRAY['status','reviewer_id','reviewer_name','reviewed_at']) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['status','reviewer_id','reviewer_name','reviewed_at']) THEN
        RAISE EXCEPTION 'review binding is immutable' USING ERRCODE='23514';
      END IF;
      IF OLD.status IN ('EXPIRED','INVALIDATED','REJECTED') OR
         (OLD.status='APPROVED' AND NEW.status NOT IN ('EXPIRED','INVALIDATED')) OR
         (OLD.status='PENDING' AND NEW.status NOT IN ('APPROVED','REJECTED','EXPIRED','INVALIDATED')) THEN
        RAISE EXCEPTION 'invalid review state transition' USING ERRCODE='23514';
      END IF;
      IF NEW.status IN ('APPROVED','REJECTED') AND (NEW.reviewer_id IS NULL OR NEW.reviewer_name IS NULL OR NEW.reviewed_at IS NULL OR NEW.reviewed_at >= NEW.expires_at) THEN
        RAISE EXCEPTION 'invalid review identity or time' USING ERRCODE='23514';
      END IF;
      IF OLD.status != 'PENDING' AND (NEW.reviewer_id IS DISTINCT FROM OLD.reviewer_id OR NEW.reviewer_name IS DISTINCT FROM OLD.reviewer_name OR NEW.reviewed_at IS DISTINCT FROM OLD.reviewed_at) THEN
        RAISE EXCEPTION 'reviewer identity is immutable' USING ERRCODE='23514';
      END IF;
      RETURN NEW;
    END; $$""")
    op.execute(
        "CREATE TRIGGER policy_review_guard BEFORE INSERT OR UPDATE ON policy_approvals FOR EACH ROW EXECUTE FUNCTION intriqo_guard_policy_review()"
    )
    op.execute("ALTER TABLE policy_approvals ENABLE ALWAYS TRIGGER policy_review_guard")
    op.execute(
        "CREATE TRIGGER policy_review_no_delete BEFORE DELETE OR TRUNCATE ON policy_approvals FOR EACH STATEMENT EXECUTE FUNCTION intriqo_reject_audit_mutation()"
    )
    op.execute("ALTER TABLE policy_approvals ENABLE ALWAYS TRIGGER policy_review_no_delete")


def downgrade():
    # Explicit owner-operated downgrade removes only the Phase 6 tables. Export
    # policy history first; the original audit trail and prior application data remain.
    op.drop_table("policy_approvals")
    op.execute("DROP FUNCTION intriqo_guard_policy_review()")
    op.drop_table("policy_decisions")
    op.drop_table("security_policy_state")
    op.drop_table("security_policy_versions")
