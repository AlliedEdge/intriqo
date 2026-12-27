"""Bind approval decisions and persist append-only sandbox executions.

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("policy_approvals", sa.Column("decision_id", sa.String(36)))
    op.create_foreign_key(
        "fk_policy_approvals_decision",
        "policy_approvals",
        "policy_decisions",
        ["decision_id"],
        ["decision_id"],
    )
    # Prior releases kept the originating decision in the immutable request audit.
    op.execute("ALTER TABLE policy_approvals DISABLE TRIGGER policy_review_guard")
    op.execute("""
        UPDATE policy_approvals AS approval
        SET decision_id = decision.decision_id
        FROM audit_logs AS audit JOIN policy_decisions AS decision
            ON decision.decision_id = audit.extra->>'decision_id'
        WHERE audit.action = 'POLICY_APPROVAL_REQUESTED'
            AND audit.resource_type = 'security_policy'
            AND audit.resource_id = approval.approval_id
            AND decision.finding_id = approval.finding_id
            AND decision.proposal_id = approval.proposal_id
            AND decision.request_hash = approval.request_hash
            AND decision.record->>'policy_hash' = approval.policy_hash
            AND decision.record->>'context_hash' = approval.context_hash
            AND decision.record->>'policy_generation' = approval.policy_generation::text
    """)
    op.execute("ALTER TABLE policy_approvals ENABLE ALWAYS TRIGGER policy_review_guard")
    op.create_index(
        "ix_policy_approvals_queue", "policy_approvals", ["status", "required_role", "created_at"]
    )
    op.create_table(
        "sandbox_executions",
        sa.Column("execution_id", sa.String(36), primary_key=True),
        sa.Column(
            "finding_id", sa.String(36), sa.ForeignKey("findings.finding_id"), nullable=False
        ),
        sa.Column(
            "decision_id",
            sa.String(36),
            sa.ForeignKey("policy_decisions.decision_id"),
            nullable=False,
        ),
        sa.Column("approval_id", sa.String(36), sa.ForeignKey("policy_approvals.approval_id")),
        sa.Column("proposal_id", sa.String(128), nullable=False),
        sa.Column("binding_hash", sa.String(64), nullable=False),
        sa.Column("record", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("finding_id", "proposal_id", name="uq_sandbox_execution_proposal"),
        sa.CheckConstraint("pg_column_size(record) <= 8192", name="ck_sandbox_execution_size"),
    )
    op.create_index("ix_sandbox_executions_approval_id", "sandbox_executions", ["approval_id"])
    op.execute("""
        CREATE TRIGGER sandbox_executions_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON sandbox_executions FOR EACH STATEMENT EXECUTE FUNCTION intriqo_reject_audit_mutation()
    """)
    op.execute("ALTER TABLE sandbox_executions ENABLE ALWAYS TRIGGER sandbox_executions_immutable")


def downgrade():
    op.drop_table("sandbox_executions")
    op.drop_index("ix_policy_approvals_queue", table_name="policy_approvals")
    op.drop_constraint("fk_policy_approvals_decision", "policy_approvals", type_="foreignkey")
    op.drop_column("policy_approvals", "decision_id")
