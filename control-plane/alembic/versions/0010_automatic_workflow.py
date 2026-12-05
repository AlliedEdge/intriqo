"""Durable optional specialist workflows. Existing task/finding history is retained."""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "agent_workflows",
        sa.Column("workflow_id", sa.String(36), primary_key=True),
        sa.Column(
            "incident_id",
            sa.String(36),
            sa.ForeignKey("incidents.incident_id"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "event_id", sa.String(36), sa.ForeignKey("security_events.event_id"), nullable=False
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("revision = 1", name="workflow_revision_v1"),
        sa.CheckConstraint("max_attempts BETWEEN 1 AND 5", name="workflow_attempt_bound"),
        sa.CheckConstraint(
            "status IN ('ACTIVE','COMPLETED','PARTIAL','FAILED','CANCELLED','BLOCKED')",
            name="workflow_status",
        ),
    )
    op.create_index("ix_agent_workflows_status", "agent_workflows", ["status"])
    op.add_column("agent_tasks", sa.Column("workflow_id", sa.String(36), nullable=True))
    op.create_foreign_key(
        "task_workflow_fk", "agent_tasks", "agent_workflows", ["workflow_id"], ["workflow_id"]
    )
    op.create_index("ix_agent_tasks_workflow_id", "agent_tasks", ["workflow_id"])
    op.create_table(
        "agent_workflow_stages",
        sa.Column(
            "workflow_id",
            sa.String(36),
            sa.ForeignKey("agent_workflows.workflow_id"),
            primary_key=True,
        ),
        sa.Column("stage", sa.Integer(), primary_key=True),
        sa.Column("task_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column(
            "task_id",
            sa.String(36),
            sa.ForeignKey("agent_tasks.task_id"),
            nullable=True,
            unique=True,
        ),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("findings.finding_id"), nullable=True),
        sa.Column("prerequisites", postgresql.JSONB(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(128), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("stage BETWEEN 0 AND 3", name="workflow_stage_bound"),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name="workflow_stage_attempt_bound"),
        sa.CheckConstraint(
            "status IN ('PENDING','READY','RUNNING','SUCCESS','INCONCLUSIVE','PARTIAL','RETRYABLE_FAILURE','FAILED','CANCELLED','BLOCKED')",
            name="workflow_stage_status",
        ),
        sa.UniqueConstraint("workflow_id", "task_type", name="workflow_stage_type_unique"),
    )


def downgrade():
    # Refuse destructive downgrade of workflow history. Empty installations can
    # downgrade; populated installations should retain 0010 and disable admission.
    count = op.get_bind().execute(sa.text("SELECT count(*) FROM agent_workflows")).scalar()
    if count:
        raise RuntimeError("Workflow history exists; retain schema and disable automation")
    op.drop_table("agent_workflow_stages")
    op.drop_index("ix_agent_tasks_workflow_id", table_name="agent_tasks")
    op.drop_constraint("task_workflow_fk", "agent_tasks", type_="foreignkey")
    op.drop_column("agent_tasks", "workflow_id")
    op.drop_table("agent_workflows")
