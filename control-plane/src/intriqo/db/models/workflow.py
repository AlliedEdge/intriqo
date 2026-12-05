"""Small persisted specialist sequence; execution remains in agent_tasks."""

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from intriqo.db.base import Base


def now():
    return datetime.now(timezone.utc)


class Workflow(Base):
    __tablename__ = "agent_workflows"
    workflow_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.incident_id"), unique=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("security_events.event_id"))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", index=True)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    reason: Mapped[str] = mapped_column(String(128), default="AUTHORIZED_EVENT")
    __table_args__ = (
        CheckConstraint("revision = 1", name="workflow_revision_v1"),
        CheckConstraint("max_attempts BETWEEN 1 AND 5", name="workflow_attempt_bound"),
        CheckConstraint(
            "status IN ('ACTIVE','COMPLETED','PARTIAL','FAILED','CANCELLED','BLOCKED')",
            name="workflow_status",
        ),
    )


class WorkflowStage(Base):
    __tablename__ = "agent_workflow_stages"
    workflow_id: Mapped[str] = mapped_column(
        ForeignKey("agent_workflows.workflow_id"), primary_key=True
    )
    stage: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), default="PENDING")
    task_id: Mapped[str | None] = mapped_column(
        ForeignKey("agent_tasks.task_id"), nullable=True, unique=True
    )
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("findings.finding_id"), nullable=True)
    # Immutable accepted finding IDs used when the stage becomes ready.
    prerequisites: Mapped[list] = mapped_column(JSONB, default=list)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(128), default="WAITING_FOR_PREREQUISITES")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (
        CheckConstraint("stage BETWEEN 0 AND 3", name="workflow_stage_bound"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="workflow_stage_attempt_bound"),
        CheckConstraint(
            "status IN ('PENDING','READY','RUNNING','SUCCESS','INCONCLUSIVE','PARTIAL','RETRYABLE_FAILURE','FAILED','CANCELLED','BLOCKED')",
            name="workflow_stage_status",
        ),
        UniqueConstraint("workflow_id", "task_type", name="workflow_stage_type_unique"),
    )
