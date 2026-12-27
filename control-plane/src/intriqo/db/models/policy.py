"""Immutable policy versions/decisions and serialized one-shot review state."""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from intriqo.db.base import Base


class PolicyVersion(Base):
    __tablename__ = "security_policy_versions"
    version: Mapped[str] = mapped_column(String(128), primary_key=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    document: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PolicyState(Base):
    __tablename__ = "security_policy_state"
    policy_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    active_version: Mapped[str | None] = mapped_column(
        ForeignKey("security_policy_versions.version"), nullable=True
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PolicyDecisionRow(Base):
    __tablename__ = "policy_decisions"
    decision_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.finding_id"), nullable=False, index=True
    )
    proposal_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record: Mapped[dict] = mapped_column(JSONB, nullable=False)
    context_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PolicyApproval(Base):
    __tablename__ = "policy_approvals"
    approval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    decision_id: Mapped[str | None] = mapped_column(ForeignKey("policy_decisions.decision_id"))
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), nullable=False)
    proposal_id: Mapped[str] = mapped_column(String(128), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    context_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    required_role: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING")
    reviewer_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        Index("ix_policy_approvals_queue", "status", "required_role", "created_at"),
        UniqueConstraint(
            "finding_id",
            "proposal_id",
            "request_hash",
            "policy_hash",
            "context_hash",
            "policy_generation",
            name="uq_policy_review_binding",
        ),
        CheckConstraint(
            "status IN ('PENDING','APPROVED','REJECTED','EXPIRED','INVALIDATED')",
            name="ck_policy_review_status",
        ),
    )


class SandboxExecution(Base):
    """Append-only outcome and, on success, the redacted summary itself."""

    __tablename__ = "sandbox_executions"
    execution_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), nullable=False)
    decision_id: Mapped[str] = mapped_column(
        ForeignKey("policy_decisions.decision_id"), nullable=False
    )
    approval_id: Mapped[str | None] = mapped_column(
        ForeignKey("policy_approvals.approval_id"), index=True
    )
    proposal_id: Mapped[str] = mapped_column(String(128), nullable=False)
    binding_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        UniqueConstraint("finding_id", "proposal_id", name="uq_sandbox_execution_proposal"),
        CheckConstraint("pg_column_size(record) <= 8192", name="ck_sandbox_execution_size"),
    )
