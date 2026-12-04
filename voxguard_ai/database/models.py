"""Relational persistence models for the VoxGuard audit lifecycle."""

from __future__ import annotations

import enum
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all persisted VoxGuard records."""


class Timestamped:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CallStatus(enum.StrEnum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Speaker(enum.StrEnum):
    CUSTOMER = "CUSTOMER"
    AI_AGENT = "AI_AGENT"
    HUMAN_AGENT = "HUMAN_AGENT"
    SYSTEM = "SYSTEM"


class Severity(enum.StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ReviewStatus(enum.StrEnum):
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_INVESTIGATION = "NEEDS_INVESTIGATION"


class Role(enum.StrEnum):
    ADMIN = "ADMIN"
    REVIEWER = "REVIEWER"
    OPERATOR = "OPERATOR"
    VIEWER = "VIEWER"


class User(Base, Timestamped):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[Role] = mapped_column(Enum(Role, native_enum=False))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())


class Call(Base, Timestamped):
    __tablename__ = "calls"
    __table_args__ = (Index("ix_calls_status_created_at", "status", "created_at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    status: Mapped[CallStatus] = mapped_column(
        Enum(CallStatus, native_enum=False), default=CallStatus.PENDING
    )
    original_transcript: Mapped[dict] = mapped_column(JSONB)
    audio_metadata: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    event_published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    turns: Mapped[list[ConversationTurn]] = relationship(
        back_populates="call", cascade="all, delete-orphan"
    )


class ConversationTurn(Base, Timestamped):
    __tablename__ = "conversation_turns"
    __table_args__ = (UniqueConstraint("call_id", "sequence_number"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    call_id: Mapped[UUID] = mapped_column(ForeignKey("calls.id", ondelete="RESTRICT"), index=True)
    sequence_number: Mapped[int] = mapped_column(Integer)
    speaker: Mapped[Speaker] = mapped_column(Enum(Speaker, native_enum=False))
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    original_content: Mapped[str] = mapped_column(Text)
    normalized_content: Mapped[str] = mapped_column(Text)
    call: Mapped[Call] = relationship(back_populates="turns")


class Policy(Base, Timestamped):
    __tablename__ = "policies"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    policy_key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(255))
    enabled: Mapped[bool] = mapped_column(default=True)


class PolicyVersion(Base, Timestamped):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    policy_id: Mapped[UUID] = mapped_column(ForeignKey("policies.id", ondelete="RESTRICT"))
    version: Mapped[int] = mapped_column(Integer)
    configuration: Mapped[dict] = mapped_column(JSONB)


class AuditJob(Base, Timestamped):
    __tablename__ = "audit_jobs"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    call_id: Mapped[UUID] = mapped_column(ForeignKey("calls.id", ondelete="RESTRICT"), index=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING")
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)


class AuditResult(Base, Timestamped):
    __tablename__ = "audit_results"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    audit_job_id: Mapped[UUID] = mapped_column(
        ForeignKey("audit_jobs.id", ondelete="RESTRICT"), unique=True
    )
    policy_version_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("policy_versions.id"), nullable=True
    )
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    policy_snapshot: Mapped[dict] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    deterministic_summary: Mapped[dict] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    llm_summary: Mapped[dict | None] = mapped_column(JSONB, nullable=True)


class Violation(Base, Timestamped):
    __tablename__ = "violations"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    audit_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("audit_results.id", ondelete="RESTRICT"), index=True
    )
    policy_version_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("policy_versions.id"), nullable=True
    )
    turn_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("conversation_turns.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    turn_sequence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detector_source: Mapped[str] = mapped_column(
        String(32), default="DETERMINISTIC", server_default="DETERMINISTIC"
    )
    rule_key: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, native_enum=False))
    evidence: Mapped[str] = mapped_column(Text)
    evidence_metadata: Mapped[dict] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    explanation: Mapped[str] = mapped_column(Text)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    turn: Mapped[ConversationTurn | None] = relationship()


class InvariantCheck(Base, Timestamped):
    __tablename__ = "invariant_checks"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    audit_job_id: Mapped[UUID] = mapped_column(
        ForeignKey("audit_jobs.id", ondelete="RESTRICT"), index=True
    )
    invariant_key: Mapped[str] = mapped_column(String(64))
    passed: Mapped[bool] = mapped_column()
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


class HumanReview(Base, Timestamped):
    __tablename__ = "human_reviews"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    violation_id: Mapped[UUID] = mapped_column(
        ForeignKey("violations.id", ondelete="RESTRICT"), unique=True
    )
    status: Mapped[ReviewStatus] = mapped_column(Enum(ReviewStatus, native_enum=False))
    reviewer_id: Mapped[str] = mapped_column(String(128))
    assigned_to: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    workflow_state: Mapped[str] = mapped_column(
        String(32), default="OPEN", server_default="OPEN"
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    comments: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    call_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("calls.id", ondelete="RESTRICT"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    payload: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SystemMetric(Base):
    __tablename__ = "system_metrics"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    metric_name: Mapped[str] = mapped_column(String(128), index=True)
    value: Mapped[float] = mapped_column()
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class OutboxEvent(Base, Timestamped):
    """Durable event record preventing loss between database commit and Redis publish."""

    __tablename__ = "outbox_events"
    __table_args__ = (
        Index(
            "ix_outbox_events_unpublished_next",
            "published_at",
            "next_attempt_at",
            "created_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    call_id: Mapped[UUID] = mapped_column(ForeignKey("calls.id", ondelete="RESTRICT"), index=True)
    event_type: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSONB)
    stream_message_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
