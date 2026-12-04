"""Pydantic API contracts for auth, audits, policies, human reviews, and metrics."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from voxguard_ai.database.models import CallStatus, ReviewStatus, Role, Severity, Speaker
from voxguard_ai.ingestion.schemas import CallDetailResponse
from voxguard_ai.safety.schemas import PolicyConfiguration

# ---------------------------------------------------------------------------
# Auth & RBAC
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserPrincipalResponse(BaseModel):
    id: str
    username: str
    role: Role
    is_active: bool


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserPrincipalResponse


class UserResponse(UserPrincipalResponse):
    created_at: datetime


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=1, max_length=256)
    role: Role


class UserListResponse(BaseModel):
    items: list[UserResponse]
    total: int


# ---------------------------------------------------------------------------
# Audits
# ---------------------------------------------------------------------------


class AuditSummaryItem(BaseModel):
    audit_job_id: str
    call_id: str
    call_status: CallStatus
    job_status: str
    risk_score: int | None
    violation_count: int
    critical_count: int
    invariants_passed: bool
    created_at: datetime


class AuditListResponse(BaseModel):
    items: list[AuditSummaryItem]
    total: int


class TurnDetail(BaseModel):
    id: str
    sequence_number: int
    speaker: Speaker
    occurred_at: datetime | None
    original_content: str
    normalized_content: str


class AuditJobDetail(BaseModel):
    id: str
    status: str
    attempt_count: int
    created_at: datetime


class AuditResultDetail(BaseModel):
    id: str
    risk_score: int | None
    policy_snapshot: dict[str, Any]
    deterministic_summary: dict[str, Any]
    llm_summary: dict[str, Any] | None


class HumanReviewSummary(BaseModel):
    id: str
    status: ReviewStatus
    workflow_state: str
    reviewer_id: str
    assigned_to: str | None
    comments: str | None
    reviewed_at: datetime | None
    updated_at: datetime


class ViolationDetail(BaseModel):
    id: str
    audit_result_id: str
    policy_version_id: str | None
    policy_key: str | None
    policy_version: int | None
    rule_key: str | None
    detector_source: str
    severity: Severity
    turn_id: str | None
    turn_sequence: int | None
    evidence: str
    evidence_metadata: dict[str, Any]
    explanation: str
    suppressed: bool
    created_at: datetime
    human_review: HumanReviewSummary | None = None


class InvariantCheckDetail(BaseModel):
    id: str
    invariant_key: str
    passed: bool
    details: dict[str, Any]
    created_at: datetime


class AuditLogDetail(BaseModel):
    id: str
    event_type: str
    payload: dict[str, Any]
    created_at: datetime


class CallAuditDetailResponse(BaseModel):
    call: CallDetailResponse
    turns: list[TurnDetail]
    audit_job: AuditJobDetail | None
    audit_result: AuditResultDetail | None
    violations: list[ViolationDetail]
    invariant_checks: list[InvariantCheckDetail]
    audit_logs: list[AuditLogDetail]


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------


class PolicyVersionDetail(BaseModel):
    id: str
    version: int
    configuration: dict[str, Any]
    created_at: datetime


class PolicySummary(BaseModel):
    id: str
    policy_key: str
    name: str
    enabled: bool
    latest_version: int
    latest_version_id: str
    configuration: dict[str, Any]
    version_count: int
    updated_at: datetime


class PolicyDetail(PolicySummary):
    versions: list[PolicyVersionDetail]


class PolicyListResponse(BaseModel):
    items: list[PolicySummary]
    total: int


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_key: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    name: str = Field(min_length=1, max_length=255)
    enabled: bool = True
    configuration: PolicyConfiguration

    @field_validator("name")
    @classmethod
    def reject_blank_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("name must not be blank")
        return value.strip()


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    enabled: bool | None = None

    @field_validator("name")
    @classmethod
    def reject_blank_name(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("name must not be blank")
        return value.strip() if value is not None else None


class PolicyVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    configuration: PolicyConfiguration


# ---------------------------------------------------------------------------
# Human Reviews
# ---------------------------------------------------------------------------


class ReviewItemResponse(BaseModel):
    violation: ViolationDetail
    call_id: str
    audit_job_id: str
    review: HumanReviewSummary | None


class ReviewListResponse(BaseModel):
    items: list[ReviewItemResponse]
    total: int


class ReviewDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: ReviewStatus
    comments: str | None = Field(default=None, max_length=4000)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


class MetricsSummaryResponse(BaseModel):
    total_calls: int
    calls_by_status: dict[str, int]
    total_audits: int
    average_risk_score: float
    total_violations: int
    violations_by_severity: dict[str, int]
    violations_by_policy: dict[str, int]
    invariant_checks_total: int
    invariant_failures_total: int
    invariant_pass_rate: float
    reviews_pending: int
    reviews_by_status: dict[str, int]
    outbox_pending_count: int
    outbox_published_count: int


class TimeseriesMetricItem(BaseModel):
    id: str
    metric_name: str
    value: float
    recorded_at: datetime


class TimeseriesMetricsResponse(BaseModel):
    items: list[TimeseriesMetricItem]
    total: int


__all__ = [
    "AuditJobDetail",
    "AuditListResponse",
    "AuditLogDetail",
    "AuditResultDetail",
    "AuditSummaryItem",
    "CallAuditDetailResponse",
    "HumanReviewSummary",
    "InvariantCheckDetail",
    "LoginRequest",
    "LoginResponse",
    "MetricsSummaryResponse",
    "PolicyCreateRequest",
    "PolicyDetail",
    "PolicyListResponse",
    "PolicySummary",
    "PolicyUpdateRequest",
    "PolicyVersionCreateRequest",
    "PolicyVersionDetail",
    "ReviewDecisionRequest",
    "ReviewItemResponse",
    "ReviewListResponse",
    "TimeseriesMetricItem",
    "TimeseriesMetricsResponse",
    "TurnDetail",
    "UUID",
    "UserCreateRequest",
    "UserListResponse",
    "UserPrincipalResponse",
    "UserResponse",
    "ViolationDetail",
]
