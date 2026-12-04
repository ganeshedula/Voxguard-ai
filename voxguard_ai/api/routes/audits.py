"""Audit inspection routes."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import case, func, select
from sqlalchemy.orm import selectinload

from voxguard_ai.api.auth import AuthenticatedUser, require_roles
from voxguard_ai.api.schemas import (
    AuditJobDetail,
    AuditListResponse,
    AuditLogDetail,
    AuditResultDetail,
    AuditSummaryItem,
    CallAuditDetailResponse,
    HumanReviewSummary,
    InvariantCheckDetail,
    TurnDetail,
    ViolationDetail,
)
from voxguard_ai.database.models import (
    AuditJob,
    AuditLog,
    AuditResult,
    Call,
    CallStatus,
    HumanReview,
    InvariantCheck,
    Policy,
    PolicyVersion,
    Role,
    Severity,
    Violation,
)
from voxguard_ai.ingestion.schemas import CallDetailResponse, TranscriptTurnInput

router = APIRouter(tags=["audits"])


def parse_optional_bool(raw: str | None, *, field_name: str) -> bool | None:
    if raw is None or raw.strip() == "":
        return None
    normalized = raw.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    raise HTTPException(status_code=422, detail=f"invalid boolean for {field_name}")


def parse_optional_int(
    raw: str | None, *, field_name: str, minimum: int, maximum: int
) -> int | None:
    if raw is None or raw.strip() == "":
        return None
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid integer for {field_name}") from exc
    if not minimum <= value <= maximum:
        raise HTTPException(
            status_code=422, detail=f"{field_name} must be between {minimum} and {maximum}"
        )
    return value


def parse_optional_call_status(raw: str | None) -> CallStatus | None:
    if raw is None or raw.strip() == "":
        return None
    try:
        return CallStatus(raw.strip().upper())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid call status filter") from exc


def to_human_review_summary(review: HumanReview | None) -> HumanReviewSummary | None:
    if review is None:
        return None
    return HumanReviewSummary(
        id=str(review.id),
        status=review.status,
        workflow_state=review.workflow_state,
        reviewer_id=review.reviewer_id,
        assigned_to=review.assigned_to,
        comments=review.comments,
        reviewed_at=review.reviewed_at,
        updated_at=review.updated_at,
    )


def to_violation_detail(
    violation: Violation,
    policy_key: str | None,
    policy_version: int | None,
    review: HumanReview | None,
) -> ViolationDetail:
    return ViolationDetail(
        id=str(violation.id),
        audit_result_id=str(violation.audit_result_id),
        policy_version_id=str(violation.policy_version_id)
        if violation.policy_version_id is not None
        else None,
        policy_key=policy_key,
        policy_version=policy_version,
        rule_key=violation.rule_key,
        detector_source=violation.detector_source,
        severity=violation.severity,
        turn_id=str(violation.turn_id) if violation.turn_id is not None else None,
        turn_sequence=violation.turn_sequence,
        evidence=violation.evidence,
        evidence_metadata=violation.evidence_metadata or {},
        explanation=violation.explanation,
        suppressed=violation.suppressed,
        created_at=violation.created_at,
        human_review=to_human_review_summary(review),
    )


@router.get("", response_model=AuditListResponse)
async def list_audits(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    has_violations: str | None = None,
    min_risk_score: str | None = None,
) -> AuditListResponse:
    """List audit jobs with call status, risk scores, violation counts, and invariant health."""
    if not 1 <= limit <= 100 or offset < 0:
        raise HTTPException(
            status_code=422, detail="limit must be 1-100 and offset must be non-negative"
        )
    parsed_status = parse_optional_call_status(status)
    parsed_has_violations = parse_optional_bool(has_violations, field_name="has_violations")
    parsed_min_risk = parse_optional_int(
        min_risk_score, field_name="min_risk_score", minimum=0, maximum=100
    )

    v_sub = (
        select(
            Violation.audit_result_id.label("audit_result_id"),
            func.count(Violation.id).label("violation_count"),
            func.count(case((Violation.severity == Severity.CRITICAL, 1))).label("critical_count"),
        )
        .group_by(Violation.audit_result_id)
        .subquery()
    )
    inv_sub = (
        select(
            InvariantCheck.audit_job_id.label("audit_job_id"),
            func.count(InvariantCheck.id).label("fail_count"),
        )
        .where(InvariantCheck.passed.is_(False))
        .group_by(InvariantCheck.audit_job_id)
        .subquery()
    )

    v_count_expr = func.coalesce(v_sub.c.violation_count, 0)
    c_count_expr = func.coalesce(v_sub.c.critical_count, 0)
    inv_fail_expr = func.coalesce(inv_sub.c.fail_count, 0)

    filters = []
    if parsed_status is not None:
        filters.append(Call.status == parsed_status)
    if parsed_has_violations is True:
        filters.append(v_count_expr > 0)
    elif parsed_has_violations is False:
        filters.append(v_count_expr == 0)
    if parsed_min_risk is not None:
        filters.append(AuditResult.risk_score >= parsed_min_risk)

    from_clause = (
        AuditJob.__table__.join(Call.__table__, AuditJob.call_id == Call.id)
        .outerjoin(AuditResult.__table__, AuditResult.audit_job_id == AuditJob.id)
        .outerjoin(v_sub, v_sub.c.audit_result_id == AuditResult.id)
        .outerjoin(inv_sub, inv_sub.c.audit_job_id == AuditJob.id)
    )

    count_stmt = select(func.count(AuditJob.id)).select_from(from_clause)
    if filters:
        count_stmt = count_stmt.where(*filters)

    data_stmt = (
        select(
            AuditJob.id.label("audit_job_id"),
            Call.id.label("call_id"),
            Call.status.label("call_status"),
            AuditJob.status.label("job_status"),
            AuditResult.risk_score.label("risk_score"),
            v_count_expr.label("violation_count"),
            c_count_expr.label("critical_count"),
            (inv_fail_expr == 0).label("invariants_passed"),
            AuditJob.created_at.label("created_at"),
        )
        .select_from(from_clause)
        .order_by(AuditJob.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if filters:
        data_stmt = data_stmt.where(*filters)

    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        total = int((await session.scalar(count_stmt)) or 0)
        rows = (await session.execute(data_stmt)).all()

    items = [
        AuditSummaryItem(
            audit_job_id=str(row.audit_job_id),
            call_id=str(row.call_id),
            call_status=CallStatus(row.call_status),
            job_status=row.job_status,
            risk_score=row.risk_score,
            violation_count=int(row.violation_count),
            critical_count=int(row.critical_count),
            invariants_passed=bool(row.invariants_passed),
            created_at=row.created_at,
        )
        for row in rows
    ]
    return AuditListResponse(items=items, total=total)


@router.get("/calls/{call_id}", response_model=CallAuditDetailResponse)
async def get_call_audit_detail(
    call_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> CallAuditDetailResponse:
    """Return full call transcript, audit job/result, violations, invariant checks, and logs."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        call = await session.scalar(
            select(Call).where(Call.id == call_id).options(selectinload(Call.turns))
        )
        if call is None:
            raise HTTPException(status_code=404, detail="call not found")

        ordered_turns = sorted(call.turns, key=lambda item: item.sequence_number)

        audit_job = await session.scalar(
            select(AuditJob)
            .where(AuditJob.call_id == call_id)
            .order_by(AuditJob.created_at.desc())
            .limit(1)
        )

        audit_result: AuditResult | None = None
        invariant_checks: list[InvariantCheck] = []
        violation_rows: list[tuple[Violation, str | None, int | None, HumanReview | None]] = []

        if audit_job is not None:
            audit_result = await session.scalar(
                select(AuditResult).where(AuditResult.audit_job_id == audit_job.id)
            )
            invariant_checks = list(
                (
                    await session.scalars(
                        select(InvariantCheck)
                        .where(InvariantCheck.audit_job_id == audit_job.id)
                        .order_by(
                            InvariantCheck.created_at.asc(),
                            InvariantCheck.invariant_key.asc(),
                        )
                    )
                ).all()
            )

        if audit_result is not None:
            rows = (
                await session.execute(
                    select(
                        Violation,
                        Policy.policy_key,
                        PolicyVersion.version,
                        HumanReview,
                    )
                    .outerjoin(
                        PolicyVersion,
                        Violation.policy_version_id == PolicyVersion.id,
                    )
                    .outerjoin(Policy, PolicyVersion.policy_id == Policy.id)
                    .outerjoin(HumanReview, HumanReview.violation_id == Violation.id)
                    .where(Violation.audit_result_id == audit_result.id)
                    .order_by(
                        Violation.turn_sequence.asc().nulls_last(),
                        Violation.created_at.asc(),
                    )
                )
            ).all()
            violation_rows = [(row[0], row[1], row[2], row[3]) for row in rows]

        audit_logs = list(
            (
                await session.scalars(
                    select(AuditLog)
                    .where(AuditLog.call_id == call_id)
                    .order_by(AuditLog.created_at.asc())
                )
            ).all()
        )

    return CallAuditDetailResponse(
        call=CallDetailResponse(
            id=str(call.id),
            status=call.status,
            idempotency_key=call.idempotency_key,
            event_published=call.event_published_at is not None,
            duplicate=False,
            created_at=call.created_at,
            audio_metadata=call.audio_metadata,
            turns=[
                TranscriptTurnInput(
                    speaker=turn.speaker,
                    content=turn.original_content,
                    timestamp=turn.occurred_at,
                )
                for turn in ordered_turns
            ],
        ),
        turns=[
            TurnDetail(
                id=str(turn.id),
                sequence_number=turn.sequence_number,
                speaker=turn.speaker,
                occurred_at=turn.occurred_at,
                original_content=turn.original_content,
                normalized_content=turn.normalized_content,
            )
            for turn in ordered_turns
        ],
        audit_job=(
            AuditJobDetail(
                id=str(audit_job.id),
                status=audit_job.status,
                attempt_count=audit_job.attempt_count,
                created_at=audit_job.created_at,
            )
            if audit_job is not None
            else None
        ),
        audit_result=(
            AuditResultDetail(
                id=str(audit_result.id),
                risk_score=audit_result.risk_score,
                policy_snapshot=audit_result.policy_snapshot or {},
                deterministic_summary=audit_result.deterministic_summary or {},
                llm_summary=audit_result.llm_summary,
            )
            if audit_result is not None
            else None
        ),
        violations=[
            to_violation_detail(violation, policy_key, policy_version, review)
            for violation, policy_key, policy_version, review in violation_rows
        ],
        invariant_checks=[
            InvariantCheckDetail(
                id=str(check.id),
                invariant_key=check.invariant_key,
                passed=check.passed,
                details=check.details or {},
                created_at=check.created_at,
            )
            for check in invariant_checks
        ],
        audit_logs=[
            AuditLogDetail(
                id=str(entry.id),
                event_type=entry.event_type,
                payload=entry.payload or {},
                created_at=entry.created_at,
            )
            for entry in audit_logs
        ],
    )
