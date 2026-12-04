"""Human review queue, claim, and decision routes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard_ai.api.auth import AuthenticatedUser, require_roles
from voxguard_ai.api.routes.audits import to_human_review_summary, to_violation_detail
from voxguard_ai.api.schemas import (
    ReviewDecisionRequest,
    ReviewItemResponse,
    ReviewListResponse,
)
from voxguard_ai.database.models import (
    AuditJob,
    AuditLog,
    AuditResult,
    HumanReview,
    Policy,
    PolicyVersion,
    ReviewStatus,
    Role,
    Severity,
    Violation,
)

router = APIRouter(tags=["reviews"])


def _parse_severity(raw: str | None) -> Severity | None:
    if raw is None or raw.strip() == "":
        return None
    try:
        return Severity(raw.strip().upper())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid severity filter") from exc


def _build_review_status_clause(raw: str | None):
    if raw is None or raw.strip() == "":
        return None
    normalized = raw.strip().upper()
    if normalized in {"OPEN", "UNREVIEWED"}:
        return or_(HumanReview.id.is_(None), HumanReview.workflow_state == "OPEN")
    if normalized in {"IN_REVIEW", "RESOLVED"}:
        return HumanReview.workflow_state == normalized
    try:
        review_status = ReviewStatus(normalized)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid review_status filter") from exc
    return HumanReview.status == review_status


async def _fetch_review_item(
    session: AsyncSession, violation_id: UUID
) -> ReviewItemResponse | None:
    row = (
        await session.execute(
            select(
                Violation,
                AuditJob.call_id,
                AuditJob.id.label("audit_job_id"),
                Policy.policy_key,
                PolicyVersion.version,
                HumanReview,
            )
            .join(AuditResult, Violation.audit_result_id == AuditResult.id)
            .join(AuditJob, AuditResult.audit_job_id == AuditJob.id)
            .outerjoin(PolicyVersion, Violation.policy_version_id == PolicyVersion.id)
            .outerjoin(Policy, PolicyVersion.policy_id == Policy.id)
            .outerjoin(HumanReview, HumanReview.violation_id == Violation.id)
            .where(Violation.id == violation_id)
        )
    ).first()
    if row is None:
        return None
    violation, call_id, audit_job_id, policy_key, policy_version, review = row
    return ReviewItemResponse(
        violation=to_violation_detail(violation, policy_key, policy_version, review),
        call_id=str(call_id),
        audit_job_id=str(audit_job_id),
        review=to_human_review_summary(review),
    )


@router.get("", response_model=ReviewListResponse)
async def list_reviews(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
    limit: int = 50,
    offset: int = 0,
    review_status: str | None = None,
    severity: str | None = None,
    detector_source: str | None = None,
) -> ReviewListResponse:
    """List violations and their human-review status with optional filtering."""
    if not 1 <= limit <= 100 or offset < 0:
        raise HTTPException(
            status_code=422, detail="limit must be 1-100 and offset must be non-negative"
        )

    parsed_severity = _parse_severity(severity)
    review_clause = _build_review_status_clause(review_status)
    parsed_source = (
        detector_source.strip().upper()
        if detector_source is not None and detector_source.strip() != ""
        else None
    )

    filters = []
    if parsed_severity is not None:
        filters.append(Violation.severity == parsed_severity)
    if parsed_source is not None:
        filters.append(Violation.detector_source == parsed_source)
    if review_clause is not None:
        filters.append(review_clause)

    from_clause = (
        Violation.__table__.join(
            AuditResult.__table__, Violation.audit_result_id == AuditResult.id
        )
        .join(AuditJob.__table__, AuditResult.audit_job_id == AuditJob.id)
        .outerjoin(PolicyVersion.__table__, Violation.policy_version_id == PolicyVersion.id)
        .outerjoin(Policy.__table__, PolicyVersion.policy_id == Policy.id)
        .outerjoin(HumanReview.__table__, HumanReview.violation_id == Violation.id)
    )

    count_stmt = select(func.count(Violation.id)).select_from(from_clause)
    if filters:
        count_stmt = count_stmt.where(*filters)

    data_stmt = (
        select(
            Violation,
            AuditJob.call_id,
            AuditJob.id.label("audit_job_id"),
            Policy.policy_key,
            PolicyVersion.version,
            HumanReview,
        )
        .select_from(from_clause)
        .order_by(Violation.created_at.desc())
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
        ReviewItemResponse(
            violation=to_violation_detail(
                row[0], row[3], row[4], row[5]
            ),
            call_id=str(row[1]),
            audit_job_id=str(row[2]),
            review=to_human_review_summary(row[5]),
        )
        for row in rows
    ]
    return ReviewListResponse(items=items, total=total)


@router.get("/{violation_id}", response_model=ReviewItemResponse)
async def get_review(
    violation_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> ReviewItemResponse:
    """Retrieve a single violation and its human-review state."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        item = await _fetch_review_item(session, violation_id)
        if item is None:
            raise HTTPException(status_code=404, detail="violation not found")
        return item


@router.post("/{violation_id}/claim", response_model=ReviewItemResponse)
async def claim_review(
    violation_id: UUID,
    request: Request,
    current_user: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN, Role.REVIEWER))],
) -> ReviewItemResponse:
    """Claim an open violation for human review (ADMIN or REVIEWER)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        violation = await session.scalar(
            select(Violation).where(Violation.id == violation_id).with_for_update()
        )
        if violation is None:
            raise HTTPException(status_code=404, detail="violation not found")

        audit_job = await session.scalar(
            select(AuditJob)
            .join(AuditResult, AuditResult.audit_job_id == AuditJob.id)
            .where(AuditResult.id == violation.audit_result_id)
        )
        if audit_job is None:
            raise HTTPException(status_code=404, detail="audit job not found")

        review = await session.scalar(
            select(HumanReview).where(HumanReview.violation_id == violation_id).with_for_update()
        )
        if review is not None:
            if review.workflow_state == "RESOLVED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Review is already resolved",
                )
            if (
                review.assigned_to is not None
                and review.assigned_to != current_user.username
                and current_user.role != Role.ADMIN
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Violation is already claimed by {review.assigned_to}",
                )
            review.status = ReviewStatus.NEEDS_INVESTIGATION
            review.workflow_state = "IN_REVIEW"
            review.assigned_to = current_user.username
            review.reviewer_id = current_user.username
        else:
            review = HumanReview(
                violation_id=violation.id,
                status=ReviewStatus.NEEDS_INVESTIGATION,
                workflow_state="IN_REVIEW",
                assigned_to=current_user.username,
                reviewer_id=current_user.username,
            )
            session.add(review)
        await session.flush()

        session.add(
            AuditLog(
                call_id=audit_job.call_id,
                event_type="human_review.claimed",
                payload={
                    "violation_id": str(violation.id),
                    "review_id": str(review.id),
                    "assigned_to": current_user.username,
                    "role": current_user.role.value,
                },
            )
        )
        await session.commit()
        item = await _fetch_review_item(session, violation_id)
        assert item is not None
        return item


@router.post("/{violation_id}/decision", response_model=ReviewItemResponse)
async def decide_review(
    violation_id: UUID,
    payload: ReviewDecisionRequest,
    request: Request,
    current_user: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN, Role.REVIEWER))],
) -> ReviewItemResponse:
    """Submit a human-review decision (ADMIN or REVIEWER), enforcing non-suppression."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        violation = await session.scalar(
            select(Violation).where(Violation.id == violation_id).with_for_update()
        )
        if violation is None:
            raise HTTPException(status_code=404, detail="violation not found")

        if (
            payload.status == ReviewStatus.FALSE_POSITIVE
            and violation.detector_source == "DETERMINISTIC"
            and violation.severity == Severity.CRITICAL
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Deterministic CRITICAL findings cannot be suppressed as FALSE_POSITIVE",
            )

        audit_job = await session.scalar(
            select(AuditJob)
            .join(AuditResult, AuditResult.audit_job_id == AuditJob.id)
            .where(AuditResult.id == violation.audit_result_id)
        )
        if audit_job is None:
            raise HTTPException(status_code=404, detail="audit job not found")

        now = datetime.now(UTC)
        workflow_state = (
            "RESOLVED"
            if payload.status in (ReviewStatus.CONFIRMED, ReviewStatus.FALSE_POSITIVE)
            else "IN_REVIEW"
        )

        review = await session.scalar(
            select(HumanReview).where(HumanReview.violation_id == violation_id).with_for_update()
        )
        if review is not None:
            review.status = payload.status
            review.comments = payload.comments
            review.reviewer_id = current_user.username
            review.assigned_to = review.assigned_to or current_user.username
            review.reviewed_at = now
            review.workflow_state = workflow_state
        else:
            review = HumanReview(
                violation_id=violation.id,
                status=payload.status,
                comments=payload.comments,
                reviewer_id=current_user.username,
                assigned_to=current_user.username,
                reviewed_at=now,
                workflow_state=workflow_state,
            )
            session.add(review)
        await session.flush()

        session.add(
            AuditLog(
                call_id=audit_job.call_id,
                event_type="human_review.decided",
                payload={
                    "violation_id": str(violation.id),
                    "review_id": str(review.id),
                    "status": payload.status.value,
                    "workflow_state": workflow_state,
                    "reviewer_id": current_user.username,
                },
            )
        )
        await session.commit()
        item = await _fetch_review_item(session, violation_id)
        assert item is not None
        return item
