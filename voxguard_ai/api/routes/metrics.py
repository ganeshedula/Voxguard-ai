"""Operational summary and timeseries metrics routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, or_, select

from voxguard_ai.api.auth import AuthenticatedUser, require_roles
from voxguard_ai.api.schemas import (
    MetricsSummaryResponse,
    TimeseriesMetricItem,
    TimeseriesMetricsResponse,
)
from voxguard_ai.database.models import (
    AuditResult,
    Call,
    CallStatus,
    HumanReview,
    InvariantCheck,
    OutboxEvent,
    Policy,
    PolicyVersion,
    ReviewStatus,
    Role,
    Severity,
    SystemMetric,
    Violation,
)

router = APIRouter(tags=["metrics"])


@router.get("/summary", response_model=MetricsSummaryResponse)
async def get_metrics_summary(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> MetricsSummaryResponse:
    """Return platform-wide audit, violation, invariant, review, and outbox summary metrics."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        total_calls = int((await session.scalar(select(func.count(Call.id)))) or 0)

        calls_by_status = {status_item.value: 0 for status_item in CallStatus}
        call_status_rows = (
            await session.execute(select(Call.status, func.count(Call.id)).group_by(Call.status))
        ).all()
        for call_status, count in call_status_rows:
            key = call_status.value if isinstance(call_status, CallStatus) else str(call_status)
            calls_by_status[key] = int(count)

        total_audits = int((await session.scalar(select(func.count(AuditResult.id)))) or 0)
        avg_risk_raw = await session.scalar(
            select(func.avg(AuditResult.risk_score)).where(AuditResult.risk_score.is_not(None))
        )
        average_risk_score = round(float(avg_risk_raw), 2) if avg_risk_raw is not None else 0.0

        total_violations = int((await session.scalar(select(func.count(Violation.id)))) or 0)

        violations_by_severity = {sev.value: 0 for sev in Severity}
        sev_rows = (
            await session.execute(
                select(Violation.severity, func.count(Violation.id)).group_by(Violation.severity)
            )
        ).all()
        for sev, count in sev_rows:
            key = sev.value if isinstance(sev, Severity) else str(sev)
            violations_by_severity[key] = int(count)

        policy_key_expr = func.coalesce(Policy.policy_key, "llm_contextual")
        policy_rows = (
            await session.execute(
                select(policy_key_expr, func.count(Violation.id))
                .select_from(Violation.__table__)
                .outerjoin(
                    PolicyVersion.__table__,
                    Violation.policy_version_id == PolicyVersion.id,
                )
                .outerjoin(Policy.__table__, PolicyVersion.policy_id == Policy.id)
                .group_by(policy_key_expr)
            )
        ).all()
        violations_by_policy = {str(policy_key): int(count) for policy_key, count in policy_rows}

        invariant_checks_total = int(
            (await session.scalar(select(func.count(InvariantCheck.id)))) or 0
        )
        invariant_failures_total = int(
            (
                await session.scalar(
                    select(func.count(InvariantCheck.id)).where(InvariantCheck.passed.is_(False))
                )
            )
            or 0
        )
        invariant_pass_rate = (
            round((invariant_checks_total - invariant_failures_total) / invariant_checks_total, 4)
            if invariant_checks_total > 0
            else 1.0
        )

        reviews_pending = int(
            (
                await session.scalar(
                    select(func.count(Violation.id))
                    .select_from(Violation.__table__)
                    .outerjoin(HumanReview.__table__, HumanReview.violation_id == Violation.id)
                    .where(
                        or_(
                            HumanReview.id.is_(None),
                            HumanReview.workflow_state != "RESOLVED",
                        )
                    )
                )
            )
            or 0
        )

        reviews_by_status = {r_status.value: 0 for r_status in ReviewStatus}
        review_rows = (
            await session.execute(
                select(HumanReview.status, func.count(HumanReview.id)).group_by(HumanReview.status)
            )
        ).all()
        for r_status, count in review_rows:
            key = r_status.value if isinstance(r_status, ReviewStatus) else str(r_status)
            reviews_by_status[key] = int(count)

        outbox_pending_count = int(
            (
                await session.scalar(
                    select(func.count(OutboxEvent.id)).where(OutboxEvent.published_at.is_(None))
                )
            )
            or 0
        )
        outbox_published_count = int(
            (
                await session.scalar(
                    select(func.count(OutboxEvent.id)).where(OutboxEvent.published_at.is_not(None))
                )
            )
            or 0
        )

    return MetricsSummaryResponse(
        total_calls=total_calls,
        calls_by_status=calls_by_status,
        total_audits=total_audits,
        average_risk_score=average_risk_score,
        total_violations=total_violations,
        violations_by_severity=violations_by_severity,
        violations_by_policy=violations_by_policy,
        invariant_checks_total=invariant_checks_total,
        invariant_failures_total=invariant_failures_total,
        invariant_pass_rate=invariant_pass_rate,
        reviews_pending=reviews_pending,
        reviews_by_status=reviews_by_status,
        outbox_pending_count=outbox_pending_count,
        outbox_published_count=outbox_published_count,
    )


@router.get("/timeseries", response_model=TimeseriesMetricsResponse)
async def get_metrics_timeseries(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
    metric_name: str | None = None,
    limit: int = 100,
) -> TimeseriesMetricsResponse:
    """Return recorded system metrics ordered newest-first."""
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 1000")

    cleaned_metric_name = (
        metric_name.strip() if metric_name is not None and metric_name.strip() != "" else None
    )

    count_stmt = select(func.count(SystemMetric.id))
    data_stmt = (
        select(SystemMetric)
        .order_by(SystemMetric.recorded_at.desc())
        .limit(limit)
    )
    if cleaned_metric_name is not None:
        count_stmt = count_stmt.where(SystemMetric.metric_name == cleaned_metric_name)
        data_stmt = data_stmt.where(SystemMetric.metric_name == cleaned_metric_name)

    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        total = int((await session.scalar(count_stmt)) or 0)
        rows = list((await session.scalars(data_stmt)).all())

    return TimeseriesMetricsResponse(
        items=[
            TimeseriesMetricItem(
                id=str(row.id),
                metric_name=row.metric_name,
                value=float(row.value),
                recorded_at=row.recorded_at,
            )
            for row in rows
        ],
        total=total,
    )
