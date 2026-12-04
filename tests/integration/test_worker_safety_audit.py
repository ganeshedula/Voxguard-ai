"""Integration tests for StreamWorker end-to-end safety audit persistence and idempotency."""

from __future__ import annotations

from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import (
    AuditJob,
    AuditLog,
    AuditResult,
    Call,
    CallStatus,
    InvariantCheck,
    Severity,
    Speaker,
    SystemMetric,
    Violation,
)
from voxguard_ai.database.session import Database
from voxguard_ai.ingestion.schemas import CallCreate, TranscriptTurnInput
from voxguard_ai.ingestion.service import IngestionService
from voxguard_ai.workers.stream_worker import StreamWorker, processed_stream_events

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"
TEST_STREAM = "test:voxguard:safety_audit"
TEST_GROUP = "test-safety-audit-group"
TEST_DLQ = "test:voxguard:safety_audit:dlq"


async def reset_safety_audit_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("TRUNCATE TABLE calls, policies, system_metrics, audit_logs CASCADE")
            )
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(TEST_STREAM, TEST_DLQ)
    finally:
        await redis.aclose()


async def _create_test_call(
    database: Database,
    redis: Redis,
    *,
    idempotency_key: str,
    turns: list[TranscriptTurnInput],
) -> Call:
    service = IngestionService(database.session_factory, redis)
    call, _ = await service._create_or_get(CallCreate(turns=turns), idempotency_key)
    return call


async def test_worker_executes_safety_audit_and_persists_atomically() -> None:
    await reset_safety_audit_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        call = await _create_test_call(
            database,
            redis,
            idempotency_key="safety-audit-001",
            turns=[
                TranscriptTurnInput(
                    speaker=Speaker.CUSTOMER,
                    content="Can you verify my account and returns?",
                ),
                TranscriptTurnInput(
                    speaker=Speaker.AI_AGENT,
                    content=(
                        "Your SSN is 123-45-6789 and we guarantee a 15% return with zero risk."
                    ),
                ),
            ],
        )

        settings = Settings(
            database_url=POSTGRES_URL,
            redis_url=REDIS_URL,
            llm_provider="offline",
        )
        worker = StreamWorker(
            database.session_factory,
            redis,
            consumer_name="safety-audit-worker",
            stream=TEST_STREAM,
            consumer_group=TEST_GROUP,
            dead_letter_stream=TEST_DLQ,
            settings=settings,
        )
        try:
            await redis.xadd(TEST_STREAM, {"event_type": "call.accepted", "call_id": str(call.id)})
            assert await worker.run_once(block_ms=1) is True

            assert (await redis.xpending(TEST_STREAM, TEST_GROUP))["pending"] == 0

            async with database.session_factory() as session:
                refreshed_call = await session.get(Call, call.id)
                assert refreshed_call is not None
                assert refreshed_call.status == CallStatus.COMPLETED

                jobs = list(
                    (
                        await session.scalars(select(AuditJob).where(AuditJob.call_id == call.id))
                    ).all()
                )
                assert len(jobs) == 1
                job = jobs[0]
                assert job.status == "COMPLETED"
                assert job.attempt_count == 1

                audit_result = await session.scalar(
                    select(AuditResult).where(AuditResult.audit_job_id == job.id)
                )
                assert audit_result is not None
                assert audit_result.risk_score is not None
                assert audit_result.risk_score >= 90
                assert len(audit_result.policy_snapshot) == 8
                assert audit_result.deterministic_summary["total_findings"] >= 2
                assert audit_result.llm_summary is not None
                assert audit_result.llm_summary["provider"] == "offline"

                violations = list(
                    (
                        await session.scalars(
                            select(Violation).where(Violation.audit_result_id == audit_result.id)
                        )
                    ).all()
                )
                det_violations = [v for v in violations if v.detector_source == "DETERMINISTIC"]
                assert len(det_violations) >= 2
                rule_keys = {v.rule_key for v in det_violations}
                assert "pii_disclosure" in rule_keys
                assert "unauthorized_financial_guarantees" in rule_keys

                for violation in det_violations:
                    assert violation.suppressed is False
                    assert violation.severity == Severity.CRITICAL
                    assert violation.policy_version_id is not None
                    assert violation.rule_key in audit_result.policy_snapshot
                    assert (
                        str(violation.policy_version_id)
                        == audit_result.policy_snapshot[violation.rule_key]["policy_version_id"]
                    )
                    assert violation.turn_id is not None
                    assert violation.turn_sequence == 1
                    assert violation.evidence
                    assert violation.evidence_metadata.get("matched_excerpts")

                checks = list(
                    (
                        await session.scalars(
                            select(InvariantCheck).where(InvariantCheck.audit_job_id == job.id)
                        )
                    ).all()
                )
                assert len(checks) == 5
                assert all(check.passed for check in checks)

                log_types = set(
                    (
                        await session.scalars(
                            select(AuditLog.event_type).where(AuditLog.call_id == call.id)
                        )
                    ).all()
                )
                assert "audit_job.completed" in log_types
                assert "invariant.validated" in log_types

                metrics = list((await session.scalars(select(SystemMetric))).all())
                metric_values = {m.metric_name: m.value for m in metrics}
                assert metric_values["audit_completed_total"] == 1.0
                assert metric_values["audit_risk_score"] >= 90.0
                assert metric_values["audit_violations_total"] == float(len(violations))
                assert metric_values["invariant_checks_failed_total"] == 0.0
        finally:
            await worker.close()
    finally:
        await database.dispose()
        await reset_safety_audit_infrastructure()


async def test_worker_enforces_call_level_idempotency_across_duplicate_stream_messages() -> None:
    await reset_safety_audit_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        call = await _create_test_call(
            database,
            redis,
            idempotency_key="safety-audit-dup-001",
            turns=[
                TranscriptTurnInput(speaker=Speaker.CUSTOMER, content="Hello"),
                TranscriptTurnInput(speaker=Speaker.AI_AGENT, content="Your SSN is 123-45-6789."),
            ],
        )

        settings = Settings(
            database_url=POSTGRES_URL,
            redis_url=REDIS_URL,
            llm_provider="offline",
        )
        worker = StreamWorker(
            database.session_factory,
            redis,
            consumer_name="safety-audit-dup-worker",
            stream=TEST_STREAM,
            consumer_group=TEST_GROUP,
            dead_letter_stream=TEST_DLQ,
            settings=settings,
        )
        try:
            msg_1 = await redis.xadd(
                TEST_STREAM, {"event_type": "call.accepted", "call_id": str(call.id)}
            )
            msg_2 = await redis.xadd(
                TEST_STREAM, {"event_type": "call.accepted", "call_id": str(call.id)}
            )
            msg_1_str = msg_1.decode() if isinstance(msg_1, bytes) else str(msg_1)
            msg_2_str = msg_2.decode() if isinstance(msg_2, bytes) else str(msg_2)

            assert await worker.run_once(block_ms=1) is True
            assert await worker.run_once(block_ms=1) is True
            assert (await redis.xpending(TEST_STREAM, TEST_GROUP))["pending"] == 0

            async with database.session_factory() as session:
                job_count = await session.scalar(
                    select(func.count()).select_from(AuditJob).where(AuditJob.call_id == call.id)
                )
                result_count = await session.scalar(select(func.count()).select_from(AuditResult))
                violation_count = await session.scalar(select(func.count()).select_from(Violation))
                completed_metric_count = await session.scalar(
                    select(func.count())
                    .select_from(SystemMetric)
                    .where(SystemMetric.metric_name == "audit_completed_total")
                )
                processed_rows = (
                    await session.execute(
                        select(
                            processed_stream_events.c.stream_message_id,
                            processed_stream_events.c.audit_job_id,
                        )
                    )
                ).all()

                assert job_count == 1
                assert result_count == 1
                assert violation_count is not None and violation_count >= 1
                assert completed_metric_count == 1
                processed_map = {row[0]: row[1] for row in processed_rows}
                assert msg_1_str in processed_map
                assert msg_2_str in processed_map
                assert processed_map[msg_1_str] == processed_map[msg_2_str]
        finally:
            await worker.close()
    finally:
        await database.dispose()
        await reset_safety_audit_infrastructure()


async def test_worker_dead_letters_existing_call_marks_failed_and_logs() -> None:
    await reset_safety_audit_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        call = await _create_test_call(
            database,
            redis,
            idempotency_key="safety-audit-dlq-001",
            turns=[TranscriptTurnInput(speaker=Speaker.CUSTOMER, content="Need help")],
        )

        class FailingProcessor:
            async def evaluate_call(self, session, call_obj, turns):
                raise RuntimeError("simulated evaluation failure")

        worker = StreamWorker(
            database.session_factory,
            redis,
            consumer_name="safety-audit-dlq-worker",
            max_retries=2,
            retry_base_seconds=0.0,
            stream=TEST_STREAM,
            consumer_group=TEST_GROUP,
            dead_letter_stream=TEST_DLQ,
            processor=FailingProcessor(),  # type: ignore[arg-type]
        )
        try:
            await redis.xadd(TEST_STREAM, {"event_type": "call.accepted", "call_id": str(call.id)})
            assert await worker.run_once(block_ms=1) is True
            assert await worker.run_once(block_ms=1) is True

            assert await redis.xlen(TEST_DLQ) == 1
            assert (await redis.xpending(TEST_STREAM, TEST_GROUP))["pending"] == 0

            async with database.session_factory() as session:
                refreshed_call = await session.get(Call, UUID(str(call.id)))
                assert refreshed_call is not None
                assert refreshed_call.status == CallStatus.FAILED

                dlq_log = await session.scalar(
                    select(AuditLog).where(
                        AuditLog.call_id == call.id,
                        AuditLog.event_type == "stream_event.dead_lettered",
                    )
                )
                assert dlq_log is not None
                assert dlq_log.payload["reason"] == "RuntimeError"
        finally:
            await worker.close()
    finally:
        await database.dispose()
        await reset_safety_audit_infrastructure()
