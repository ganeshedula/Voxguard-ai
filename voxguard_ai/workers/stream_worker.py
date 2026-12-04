"""Redis Streams consumer-group worker for durable call processing handoff."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID

import structlog
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import Column, DateTime, ForeignKey, MetaData, String, Table, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import async_sessionmaker

from voxguard_ai.core.config import Settings, get_settings
from voxguard_ai.database.models import (
    AuditJob,
    AuditLog,
    AuditResult,
    Call,
    CallStatus,
    ConversationTurn,
    InvariantCheck,
    SystemMetric,
    Violation,
)
from voxguard_ai.ingestion.service import CALL_STREAM
from voxguard_ai.processing.audit_processor import SafetyAuditProcessor

DEAD_LETTER_STREAM = "voxguard:call_ingestion:dead_letter"
CONSUMER_GROUP = "voxguard-audit-workers"

metadata = MetaData()
processed_stream_events = Table(
    "processed_stream_events",
    metadata,
    Column("stream_message_id", String(64), primary_key=True),
    Column("audit_job_id", ForeignKey("audit_jobs.id"), nullable=False),
    Column("processed_at", DateTime(timezone=True), nullable=False),
)


class StreamWorker:
    """Consumes each call event at least once and persists its audit handoff before ACK."""

    def __init__(
        self,
        session_factory: async_sessionmaker,
        redis: Redis,
        *,
        consumer_name: str,
        max_retries: int = 3,
        retry_base_seconds: float = 1.0,
        stream: str = CALL_STREAM,
        consumer_group: str = CONSUMER_GROUP,
        dead_letter_stream: str = DEAD_LETTER_STREAM,
        processor: SafetyAuditProcessor | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._redis = redis
        self._consumer_name = consumer_name
        self._max_retries = max_retries
        self._retry_base_seconds = retry_base_seconds
        self._stream = stream
        self._consumer_group = consumer_group
        self._dead_letter_stream = dead_letter_stream
        self._settings = settings or get_settings()
        self._processor = processor or SafetyAuditProcessor(self._settings)
        self._logger = structlog.get_logger("stream_worker").bind(worker_id=consumer_name)

    async def ensure_group(self) -> None:
        try:
            await self._redis.xgroup_create(
                self._stream, self._consumer_group, id="0", mkstream=True
            )
        except ResponseError as error:
            if "BUSYGROUP" not in str(error):
                raise

    async def run_once(self, block_ms: int = 1_000) -> bool:
        """Process one due pending entry or one new stream entry."""
        await self.ensure_group()
        try:
            pending = await self._claim_due_pending()
            if pending:
                message_id, fields = pending[0]
                await self._process_or_retry(message_id, fields)
                return True
            records = await self._redis.xreadgroup(
                self._consumer_group,
                self._consumer_name,
                {self._stream: ">"},
                count=1,
                block=block_ms,
            )
        except ResponseError as error:
            if "NOGROUP" in str(error):
                self._logger.warning("stream_group_missing_recreating", error=str(error))
                await self.ensure_group()
                return False
            raise
        if not records:
            return False
        _, messages = records[0]
        message_id, fields = messages[0]
        await self._process_or_retry(message_id, fields)
        return True

    async def _claim_due_pending(self) -> list[tuple[str, dict[str, str]]]:
        entries = await self._redis.xpending_range(self._stream, self._consumer_group, "-", "+", 10)
        for entry in entries:
            deliveries = int(entry["times_delivered"])
            idle_ms = int(entry["time_since_delivered"])
            required_idle_ms = int(self._retry_base_seconds * 1000 * (2 ** (deliveries - 1)))
            if idle_ms < required_idle_ms:
                continue
            message_id = entry["message_id"]
            claimed = await self._redis.xclaim(
                self._stream,
                self._consumer_group,
                self._consumer_name,
                min_idle_time=0,
                message_ids=[message_id],
            )
            return claimed
        return []

    async def _process_or_retry(self, message_id: str, fields: dict[str, str]) -> None:
        normalized_id = message_id.decode() if isinstance(message_id, bytes) else message_id
        normalized_fields = {
            (key.decode() if isinstance(key, bytes) else key): (
                value.decode() if isinstance(value, bytes) else value
            )
            for key, value in fields.items()
        }
        try:
            persisted = await self._persist_handoff(normalized_id, normalized_fields)
            await self._redis.xack(self._stream, self._consumer_group, normalized_id)
            self._logger.info(
                "stream_event_acknowledged", message_id=normalized_id, persisted=persisted
            )
        except Exception as error:
            await self._handle_failure(normalized_id, normalized_fields, error)

    async def _persist_handoff(self, message_id: str, fields: dict[str, str]) -> bool:
        raw_call_id = fields.get("call_id")
        if raw_call_id is None:
            raise ValueError("missing call_id")
        call_id = UUID(raw_call_id)
        async with self._session_factory() as session:
            existing = await session.scalar(
                select(processed_stream_events.c.stream_message_id).where(
                    processed_stream_events.c.stream_message_id == message_id
                )
            )
            if existing is not None:
                return False

            call = await session.scalar(
                select(Call).where(Call.id == call_id).with_for_update()
            )
            if call is None:
                raise ValueError("referenced call does not exist")

            existing_job = await session.scalar(
                select(AuditJob)
                .where(AuditJob.call_id == call_id)
                .order_by(AuditJob.created_at.asc())
            )
            if call.status == CallStatus.COMPLETED or existing_job is not None:
                if existing_job is not None:
                    await session.execute(
                        pg_insert(processed_stream_events)
                        .values(
                            stream_message_id=message_id,
                            audit_job_id=existing_job.id,
                            processed_at=datetime.now(UTC),
                        )
                        .on_conflict_do_nothing(index_elements=["stream_message_id"])
                    )
                    await session.commit()
                return False

            turns = list(
                (
                    await session.scalars(
                        select(ConversationTurn)
                        .where(ConversationTurn.call_id == call_id)
                        .order_by(ConversationTurn.sequence_number.asc())
                    )
                ).all()
            )

            outcome = await self._processor.evaluate_call(session, call, turns)

            audit_job = AuditJob(call_id=call_id, status="COMPLETED", attempt_count=1)
            session.add(audit_job)
            await session.flush()

            audit_result = AuditResult(
                audit_job_id=audit_job.id,
                policy_version_id=outcome.primary_policy_version_id,
                risk_score=outcome.risk_score,
                policy_snapshot=outcome.policy_snapshot,
                deterministic_summary=outcome.deterministic_summary,
                llm_summary=outcome.llm_summary,
            )
            session.add(audit_result)
            await session.flush()

            for candidate in outcome.violations:
                session.add(
                    Violation(
                        audit_result_id=audit_result.id,
                        policy_version_id=candidate.policy_version_id,
                        turn_id=candidate.turn_id,
                        turn_sequence=candidate.turn_sequence,
                        detector_source=candidate.detector_source,
                        rule_key=candidate.rule_key,
                        severity=candidate.severity,
                        evidence=candidate.evidence,
                        evidence_metadata=candidate.evidence_metadata,
                        explanation=candidate.explanation,
                        suppressed=candidate.suppressed,
                    )
                )

            for check in outcome.invariant_checks:
                session.add(
                    InvariantCheck(
                        audit_job_id=audit_job.id,
                        invariant_key=check.invariant_key,
                        passed=check.passed,
                        details=check.details,
                    )
                )

            failed_invariant_count = sum(
                1 for check in outcome.invariant_checks if not check.passed
            )
            session.add(
                AuditLog(
                    call_id=call_id,
                    event_type="audit_job.completed",
                    payload={
                        "stream_message_id": message_id,
                        "audit_job_id": str(audit_job.id),
                        "audit_result_id": str(audit_result.id),
                        "risk_score": outcome.risk_score,
                        "violation_count": len(outcome.violations),
                        "deterministic_findings_count": len(outcome.deterministic_findings),
                    },
                )
            )
            session.add(
                AuditLog(
                    call_id=call_id,
                    event_type="invariant.validated",
                    payload={
                        "audit_job_id": str(audit_job.id),
                        "all_passed": failed_invariant_count == 0,
                        "checks": [
                            {
                                "invariant_key": check.invariant_key,
                                "passed": check.passed,
                                "details": check.details,
                            }
                            for check in outcome.invariant_checks
                        ],
                    },
                )
            )

            session.add_all(
                [
                    SystemMetric(metric_name="audit_completed_total", value=1.0),
                    SystemMetric(
                        metric_name="audit_risk_score", value=float(outcome.risk_score)
                    ),
                    SystemMetric(
                        metric_name="audit_violations_total",
                        value=float(len(outcome.violations)),
                    ),
                    SystemMetric(
                        metric_name="invariant_checks_failed_total",
                        value=float(failed_invariant_count),
                    ),
                ]
            )

            call.status = CallStatus.COMPLETED

            inserted = await session.execute(
                pg_insert(processed_stream_events)
                .values(
                    stream_message_id=message_id,
                    audit_job_id=audit_job.id,
                    processed_at=datetime.now(UTC),
                )
                .on_conflict_do_nothing(index_elements=["stream_message_id"])
            )
            if inserted.rowcount == 0:
                await session.rollback()
                return False

            await session.commit()
            return True

    async def _handle_failure(
        self, message_id: str, fields: dict[str, str], error: Exception
    ) -> None:
        deliveries = await self._delivery_count(message_id)
        safe_reason = type(error).__name__
        if deliveries >= self._max_retries:
            await self._redis.xadd(
                self._dead_letter_stream,
                {
                    "source_message_id": message_id,
                    "reason": safe_reason,
                    **fields,
                },
            )
            await self._redis.xack(self._stream, self._consumer_group, message_id)
            await self._mark_call_dead_lettered(message_id, fields.get("call_id"), safe_reason)
            self._logger.error(
                "stream_event_dead_lettered", message_id=message_id, reason=safe_reason
            )
            return
        self._logger.warning(
            "stream_event_retry_scheduled",
            message_id=message_id,
            reason=safe_reason,
            deliveries=deliveries,
        )

    async def _mark_call_dead_lettered(
        self, message_id: str, raw_call_id: str | None, safe_reason: str
    ) -> None:
        if not raw_call_id:
            return
        try:
            call_uuid = UUID(raw_call_id)
        except (TypeError, ValueError):
            return
        try:
            async with self._session_factory() as session:
                call = await session.get(Call, call_uuid)
                if call is None:
                    return
                call.status = CallStatus.FAILED
                session.add(
                    AuditLog(
                        call_id=call_uuid,
                        event_type="stream_event.dead_lettered",
                        payload={"stream_message_id": message_id, "reason": safe_reason},
                    )
                )
                await session.commit()
        except Exception as exc:
            self._logger.warning(
                "dead_letter_db_update_failed",
                message_id=message_id,
                call_id=str(call_uuid),
                error_type=type(exc).__name__,
            )

    async def _delivery_count(self, message_id: str) -> int:
        entries = await self._redis.xpending_range(
            self._stream, self._consumer_group, message_id, message_id, 1
        )
        return int(entries[0]["times_delivered"]) if entries else 1

    async def close(self) -> None:
        await self._redis.aclose()


async def run_forever(worker: StreamWorker, poll_seconds: float = 1.0) -> None:
    """Run until cancelled; cancellation leaves unacknowledged events pending for recovery."""
    try:
        while True:
            await worker.run_once(block_ms=max(1, int(poll_seconds * 1000)))
    except asyncio.CancelledError:
        raise
    finally:
        await worker.close()
