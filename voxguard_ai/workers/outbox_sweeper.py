"""Independent outbox sweeper for publishing and retrying pending ingestion events."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import structlog
from redis.asyncio import Redis
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from voxguard_ai.core.config import Settings, get_settings
from voxguard_ai.database.models import Call, OutboxEvent, SystemMetric
from voxguard_ai.ingestion.service import CALL_STREAM


class OutboxSweeper:
    """Polls unpublished OutboxEvent rows with FOR UPDATE SKIP LOCKED and retries via Redis."""

    def __init__(
        self,
        session_factory: async_sessionmaker,
        redis: Redis,
        *,
        batch_size: int | None = None,
        min_age_seconds: float | None = None,
        retry_base_seconds: float | None = None,
        retry_max_seconds: float | None = None,
        stream: str = CALL_STREAM,
        settings: Settings | None = None,
    ) -> None:
        resolved_settings = settings or get_settings()
        self._session_factory = session_factory
        self._redis = redis
        self._batch_size = (
            resolved_settings.outbox_batch_size if batch_size is None else batch_size
        )
        self._min_age_seconds = (
            resolved_settings.outbox_min_age_seconds
            if min_age_seconds is None
            else min_age_seconds
        )
        self._retry_base_seconds = (
            resolved_settings.outbox_retry_base_seconds
            if retry_base_seconds is None
            else retry_base_seconds
        )
        self._retry_max_seconds = (
            resolved_settings.outbox_retry_max_seconds
            if retry_max_seconds is None
            else retry_max_seconds
        )
        self._stream = stream
        self._logger = structlog.get_logger("outbox_sweeper")

    async def sweep_once(self) -> int:
        """Sweep a batch of due unpublished outbox events and return the number published."""
        published_count = 0
        async with self._session_factory() as session:
            now = datetime.now(UTC)
            conditions = [
                OutboxEvent.published_at.is_(None),
                or_(
                    OutboxEvent.next_attempt_at.is_(None),
                    OutboxEvent.next_attempt_at <= now,
                ),
            ]
            if self._min_age_seconds > 0:
                conditions.append(
                    OutboxEvent.created_at <= func.now() - timedelta(seconds=self._min_age_seconds)
                )

            stmt = (
                select(OutboxEvent)
                .where(*conditions)
                .order_by(OutboxEvent.created_at.asc())
                .limit(self._batch_size)
                .with_for_update(skip_locked=True)
            )
            events = list((await session.scalars(stmt)).all())
            if not events:
                return 0

            for event in events:
                try:
                    message_id = await self._redis.xadd(
                        self._stream,
                        {"event_type": event.event_type, "call_id": str(event.call_id)},
                    )
                except Exception as exc:
                    event.attempt_count += 1
                    event.last_error = type(exc).__name__
                    backoff_seconds = min(
                        self._retry_max_seconds,
                        self._retry_base_seconds * (2 ** (event.attempt_count - 1)),
                    )
                    attempt_now = datetime.now(UTC)
                    event.next_attempt_at = attempt_now + timedelta(seconds=backoff_seconds)
                    session.add(
                        SystemMetric(metric_name="outbox_sweeper_failed_total", value=1.0)
                    )
                    self._logger.warning(
                        "outbox_publish_failed",
                        outbox_event_id=str(event.id),
                        call_id=str(event.call_id),
                        attempt_count=event.attempt_count,
                        error_type=event.last_error,
                    )
                    continue

                published_at = datetime.now(UTC)
                event.stream_message_id = (
                    message_id.decode() if isinstance(message_id, bytes) else str(message_id)
                )
                event.published_at = published_at
                event.attempt_count += 1
                event.last_error = None
                event.next_attempt_at = None

                await session.execute(
                    update(Call)
                    .where(Call.id == event.call_id)
                    .values(event_published_at=published_at)
                )
                session.add(
                    SystemMetric(metric_name="outbox_sweeper_published_total", value=1.0)
                )
                published_count += 1
                self._logger.info(
                    "outbox_event_published",
                    outbox_event_id=str(event.id),
                    call_id=str(event.call_id),
                    stream_message_id=event.stream_message_id,
                )

            await session.commit()
        return published_count

    async def close(self) -> None:
        await self._redis.aclose()


async def run_forever(sweeper: OutboxSweeper, poll_seconds: float = 2.0) -> None:
    """Continuously sweep pending outbox events until cancelled."""
    try:
        while True:
            await sweeper.sweep_once()
            await asyncio.sleep(poll_seconds)
    except asyncio.CancelledError:
        raise
    finally:
        await sweeper.close()
