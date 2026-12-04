"""Integration tests for the independent OutboxSweeper."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.database.models import Call, OutboxEvent, Speaker, SystemMetric
from voxguard_ai.database.session import Database
from voxguard_ai.ingestion.schemas import CallCreate, TranscriptTurnInput
from voxguard_ai.ingestion.service import IngestionService
from voxguard_ai.workers.outbox_sweeper import OutboxSweeper

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"
TEST_OUTBOX_STREAM = "test:voxguard:outbox"


async def reset_outbox_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("TRUNCATE TABLE calls, system_metrics, audit_logs CASCADE")
            )
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(TEST_OUTBOX_STREAM)
    finally:
        await redis.aclose()


class FailingRedis:
    """Stub Redis client simulating transient connectivity failures."""

    async def xadd(self, *args, **kwargs):
        raise ConnectionError("redis unavailable")

    async def aclose(self) -> None:
        return None


async def _seed_unpublished_call(
    database: Database,
    redis: Redis,
    *,
    idempotency_key: str,
) -> tuple[Call, OutboxEvent]:
    service = IngestionService(database.session_factory, redis)
    call, _ = await service._create_or_get(
        CallCreate(turns=[TranscriptTurnInput(speaker=Speaker.CUSTOMER, content="Check status")]),
        idempotency_key,
    )
    async with database.session_factory() as session:
        event = await session.scalar(select(OutboxEvent).where(OutboxEvent.call_id == call.id))
        assert event is not None
        return call, event


async def test_outbox_sweeper_publishes_pending_events_and_prevents_double_publish() -> None:
    await reset_outbox_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        call, event = await _seed_unpublished_call(
            database, redis, idempotency_key="outbox-sweep-001"
        )
        sweeper = OutboxSweeper(
            database.session_factory,
            redis,
            min_age_seconds=0.0,
            stream=TEST_OUTBOX_STREAM,
        )

        published = await sweeper.sweep_once()
        assert published == 1
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 1

        messages = await redis.xrange(TEST_OUTBOX_STREAM, "-", "+")
        assert len(messages) == 1
        msg_id, fields = messages[0]
        expected_msg_id = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
        decoded_fields = {
            (k.decode() if isinstance(k, bytes) else k): (
                v.decode() if isinstance(v, bytes) else v
            )
            for k, v in fields.items()
        }
        assert decoded_fields == {"event_type": "call.accepted", "call_id": str(call.id)}

        async with database.session_factory() as session:
            refreshed_event = await session.get(OutboxEvent, event.id)
            refreshed_call = await session.get(Call, call.id)
            assert refreshed_event is not None
            assert refreshed_event.published_at is not None
            assert refreshed_event.stream_message_id == expected_msg_id
            assert refreshed_event.attempt_count == 1
            assert refreshed_event.last_error is None
            assert refreshed_call is not None
            assert refreshed_call.event_published_at is not None

            metric = await session.scalar(
                select(SystemMetric).where(
                    SystemMetric.metric_name == "outbox_sweeper_published_total"
                )
            )
            assert metric is not None
            assert metric.value == 1.0

        # Already-published row must not be published a second time.
        assert await sweeper.sweep_once() == 0
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 1
    finally:
        await redis.aclose()
        await database.dispose()
        await reset_outbox_infrastructure()


async def test_outbox_sweeper_respects_min_age_and_exponential_backoff() -> None:
    await reset_outbox_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        call, event = await _seed_unpublished_call(
            database, redis, idempotency_key="outbox-backoff-001"
        )

        # Too young for min_age_seconds=10.0 -> skipped.
        aged_sweeper = OutboxSweeper(
            database.session_factory,
            redis,
            min_age_seconds=10.0,
            stream=TEST_OUTBOX_STREAM,
        )
        assert await aged_sweeper.sweep_once() == 0
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 0

        # Redis failure records attempt_count, last_error, and future next_attempt_at.
        failing_sweeper = OutboxSweeper(
            database.session_factory,
            FailingRedis(),  # type: ignore[arg-type]
            min_age_seconds=0.0,
            retry_base_seconds=15.0,
            retry_max_seconds=60.0,
            stream=TEST_OUTBOX_STREAM,
        )
        before_failure = datetime.now(UTC)
        assert await failing_sweeper.sweep_once() == 0

        async with database.session_factory() as session:
            refreshed = await session.get(OutboxEvent, event.id)
            assert refreshed is not None
            assert refreshed.published_at is None
            assert refreshed.attempt_count == 1
            assert refreshed.last_error == "ConnectionError"
            assert refreshed.next_attempt_at is not None
            assert refreshed.next_attempt_at >= before_failure + timedelta(seconds=10)

            failed_metric = await session.scalar(
                select(SystemMetric).where(
                    SystemMetric.metric_name == "outbox_sweeper_failed_total"
                )
            )
            assert failed_metric is not None
            assert failed_metric.value == 1.0

        # Working sweeper respects next_attempt_at backoff window.
        healthy_sweeper = OutboxSweeper(
            database.session_factory,
            redis,
            min_age_seconds=0.0,
            stream=TEST_OUTBOX_STREAM,
        )
        assert await healthy_sweeper.sweep_once() == 0
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 0

        # Once next_attempt_at is due, sweeper publishes and clears last_error.
        async with database.session_factory() as session:
            db_event = await session.get(OutboxEvent, event.id)
            assert db_event is not None
            db_event.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
            await session.commit()

        assert await healthy_sweeper.sweep_once() == 1
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 1

        async with database.session_factory() as session:
            final_event = await session.get(OutboxEvent, event.id)
            assert final_event is not None
            assert final_event.published_at is not None
            assert final_event.attempt_count == 2
            assert final_event.last_error is None
            assert final_event.next_attempt_at is None
            refreshed_call = await session.get(Call, call.id)
            assert refreshed_call is not None
            assert refreshed_call.event_published_at is not None
    finally:
        await redis.aclose()
        await database.dispose()
        await reset_outbox_infrastructure()


async def test_outbox_sweeper_skips_locked_rows() -> None:
    await reset_outbox_infrastructure()
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    try:
        _, event_locked = await _seed_unpublished_call(
            database, redis, idempotency_key="outbox-lock-001"
        )
        _, event_unlocked = await _seed_unpublished_call(
            database, redis, idempotency_key="outbox-lock-002"
        )

        sweeper = OutboxSweeper(
            database.session_factory,
            redis,
            min_age_seconds=0.0,
            stream=TEST_OUTBOX_STREAM,
        )

        # Hold a FOR UPDATE lock on the first event in another transaction.
        async with database.session_factory() as lock_session:
            locked_row = await lock_session.scalar(
                select(OutboxEvent)
                .where(OutboxEvent.id == event_locked.id)
                .with_for_update()
            )
            assert locked_row is not None

            # Sweeper skips the locked row and publishes the unlocked row.
            published = await sweeper.sweep_once()
            assert published == 1
            assert await redis.xlen(TEST_OUTBOX_STREAM) == 1

            await lock_session.rollback()

        async with database.session_factory() as session:
            unlocked_refreshed = await session.get(OutboxEvent, event_unlocked.id)
            locked_refreshed = await session.get(OutboxEvent, event_locked.id)
            assert unlocked_refreshed is not None and unlocked_refreshed.published_at is not None
            assert locked_refreshed is not None and locked_refreshed.published_at is None

        # Once unlocked, the remaining event is published cleanly.
        assert await sweeper.sweep_once() == 1
        assert await redis.xlen(TEST_OUTBOX_STREAM) == 2
    finally:
        await redis.aclose()
        await database.dispose()
        await reset_outbox_infrastructure()
