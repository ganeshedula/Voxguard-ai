"""Integration tests for durable Redis Streams worker behavior."""

import asyncio

from fastapi.testclient import TestClient
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import AuditJob, Call, CallStatus
from voxguard_ai.database.session import Database
from voxguard_ai.main import create_app
from voxguard_ai.workers.stream_worker import StreamWorker

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"
TEST_STREAM = "test:voxguard:worker"
TEST_GROUP = "test-worker-group"
TEST_DLQ = "test:voxguard:worker:dlq"


async def reset_worker_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("TRUNCATE TABLE calls CASCADE"))
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(TEST_STREAM, TEST_DLQ)
    finally:
        await redis.aclose()


def test_worker_persists_job_before_acknowledging() -> None:
    asyncio.run(reset_worker_infrastructure())
    settings = Settings(database_url=POSTGRES_URL, redis_url=REDIS_URL)
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            login_resp = client.post(
                "/api/v1/auth/login",
                json={"username": "operator", "password": settings.default_operator_password},
            )
            assert login_resp.status_code == 200
            token = login_resp.json()["access_token"]

            response = client.post(
                "/api/v1/calls",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Idempotency-Key": "worker-integration-001",
                },
                json={"turns": [{"speaker": "CUSTOMER", "content": "Need assistance"}]},
            )
            assert response.status_code == 202
            call_id = response.json()["id"]

        async def process_and_verify() -> None:
            database = Database(POSTGRES_URL)
            redis = Redis.from_url(REDIS_URL)
            worker = StreamWorker(
                database.session_factory,
                redis,
                consumer_name="worker-integration-test",
                stream=TEST_STREAM,
                consumer_group=TEST_GROUP,
                dead_letter_stream=TEST_DLQ,
            )
            try:
                await redis.xadd(TEST_STREAM, {"event_type": "call.accepted", "call_id": call_id})
                assert await worker.run_once(block_ms=1) is True
                async with database.session_factory() as session:
                    call = await session.get(Call, call_id)
                    job_count = await session.scalar(select(func.count()).select_from(AuditJob))
                    assert call is not None
                    assert call.status == CallStatus.COMPLETED
                    assert job_count == 1
                assert (await redis.xpending(TEST_STREAM, TEST_GROUP))["pending"] == 0
            finally:
                await worker.close()
                await database.dispose()

        asyncio.run(process_and_verify())
    finally:
        asyncio.run(reset_worker_infrastructure())


def test_worker_dead_letters_after_bounded_retries() -> None:
    asyncio.run(reset_worker_infrastructure())

    async def process_invalid_event() -> None:
        database = Database(POSTGRES_URL)
        redis = Redis.from_url(REDIS_URL)
        worker = StreamWorker(
            database.session_factory,
            redis,
            consumer_name="dead-letter-integration-test",
            max_retries=2,
            retry_base_seconds=0,
            stream=TEST_STREAM,
            consumer_group=TEST_GROUP,
            dead_letter_stream=TEST_DLQ,
        )
        try:
            await redis.xadd(TEST_STREAM, {"event_type": "call.accepted"})
            assert await worker.run_once(block_ms=1) is True
            assert await worker.run_once(block_ms=1) is True
            assert await redis.xlen(TEST_DLQ) == 1
            assert (await redis.xpending(TEST_STREAM, TEST_GROUP))["pending"] == 0
        finally:
            await worker.close()
            await database.dispose()

    try:
        asyncio.run(process_invalid_event())
    finally:
        asyncio.run(reset_worker_infrastructure())


def test_worker_recovers_from_nogroup_error() -> None:
    asyncio.run(reset_worker_infrastructure())

    class _NoGroupOnceRedis:
        def __init__(self, real_redis: Redis) -> None:
            self._real = real_redis
            self._raised = False

        def __getattr__(self, name: str):
            return getattr(self._real, name)

        async def xreadgroup(self, *args, **kwargs):
            if not self._raised:
                self._raised = True
                from redis.exceptions import ResponseError

                raise ResponseError(
                    f"NOGROUP No such key '{TEST_STREAM}' or consumer group '{TEST_GROUP}'"
                )
            return await self._real.xreadgroup(*args, **kwargs)

    async def verify_recovery() -> None:
        database = Database(POSTGRES_URL)
        real_redis = Redis.from_url(REDIS_URL)
        proxy_redis = _NoGroupOnceRedis(real_redis)
        worker = StreamWorker(
            database.session_factory,
            proxy_redis,  # type: ignore[arg-type]
            consumer_name="nogroup-recovery-test",
            stream=TEST_STREAM,
            consumer_group=TEST_GROUP,
            dead_letter_stream=TEST_DLQ,
        )
        try:
            assert await worker.run_once(block_ms=1) is False
            assert await worker.run_once(block_ms=1) is False
        finally:
            await worker.close()
            await database.dispose()

    try:
        asyncio.run(verify_recovery())
    finally:
        asyncio.run(reset_worker_infrastructure())
