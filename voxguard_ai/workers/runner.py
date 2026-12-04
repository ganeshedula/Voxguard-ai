"""Command-line entry point for the Redis Streams worker."""

import asyncio
import socket

import structlog
from redis.asyncio import Redis

from voxguard_ai.core.config import get_settings
from voxguard_ai.core.logging import configure_logging
from voxguard_ai.database.session import Database
from voxguard_ai.processing.audit_processor import SafetyAuditProcessor
from voxguard_ai.safety.policies import ensure_default_policies_seeded
from voxguard_ai.workers.stream_worker import StreamWorker, run_forever


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    logger = structlog.get_logger("worker_runner")
    database = Database(settings.database_url)
    if settings.seed_on_startup:
        try:
            async with database.session_factory() as session:
                await ensure_default_policies_seeded(session, commit=True)
        except Exception as exc:
            logger.warning("worker_startup_policy_seed_failed", error_type=type(exc).__name__)

    redis = Redis.from_url(settings.redis_url)
    processor = SafetyAuditProcessor(settings)
    worker = StreamWorker(
        database.session_factory,
        redis,
        consumer_name=settings.worker_id or socket.gethostname(),
        max_retries=settings.worker_max_retries,
        retry_base_seconds=settings.worker_retry_base_seconds,
        processor=processor,
        settings=settings,
    )
    try:
        await run_forever(worker, settings.worker_poll_seconds)
    finally:
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
