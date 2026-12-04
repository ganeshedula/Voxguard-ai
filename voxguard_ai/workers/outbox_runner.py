"""Command-line entry point for the independent outbox sweeper."""

import asyncio

from redis.asyncio import Redis

from voxguard_ai.core.config import get_settings
from voxguard_ai.core.logging import configure_logging
from voxguard_ai.database.session import Database
from voxguard_ai.workers.outbox_sweeper import OutboxSweeper, run_forever


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    database = Database(settings.database_url)
    redis = Redis.from_url(settings.redis_url)
    sweeper = OutboxSweeper(
        database.session_factory,
        redis,
        settings=settings,
    )
    try:
        await run_forever(sweeper, settings.outbox_poll_seconds)
    finally:
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
