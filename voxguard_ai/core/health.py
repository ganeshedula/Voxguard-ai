"""Dependency probes used by readiness checks."""

import asyncio

from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings


async def probe_postgres(database_url: str) -> bool:
    """Return whether PostgreSQL accepts a simple query."""
    engine = create_async_engine(database_url, pool_pre_ping=True)
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception:
        return False
    finally:
        await engine.dispose()
    return True


async def probe_redis(redis_url: str) -> bool:
    """Return whether Redis responds to PING."""
    client = Redis.from_url(redis_url)
    try:
        return bool(await client.ping())
    except Exception:
        return False
    finally:
        await client.aclose()


async def dependency_status(settings: Settings) -> dict[str, str]:
    """Return a safe health summary without disclosing dependency details."""
    postgres_ok, redis_ok = await asyncio.gather(
        probe_postgres(settings.database_url),
        probe_redis(settings.redis_url),
    )
    return {
        "postgres": "ok" if postgres_ok else "unavailable",
        "redis": "ok" if redis_ok else "unavailable",
    }
