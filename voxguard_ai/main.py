"""VoxGuard FastAPI application entry point."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from redis.asyncio import Redis

from voxguard_ai.api.auth import ensure_default_users_seeded
from voxguard_ai.api.routes import (
    audits_router,
    auth_router,
    calls_router,
    health_router,
    metrics_router,
    policies_router,
    reviews_router,
)
from voxguard_ai.core.config import Settings, get_settings
from voxguard_ai.core.logging import CorrelationIdMiddleware, configure_logging
from voxguard_ai.database.session import Database
from voxguard_ai.ingestion.service import IngestionService
from voxguard_ai.safety.policies import ensure_default_policies_seeded


async def _safe_startup_seed(database: Database, settings: Settings) -> None:
    """Seed default users and policies if DB is reachable; log and skip otherwise."""
    logger = structlog.get_logger("startup")
    try:
        async with database.session_factory() as session:
            await ensure_default_users_seeded(session, settings, commit=False)
            await ensure_default_policies_seeded(session, commit=False)
            await session.commit()
    except Exception as exc:
        logger.warning("startup_seeding_skipped", error_type=type(exc).__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create a configured VoxGuard API application."""
    runtime_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(runtime_settings.log_level)
        if runtime_settings.seed_on_startup:
            await _safe_startup_seed(app.state.database, runtime_settings)
        try:
            yield
        finally:
            await app.state.redis.aclose()
            await app.state.database.dispose()

    app = FastAPI(title="VoxGuard AI", version="0.1.0", lifespan=lifespan)
    app.state.settings = runtime_settings
    app.state.database = Database(runtime_settings.database_url)
    app.state.redis = Redis.from_url(runtime_settings.redis_url)
    app.state.ingestion_service = IngestionService(
        app.state.database.session_factory, app.state.redis
    )
    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[str(origin).rstrip("/") for origin in runtime_settings.cors_origins],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-Request-ID",
            "X-API-Key",
        ],
    )
    app.include_router(health_router, prefix="/health")
    app.include_router(auth_router, prefix="/api/v1/auth")
    app.include_router(calls_router, prefix="/api/v1/calls")
    app.include_router(audits_router, prefix="/api/v1/audits")
    app.include_router(policies_router, prefix="/api/v1/policies")
    app.include_router(reviews_router, prefix="/api/v1/reviews")
    app.include_router(metrics_router, prefix="/api/v1/metrics")
    return app


app = create_app()
