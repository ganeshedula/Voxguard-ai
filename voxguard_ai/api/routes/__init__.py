"""Versioned API routes."""

from voxguard_ai.api.routes.audits import router as audits_router
from voxguard_ai.api.routes.auth import router as auth_router
from voxguard_ai.api.routes.calls import router as calls_router
from voxguard_ai.api.routes.health import router as health_router
from voxguard_ai.api.routes.metrics import router as metrics_router
from voxguard_ai.api.routes.policies import router as policies_router
from voxguard_ai.api.routes.reviews import router as reviews_router

__all__ = [
    "audits_router",
    "auth_router",
    "calls_router",
    "health_router",
    "metrics_router",
    "policies_router",
    "reviews_router",
]
