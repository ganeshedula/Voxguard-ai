"""Typed runtime configuration."""

from functools import lru_cache

from pydantic import AnyHttpUrl, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-backed application configuration."""

    model_config = SettingsConfigDict(env_prefix="VOXGUARD_", case_sensitive=False)

    environment: str = "development"
    log_level: str = "INFO"
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)
    database_url: str = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
    redis_url: str = "redis://localhost:6379/0"
    cors_origins: list[AnyHttpUrl] = ["http://localhost:5173"]
    worker_id: str | None = None
    worker_max_retries: int = Field(default=3, ge=1, le=20)
    worker_retry_base_seconds: float = Field(default=1.0, ge=0.0, le=300.0)
    worker_poll_seconds: float = Field(default=1.0, gt=0.0, le=30.0)

    # Auth & RBAC
    auth_enabled: bool = True
    jwt_secret: str = "voxguard-dev-jwt-secret-change-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=480, ge=5, le=10080)
    api_keys: dict[str, str] = Field(default_factory=dict)
    seed_on_startup: bool = True
    default_admin_password: str = "admin-dev-pass"
    default_reviewer_password: str = "reviewer-dev-pass"
    default_operator_password: str = "operator-dev-pass"
    default_viewer_password: str = "viewer-dev-pass"

    # Hybrid LLM Auditor
    llm_enabled: bool = True
    llm_provider: str = "auto"
    llm_api_key: str | None = None
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = Field(default=15.0, gt=0.1, le=120.0)

    # Outbox Sweeper
    outbox_poll_seconds: float = Field(default=2.0, gt=0.05, le=60.0)
    outbox_batch_size: int = Field(default=50, ge=1, le=500)
    outbox_min_age_seconds: float = Field(default=2.0, ge=0.0, le=60.0)
    outbox_retry_base_seconds: float = Field(default=2.0, ge=0.0, le=300.0)
    outbox_retry_max_seconds: float = Field(default=300.0, ge=1.0, le=3600.0)


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide validated settings instance."""
    return Settings()
