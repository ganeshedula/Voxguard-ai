import pytest
from pydantic import ValidationError

from voxguard_ai.core.config import Settings


def test_settings_reject_invalid_port() -> None:
    with pytest.raises(ValidationError):
        Settings(port=70000)


def test_settings_accepts_expected_defaults() -> None:
    settings = Settings()
    assert settings.environment == "development"
    assert settings.port == 8000


def test_settings_auth_llm_and_outbox_defaults() -> None:
    settings = Settings()

    assert settings.auth_enabled is True
    assert settings.jwt_secret == "voxguard-dev-jwt-secret-change-in-production"
    assert settings.jwt_algorithm == "HS256"
    assert settings.jwt_expire_minutes == 480
    assert settings.api_keys == {}
    assert settings.seed_on_startup is True
    assert settings.default_admin_password == "admin-dev-pass"
    assert settings.default_reviewer_password == "reviewer-dev-pass"
    assert settings.default_operator_password == "operator-dev-pass"
    assert settings.default_viewer_password == "viewer-dev-pass"

    assert settings.llm_enabled is True
    assert settings.llm_provider == "auto"
    assert settings.llm_api_key is None
    assert settings.llm_base_url == "https://api.openai.com/v1"
    assert settings.llm_model == "gpt-4o-mini"
    assert settings.llm_timeout_seconds == 15.0

    assert settings.outbox_poll_seconds == 2.0
    assert settings.outbox_batch_size == 50
    assert settings.outbox_min_age_seconds == 2.0
    assert settings.outbox_retry_base_seconds == 2.0
    assert settings.outbox_retry_max_seconds == 300.0


def test_settings_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VOXGUARD_AUTH_ENABLED", "false")
    monkeypatch.setenv("VOXGUARD_JWT_SECRET", "super-secret-value")
    monkeypatch.setenv("VOXGUARD_JWT_EXPIRE_MINUTES", "60")
    monkeypatch.setenv("VOXGUARD_API_KEYS", '{"key-1":"ADMIN","key-2":"alice:REVIEWER"}')
    monkeypatch.setenv("VOXGUARD_SEED_ON_STARTUP", "false")
    monkeypatch.setenv("VOXGUARD_LLM_ENABLED", "false")
    monkeypatch.setenv("VOXGUARD_LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("VOXGUARD_LLM_API_KEY", "sk-test-123")
    monkeypatch.setenv("VOXGUARD_LLM_BASE_URL", "https://llm.internal/v1")
    monkeypatch.setenv("VOXGUARD_LLM_MODEL", "custom-model")
    monkeypatch.setenv("VOXGUARD_LLM_TIMEOUT_SECONDS", "30.5")
    monkeypatch.setenv("VOXGUARD_OUTBOX_POLL_SECONDS", "5.0")
    monkeypatch.setenv("VOXGUARD_OUTBOX_BATCH_SIZE", "100")
    monkeypatch.setenv("VOXGUARD_OUTBOX_MIN_AGE_SECONDS", "0.5")
    monkeypatch.setenv("VOXGUARD_OUTBOX_RETRY_BASE_SECONDS", "4.0")
    monkeypatch.setenv("VOXGUARD_OUTBOX_RETRY_MAX_SECONDS", "600.0")

    settings = Settings()

    assert settings.auth_enabled is False
    assert settings.jwt_secret == "super-secret-value"
    assert settings.jwt_expire_minutes == 60
    assert settings.api_keys == {"key-1": "ADMIN", "key-2": "alice:REVIEWER"}
    assert settings.seed_on_startup is False
    assert settings.llm_enabled is False
    assert settings.llm_provider == "openai_compatible"
    assert settings.llm_api_key == "sk-test-123"
    assert settings.llm_base_url == "https://llm.internal/v1"
    assert settings.llm_model == "custom-model"
    assert settings.llm_timeout_seconds == 30.5
    assert settings.outbox_poll_seconds == 5.0
    assert settings.outbox_batch_size == 100
    assert settings.outbox_min_age_seconds == 0.5
    assert settings.outbox_retry_base_seconds == 4.0
    assert settings.outbox_retry_max_seconds == 600.0


@pytest.mark.parametrize(
    ("kwargs"),
    [
        {"jwt_expire_minutes": 4},
        {"jwt_expire_minutes": 10081},
        {"llm_timeout_seconds": 0.1},
        {"llm_timeout_seconds": 120.1},
        {"outbox_poll_seconds": 0.05},
        {"outbox_poll_seconds": 60.1},
        {"outbox_batch_size": 0},
        {"outbox_batch_size": 501},
        {"outbox_min_age_seconds": -0.1},
        {"outbox_min_age_seconds": 60.1},
        {"outbox_retry_base_seconds": -0.1},
        {"outbox_retry_base_seconds": 300.1},
        {"outbox_retry_max_seconds": 0.5},
        {"outbox_retry_max_seconds": 3601.0},
    ],
)
def test_settings_bounds_validation(kwargs: dict[str, float | int]) -> None:
    with pytest.raises(ValidationError):
        Settings(**kwargs)
