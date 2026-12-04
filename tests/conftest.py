import pytest
from fastapi.testclient import TestClient

from voxguard_ai.core.config import Settings
from voxguard_ai.main import create_app


@pytest.fixture
def app():
    return create_app(
        Settings(
            database_url="postgresql+asyncpg://unused:unused@localhost:5432/unused",
            redis_url="redis://localhost:6379/0",
        )
    )


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client
