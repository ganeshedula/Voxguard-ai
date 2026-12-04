"""Integration coverage for PostgreSQL persistence and Redis Streams publication."""

import asyncio
from collections.abc import AsyncIterator

import pytest
from fastapi.testclient import TestClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.ingestion.service import CALL_STREAM
from voxguard_ai.main import create_app

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"


async def reset_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("TRUNCATE TABLE calls CASCADE"))
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(CALL_STREAM)
    finally:
        await redis.aclose()


def _login_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def integration_client() -> AsyncIterator[TestClient]:
    asyncio.run(reset_infrastructure())
    settings = Settings(database_url=POSTGRES_URL, redis_url=REDIS_URL)
    app = create_app(settings)
    with TestClient(app) as client:
        client.headers.update(
            _login_headers(client, "operator", settings.default_operator_password)
        )
        yield client
    asyncio.run(reset_infrastructure())


def test_call_is_persisted_and_published(integration_client: TestClient) -> None:
    payload = {
        "turns": [
            {
                "speaker": "CUSTOMER",
                "content": "  My number is 12345.  ",
                "timestamp": "2026-12-04T10:00:00Z",
            },
            {
                "speaker": "AI_AGENT",
                "content": "I will verify your request.",
                "timestamp": "2026-12-04T10:00:02Z",
            },
        ]
    }
    headers = {"Idempotency-Key": "integration-call-001"}

    first = integration_client.post("/api/v1/calls", json=payload, headers=headers)
    assert first.status_code == 202
    body = first.json()
    assert body["status"] == "PENDING"
    assert body["event_published"] is True
    assert body["duplicate"] is False

    duplicate = integration_client.post("/api/v1/calls", json=payload, headers=headers)
    assert duplicate.status_code == 202
    assert duplicate.json()["id"] == body["id"]
    assert duplicate.json()["duplicate"] is True

    detail = integration_client.get(f"/api/v1/calls/{body['id']}")
    assert detail.status_code == 200
    assert detail.json()["turns"][0]["content"] == "  My number is 12345.  "

    async def stream_count() -> int:
        redis = Redis.from_url(REDIS_URL)
        try:
            return await redis.xlen(CALL_STREAM)
        finally:
            await redis.aclose()

    assert asyncio.run(stream_count()) == 1


def test_call_rejects_missing_idempotency_key(integration_client: TestClient) -> None:
    response = integration_client.post(
        "/api/v1/calls",
        json={"turns": [{"speaker": "CUSTOMER", "content": "hello"}]},
    )
    assert response.status_code == 422


def test_call_rejects_inconsistent_turn_timestamps(integration_client: TestClient) -> None:
    response = integration_client.post(
        "/api/v1/calls",
        headers={"Idempotency-Key": "integration-call-invalid"},
        json={
            "turns": [
                {"speaker": "CUSTOMER", "content": "hello", "timestamp": "2026-12-04T10:00:00Z"},
                {"speaker": "AI_AGENT", "content": "hi"},
            ]
        },
    )
    assert response.status_code == 422
