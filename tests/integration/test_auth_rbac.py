"""Integration tests for JWT/API-key authentication and role-based access control."""

import asyncio
from collections.abc import Iterator
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import Role
from voxguard_ai.ingestion.service import CALL_STREAM
from voxguard_ai.main import create_app

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"


async def reset_auth_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("TRUNCATE TABLE calls, users, policies, audit_logs, system_metrics CASCADE")
            )
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(CALL_STREAM)
    finally:
        await redis.aclose()


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture
def auth_client() -> Iterator[tuple[TestClient, Settings]]:
    asyncio.run(reset_auth_infrastructure())
    settings = Settings(
        database_url=POSTGRES_URL,
        redis_url=REDIS_URL,
        api_keys={
            "ops-api-key-123": "ci-operator:OPERATOR",
            "viewer-api-key-456": "VIEWER",
        },
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, settings
    asyncio.run(reset_auth_infrastructure())


def test_login_all_default_roles_and_lazy_seeding(
    auth_client: tuple[TestClient, Settings],
) -> None:
    client, settings = auth_client
    expected_creds = [
        ("admin", settings.default_admin_password, Role.ADMIN.value),
        ("reviewer", settings.default_reviewer_password, Role.REVIEWER.value),
        ("operator", settings.default_operator_password, Role.OPERATOR.value),
        ("viewer", settings.default_viewer_password, Role.VIEWER.value),
    ]
    for username, password, expected_role in expected_creds:
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["token_type"] == "bearer"
        assert body["expires_in"] == settings.jwt_expire_minutes * 60
        assert body["user"]["username"] == username
        assert body["user"]["role"] == expected_role
        assert body["user"]["is_active"] is True

        me = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["username"] == username
        assert me.json()["role"] == expected_role

    # Clearing users table and logging in again must lazily re-seed defaults.
    async def clear_users() -> None:
        engine = create_async_engine(POSTGRES_URL)
        try:
            async with engine.begin() as conn:
                await conn.execute(text("TRUNCATE TABLE users CASCADE"))
        finally:
            await engine.dispose()

    asyncio.run(clear_users())
    reseeded_login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": settings.default_admin_password},
    )
    assert reseeded_login.status_code == 200
    assert reseeded_login.json()["user"]["role"] == "ADMIN"


def test_login_rejects_invalid_credentials(
    auth_client: tuple[TestClient, Settings],
) -> None:
    client, _ = auth_client
    bad_password = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "wrong-password"},
    )
    assert bad_password.status_code == 401

    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"username": "nobody", "password": "wrong-password"},
    )
    assert unknown_user.status_code == 401


def test_unauthenticated_and_invalid_tokens_return_401(
    auth_client: tuple[TestClient, Settings],
) -> None:
    client, _ = auth_client
    protected_gets = [
        "/api/v1/auth/me",
        "/api/v1/calls",
        "/api/v1/audits",
        "/api/v1/policies",
        "/api/v1/reviews",
        "/api/v1/metrics/summary",
        "/api/v1/metrics/timeseries",
    ]
    for path in protected_gets:
        assert client.get(path).status_code == 401
        assert (
            client.get(path, headers={"Authorization": "Bearer not-a-valid-jwt"}).status_code
            == 401
        )
        assert client.get(path, headers={"X-API-Key": "invalid-key"}).status_code == 401

    # Public routes remain accessible
    assert client.get("/health/live").status_code == 200


def test_api_key_authentication_and_auth_disabled_override(
    auth_client: tuple[TestClient, Settings],
) -> None:
    client, _ = auth_client
    me_ops = client.get("/api/v1/auth/me", headers={"X-API-Key": "ops-api-key-123"})
    assert me_ops.status_code == 200
    assert me_ops.json()["username"] == "ci-operator"
    assert me_ops.json()["role"] == "OPERATOR"

    created = client.post(
        "/api/v1/calls",
        headers={
            "X-API-Key": "ops-api-key-123",
            "Idempotency-Key": "api-key-call-001",
        },
        json={"turns": [{"speaker": "CUSTOMER", "content": "Checking balance"}]},
    )
    assert created.status_code == 202

    forbidden = client.post(
        "/api/v1/calls",
        headers={
            "X-API-Key": "viewer-api-key-456",
            "Idempotency-Key": "api-key-call-002",
        },
        json={"turns": [{"speaker": "CUSTOMER", "content": "Checking balance"}]},
    )
    assert forbidden.status_code == 403

    # With auth_enabled=False, unauthenticated requests succeed as dev-admin,
    # while explicitly supplied invalid tokens are still rejected with 401.
    disabled_app = create_app(
        Settings(database_url=POSTGRES_URL, redis_url=REDIS_URL, auth_enabled=False)
    )
    with TestClient(disabled_app) as open_client:
        dev_me = open_client.get("/api/v1/auth/me")
        assert dev_me.status_code == 200
        assert dev_me.json()["role"] == "ADMIN"

        bad_header = open_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer invalid-token"},
        )
        assert bad_header.status_code == 401


def test_user_management_and_rbac_matrix(
    auth_client: tuple[TestClient, Settings],
) -> None:
    client, settings = auth_client
    tokens = {
        Role.ADMIN: _login(client, "admin", settings.default_admin_password),
        Role.REVIEWER: _login(client, "reviewer", settings.default_reviewer_password),
        Role.OPERATOR: _login(client, "operator", settings.default_operator_password),
        Role.VIEWER: _login(client, "viewer", settings.default_viewer_password),
    }

    # User list & creation: ADMIN only
    for role in (Role.REVIEWER, Role.OPERATOR, Role.VIEWER):
        hdrs = {"Authorization": f"Bearer {tokens[role]}"}
        assert client.get("/api/v1/auth/users", headers=hdrs).status_code == 403
        assert (
            client.post(
                "/api/v1/auth/users",
                headers=hdrs,
                json={"username": f"x_{role.value}", "password": "pw", "role": "VIEWER"},
            ).status_code
            == 403
        )

    admin_hdrs = {"Authorization": f"Bearer {tokens[Role.ADMIN]}"}
    listed = client.get("/api/v1/auth/users", headers=admin_hdrs)
    assert listed.status_code == 200
    assert listed.json()["total"] == 4

    created_user = client.post(
        "/api/v1/auth/users",
        headers=admin_hdrs,
        json={"username": "auditor2", "password": "custom-pass-123", "role": "REVIEWER"},
    )
    assert created_user.status_code == 201
    assert created_user.json()["username"] == "auditor2"
    assert created_user.json()["role"] == "REVIEWER"

    duplicate_user = client.post(
        "/api/v1/auth/users",
        headers=admin_hdrs,
        json={"username": "auditor2", "password": "custom-pass-123", "role": "REVIEWER"},
    )
    assert duplicate_user.status_code == 409

    new_token = _login(client, "auditor2", "custom-pass-123")
    assert client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {new_token}"}
    ).status_code == 200

    # Call ingestion RBAC: ADMIN & OPERATOR allowed; REVIEWER & VIEWER forbidden
    for role in (Role.ADMIN, Role.OPERATOR):
        resp = client.post(
            "/api/v1/calls",
            headers={
                "Authorization": f"Bearer {tokens[role]}",
                "Idempotency-Key": f"rbac-call-{role.value}",
            },
            json={"turns": [{"speaker": "CUSTOMER", "content": "Hello"}]},
        )
        assert resp.status_code == 202

        bulk_resp = client.post(
            "/api/v1/calls/bulk",
            headers={"Authorization": f"Bearer {tokens[role]}"},
            json={
                "calls": [
                    {
                        "idempotency_key": f"rbac-bulk-{role.value}",
                        "turns": [{"speaker": "CUSTOMER", "content": "Bulk hello"}],
                    }
                ]
            },
        )
        assert bulk_resp.status_code == 202

    for role in (Role.REVIEWER, Role.VIEWER):
        resp = client.post(
            "/api/v1/calls",
            headers={
                "Authorization": f"Bearer {tokens[role]}",
                "Idempotency-Key": f"rbac-call-denied-{role.value}",
            },
            json={"turns": [{"speaker": "CUSTOMER", "content": "Hello"}]},
        )
        assert resp.status_code == 403

        bulk_resp = client.post(
            "/api/v1/calls/bulk",
            headers={"Authorization": f"Bearer {tokens[role]}"},
            json={
                "calls": [
                    {
                        "idempotency_key": f"rbac-bulk-denied-{role.value}",
                        "turns": [{"speaker": "CUSTOMER", "content": "Bulk hello"}],
                    }
                ]
            },
        )
        assert bulk_resp.status_code == 403

    # Read endpoints allowed for all 4 roles
    for role in Role:
        hdrs = {"Authorization": f"Bearer {tokens[role]}"}
        assert client.get("/api/v1/calls", headers=hdrs).status_code == 200
        assert client.get("/api/v1/audits", headers=hdrs).status_code == 200
        assert client.get("/api/v1/policies", headers=hdrs).status_code == 200
        assert client.get("/api/v1/reviews", headers=hdrs).status_code == 200
        assert client.get("/api/v1/metrics/summary", headers=hdrs).status_code == 200
        assert client.get("/api/v1/metrics/timeseries", headers=hdrs).status_code == 200

    # Policy mutation RBAC: ADMIN only
    policy_payload = {
        "policy_key": "custom_test_policy",
        "name": "Custom Test Policy",
        "enabled": True,
        "configuration": {
            "rule_type": "prohibited_content",
            "severity": "HIGH",
            "description": "Custom policy test",
            "target_speakers": ["AI_AGENT"],
            "patterns": [{"name": "p1", "label": "P1", "regex": r"\bforbidden\b"}],
        },
    }
    for role in (Role.OPERATOR, Role.REVIEWER, Role.VIEWER):
        hdrs = {"Authorization": f"Bearer {tokens[role]}"}
        assert client.post("/api/v1/policies", headers=hdrs, json=policy_payload).status_code == 403
        assert (
            client.patch(
                "/api/v1/policies/pii_disclosure",
                headers=hdrs,
                json={"enabled": False},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/policies/pii_disclosure/versions",
                headers=hdrs,
                json={"configuration": policy_payload["configuration"]},
            ).status_code
            == 403
        )

    # Human review mutation RBAC: OPERATOR & VIEWER forbidden (403);
    # ADMIN & REVIEWER pass RBAC (reaching 404 on nonexistent violation)
    fake_violation_id = str(uuid4())
    for role in (Role.OPERATOR, Role.VIEWER):
        hdrs = {"Authorization": f"Bearer {tokens[role]}"}
        assert (
            client.post(f"/api/v1/reviews/{fake_violation_id}/claim", headers=hdrs).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/reviews/{fake_violation_id}/decision",
                headers=hdrs,
                json={"status": "CONFIRMED"},
            ).status_code
            == 403
        )
    for role in (Role.ADMIN, Role.REVIEWER):
        hdrs = {"Authorization": f"Bearer {tokens[role]}"}
        assert (
            client.post(f"/api/v1/reviews/{fake_violation_id}/claim", headers=hdrs).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/reviews/{fake_violation_id}/decision",
                headers=hdrs,
                json={"status": "CONFIRMED"},
            ).status_code
            == 404
        )
