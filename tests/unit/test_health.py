from voxguard_ai.core import health


def test_liveness(client) -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness_when_dependencies_are_available(client, monkeypatch) -> None:
    async def available(_: str) -> bool:
        return True

    monkeypatch.setattr(health, "probe_postgres", available)
    monkeypatch.setattr(health, "probe_redis", available)

    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "dependencies": {"postgres": "ok", "redis": "ok"},
    }


def test_readiness_when_a_dependency_is_unavailable(client, monkeypatch) -> None:
    async def unavailable(_: str) -> bool:
        return False

    monkeypatch.setattr(health, "probe_postgres", unavailable)
    monkeypatch.setattr(health, "probe_redis", unavailable)

    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["dependencies"] == {"postgres": "unavailable", "redis": "unavailable"}
