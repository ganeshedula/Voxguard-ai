def test_request_id_is_preserved(client) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "request-123"})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == "request-123"


def test_request_id_is_generated(client) -> None:
    response = client.get("/health/live")
    assert response.headers["X-Request-ID"]


def test_invalid_request_id_is_replaced(client) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "invalid id"})
    assert response.headers["X-Request-ID"] != "invalid id"
