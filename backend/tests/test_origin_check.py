def test_state_changing_request_from_foreign_origin_is_blocked(client):
    response = client.post("/api/auth/logout", headers={"Origin": "https://evil.example"})

    assert response.status_code == 403


def test_state_changing_request_from_allowed_origin_passes(client):
    response = client.post("/api/auth/logout", headers={"Origin": "http://localhost:5173"})

    assert response.status_code == 204


def test_safe_requests_are_not_origin_checked(client):
    response = client.get("/api/health", headers={"Origin": "https://evil.example"})

    assert response.status_code == 200