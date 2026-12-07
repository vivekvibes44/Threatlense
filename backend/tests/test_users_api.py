from app.models.user import UserRole


def test_anonymous_user_cannot_list_users(client):
    assert client.get("/api/users").status_code == 401


def test_analyst_cannot_list_users(client, make_user, login):
    make_user("analyst1", UserRole.ANALYST)
    login("analyst1")

    assert client.get("/api/users").status_code == 403


def test_administrator_can_list_users(client, make_user, login):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")

    response = client.get("/api/users")

    assert response.status_code == 200
    assert [user["username"] for user in response.json()] == ["boss"]


def test_administrator_creates_an_analyst_who_cannot_manage_users(
    client, make_user, login
):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")

    created = client.post(
        "/api/users",
        json={"username": "Nina", "password": "another-long-password", "role": "analyst"},
    )

    assert created.status_code == 201
    assert created.json()["username"] == "nina"
    assert created.json()["role"] == "analyst"
    assert "password_hash" not in created.json()

    assert login("nina", "another-long-password").status_code == 200
    assert client.get("/api/users").status_code == 403


def test_creating_a_duplicate_username_returns_conflict(client, make_user, login):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")

    response = client.post(
        "/api/users",
        json={"username": "BOSS", "password": "another-long-password", "role": "analyst"},
    )

    assert response.status_code == 409


def test_creating_a_user_with_a_weak_password_is_rejected(client, make_user, login):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")

    response = client.post(
        "/api/users", json={"username": "nina", "password": "short", "role": "analyst"}
    )

    assert response.status_code == 422