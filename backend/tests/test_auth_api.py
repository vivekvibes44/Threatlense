from datetime import timedelta

import pytest

from app.core.security import create_access_token


def test_login_sets_http_only_session_cookie(client, make_user, login):
    make_user()

    response = login()

    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice"
    assert "password_hash" not in body
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/api" in cookie


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice", "wrong-password-123"), ("nobody", "a-long-test-password")],
)
def test_failed_login_gives_the_same_generic_error(
    client, make_user, login, username, password
):
    make_user()

    response = login(username, password)

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid username or password"}
    assert "set-cookie" not in response.headers


def test_inactive_user_cannot_log_in(client, db_session, make_user, login):
    user = make_user()
    user.is_active = False
    db_session.commit()

    assert login().status_code == 401


def test_me_requires_login(client, make_user, login):
    make_user()
    assert client.get("/api/auth/me").status_code == 401

    login()
    response = client.get("/api/auth/me")

    assert response.status_code == 200
    assert response.json()["username"] == "alice"


def test_logout_ends_the_session(client, make_user, login):
    make_user()
    login()

    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 401


def test_existing_session_stops_working_when_user_is_deactivated(
    client, db_session, make_user, login
):
    user = make_user()
    login()
    assert client.get("/api/auth/me").status_code == 200

    user.is_active = False
    db_session.commit()

    assert client.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jwt",
        create_access_token(user_id=1, secret_key="x" * 40, expires_in=timedelta(hours=1)),
    ],
)
def test_invalid_session_cookie_is_rejected(client, make_user, token):
    make_user()

    response = client.get(
        "/api/auth/me", headers={"Cookie": f"threatlens_session={token}"}
    )

    assert response.status_code == 401