from app.models.audit_log import AuditOutcome
from app.models.user import UserRole


def test_successful_login_is_audited(client, make_user, login, audit_entries):
    user = make_user()

    login()

    (entry,) = audit_entries("auth.login")
    assert entry.outcome is AuditOutcome.SUCCESS
    assert entry.actor_user_id == user.id
    assert entry.actor_username == "alice"
    assert entry.ip_address == "testclient"


def test_failed_login_is_audited_with_the_attempted_username(
    client, make_user, login, audit_entries
):
    make_user()

    login("alice", "wrong-password-123")

    (entry,) = audit_entries("auth.login")
    assert entry.outcome is AuditOutcome.FAILURE
    assert entry.actor_user_id is None
    assert entry.actor_username == "alice"


def test_text_that_is_not_a_valid_username_is_never_stored(
    client, make_user, login, audit_entries
):
    make_user()

    login("My Secret Pass!", "wrong-password-123")

    (entry,) = audit_entries("auth.login")
    assert entry.actor_username == "(invalid)"


def test_passwords_never_appear_in_audit_entries(client, make_user, login, audit_entries):
    make_user()

    login("alice", "super-secret-wrong-pw")
    login()

    stored = str(
        [
            (e.action, e.outcome, e.actor_username, e.target_type, e.target_id, e.details)
            for e in audit_entries()
        ]
    )
    assert "super-secret-wrong-pw" not in stored
    assert "a-long-test-password" not in stored


def test_logout_is_audited(client, make_user, login, audit_entries):
    make_user()
    login()

    client.post("/api/auth/logout")

    (entry,) = audit_entries("auth.logout")
    assert entry.actor_username == "alice"
    assert entry.outcome is AuditOutcome.SUCCESS


def test_user_creation_is_audited(client, make_user, login, audit_entries):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")

    created = client.post(
        "/api/users",
        json={"username": "nina", "password": "another-long-password", "role": "analyst"},
    ).json()

    (entry,) = audit_entries("user.create")
    assert entry.actor_username == "boss"
    assert entry.target_type == "user"
    assert entry.target_id == str(created["id"])
    assert entry.details == {"username": "nina", "role": "analyst"}


def test_denied_access_is_audited(client, make_user, login, audit_entries):
    make_user("analyst1", UserRole.ANALYST)
    login("analyst1")

    assert client.get("/api/users").status_code == 403

    (entry,) = audit_entries("authz.denied")
    assert entry.outcome is AuditOutcome.DENIED
    assert entry.actor_username == "analyst1"
    assert entry.details == {"method": "GET", "path": "/api/users"}


def test_administrator_can_filter_and_page_through_the_audit_log(client, make_user, login):
    make_user("boss", UserRole.ADMINISTRATOR)
    login("boss")
    for _ in range(3):
        login("boss", "wrong-password-123")

    failures = client.get(
        "/api/audit-logs", params={"action": "auth.login", "outcome": "failure"}
    ).json()
    assert failures["total"] == 3
    assert len(failures["items"]) == 3
    assert failures["items"][0]["id"] > failures["items"][-1]["id"]  # newest first

    page = client.get("/api/audit-logs", params={"limit": 2, "offset": 1}).json()
    assert page["total"] == 4  # one success and three failures
    assert (page["limit"], page["offset"]) == (2, 1)
    assert len(page["items"]) == 2


def test_audit_log_is_for_administrators_only(client, make_user, login):
    make_user("analyst1", UserRole.ANALYST)
    assert client.get("/api/audit-logs").status_code == 401

    login("analyst1")

    assert client.get("/api/audit-logs").status_code == 403