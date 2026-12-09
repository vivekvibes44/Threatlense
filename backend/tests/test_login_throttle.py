from datetime import timedelta

from app.db.types import utc_now
from app.models.audit_log import AuditLog, AuditOutcome

WRONG = "wrong-password-123"


def test_login_is_blocked_after_too_many_failures(client, make_user, login, audit_entries):
    make_user()
    for _ in range(5):
        assert login("alice", WRONG).status_code == 401

    response = login()  # the correct password, but the account is locked for now

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0
    assert audit_entries("auth.login")[-1].outcome is AuditOutcome.BLOCKED


def test_other_usernames_are_not_affected(client, make_user, login):
    make_user("alice")
    make_user("bob")
    for _ in range(5):
        login("alice", WRONG)

    assert login("alice").status_code == 429
    assert login("bob").status_code == 200


def test_successful_login_resets_the_failure_count(client, make_user, login):
    make_user()
    for _ in range(4):
        login("alice", WRONG)
    assert login().status_code == 200

    for _ in range(4):
        login("alice", WRONG)

    assert login().status_code == 200  # 8 failures in total, but never 5 in a row


def test_many_usernames_from_one_address_are_blocked(client, login):
    for index in range(20):
        assert login(f"user{index:02d}", WRONG).status_code == 401

    assert login("someone-new", WRONG).status_code == 429


def test_old_failures_no_longer_count(client, db_session, make_user, login):
    make_user()
    long_ago = utc_now() - timedelta(minutes=20)
    for _ in range(5):
        db_session.add(
            AuditLog(
                occurred_at=long_ago,
                action="auth.login",
                outcome=AuditOutcome.FAILURE,
                actor_username="alice",
                ip_address="testclient",
            )
        )
    db_session.commit()

    assert login("alice", WRONG).status_code == 401  # not 429
    assert login().status_code == 200