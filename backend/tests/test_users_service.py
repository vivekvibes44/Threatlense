import pytest

from app.models.user import UserRole
from app.services.users import (
    UserAlreadyExistsError,
    UserValidationError,
    create_user,
    get_user_by_username,
)


def test_create_user_normalizes_username_and_hashes_password(db_session):
    user = create_user(
        db_session, username="  Alice ", password="a-long-password-1", role=UserRole.ANALYST
    )

    assert user.username == "alice"
    assert user.password_hash != "a-long-password-1"
    assert user.password_hash.startswith("$argon2")
    assert get_user_by_username(db_session, "ALICE").id == user.id


def test_duplicate_username_is_rejected_ignoring_case(db_session):
    create_user(
        db_session, username="alice", password="a-long-password-1", role=UserRole.ANALYST
    )

    with pytest.raises(UserAlreadyExistsError):
        create_user(
            db_session,
            username="ALICE",
            password="another-long-pass-2",
            role=UserRole.ADMINISTRATOR,
        )


def test_short_password_is_rejected(db_session):
    with pytest.raises(UserValidationError):
        create_user(db_session, username="alice", password="short", role=UserRole.ANALYST)


def test_invalid_username_is_rejected(db_session):
    with pytest.raises(UserValidationError):
        create_user(
            db_session,
            username="bad name!",
            password="a-long-password-1",
            role=UserRole.ANALYST,
        )