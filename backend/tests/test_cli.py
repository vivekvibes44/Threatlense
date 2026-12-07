from sqlalchemy.orm import sessionmaker

from app.cli import main
from app.models.user import UserRole
from app.services.users import get_user_by_username


def test_create_admin_creates_an_administrator(db_session, monkeypatch):
    monkeypatch.setattr("app.cli.SessionLocal", sessionmaker(bind=db_session.get_bind()))
    monkeypatch.setattr("app.cli.getpass.getpass", lambda prompt="": "a-long-test-password")

    exit_code = main(["create-admin", "Alice"])

    user = get_user_by_username(db_session, "alice")
    assert exit_code == 0
    assert user is not None
    assert user.role is UserRole.ADMINISTRATOR


def test_create_admin_fails_when_passwords_do_not_match(db_session, monkeypatch):
    monkeypatch.setattr("app.cli.SessionLocal", sessionmaker(bind=db_session.get_bind()))
    answers = iter(["a-long-test-password", "a-different-password"])
    monkeypatch.setattr("app.cli.getpass.getpass", lambda prompt="": next(answers))

    exit_code = main(["create-admin", "alice"])

    assert exit_code == 1
    assert get_user_by_username(db_session, "alice") is None