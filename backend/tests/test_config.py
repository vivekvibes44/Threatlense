import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_database_url_can_be_overridden_by_environment(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///override.db")

    settings = Settings(_env_file=None)  # pyright: ignore[reportCallIssue]

    assert settings.database_url == "sqlite:///override.db"


def test_default_database_is_a_sqlite_file(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)

    settings = Settings(_env_file=None)  # pyright: ignore[reportCallIssue]

    assert settings.database_url.startswith("sqlite:///")
    assert settings.database_url.endswith("threatlens.db")


def test_missing_jwt_secret_is_rejected(monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # pyright: ignore[reportCallIssue]


def test_short_jwt_secret_is_rejected(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "too-short")

    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # pyright: ignore[reportCallIssue]