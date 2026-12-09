import os

# Settings requires a JWT secret and is read when the application is imported,
# so this must run before any application module is imported below.
os.environ.setdefault("JWT_SECRET_KEY", "test-only-secret-key-with-at-least-32-characters")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import app.models  # registers all tables on Base.metadata
from app.db.base import Base
from app.db.database import create_db_engine, get_db
from app.main import app as fastapi_app
from app.models.user import UserRole
from app.services.users import create_user

from sqlalchemy import select

from app.models.audit_log import AuditLog

@pytest.fixture
def db_session(tmp_path):
    """A session on a fresh temporary SQLite database with all tables created."""
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield session
    engine.dispose()


@pytest.fixture
def client(db_session):
    """A test client whose requests use the temporary database."""

    def override_get_db():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = override_get_db
    with TestClient(fastapi_app) as test_client:
        yield test_client
    fastapi_app.dependency_overrides.clear()


@pytest.fixture
def make_user(db_session):
    """Create a user directly in the database (password: a-long-test-password)."""

    def _make_user(username="alice", role=UserRole.ANALYST):
        return create_user(
            db_session, username=username, password="a-long-test-password", role=role
        )

    return _make_user


@pytest.fixture
def login(client):
    """Log in through the API; the client keeps the session cookie."""

    def _login(username="alice", password="a-long-test-password"):
        return client.post(
            "/api/auth/login", json={"username": username, "password": password}
        )

    return _login

@pytest.fixture
def audit_entries(db_session):
    """Read audit entries straight from the database, oldest first."""

    def _entries(action=None):
        statement = select(AuditLog).order_by(AuditLog.id)
        if action is not None:
            statement = statement.where(AuditLog.action == action)
        return list(db_session.scalars(statement))

    return _entries
