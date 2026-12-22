import os

os.environ["LLM_PROVIDER"] = "disabled"  # before the app reads .env

import itertools
import os

# Settings requires a JWT secret and is read when the application is imported,
# so this must run before any application module is imported below.
os.environ.setdefault("JWT_SECRET_KEY", "test-only-secret-key-with-at-least-32-characters")

import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

import app.models  # registers all tables on Base.metadata
from app.ai.provider import LLMProvider, LLMRequest, LLMResponse
from app.core.http_client import ExternalServiceError
from app.correlation.service import correlate_alert
from app.db.base import Base
from app.db.database import SessionLocal, create_db_engine, get_db
from app.db.types import utc_now
from app.detection.results import DetectionResult
from app.main import app as fastapi_app
from app.models.alert import AlertSource
from app.models.audit_log import AuditLog
from app.models.enums import AlertSeverity
from app.models.user import UserRole
from app.services.alerts import upsert_alert
from app.services.detection_rules import seed_default_rules
from app.services.ingestion import ingest_events
from app.services.users import create_user
from app.simulator.manager import SimulationManager
from app.threat_intel.service import seed_threat_indicators
from app.api.routes.simulations import get_manager

PASSWORD = "a-long-test-password"


class FakeProvider(LLMProvider):
    """A stand-in language model: no network, and it records what it was asked."""

    name = "fake"

    def __init__(self) -> None:
        super().__init__("fake-model")
        self.text = "A cautious answer."
        self.fail = False
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if self.fail:
            raise ExternalServiceError("simulated provider failure")
        return LLMResponse(text=self.text, model=self.model, provider=self.name)


# ----------------------------------------------------------------- database


@pytest.fixture
def db_session(tmp_path):
    """A session on a fresh temporary SQLite database with all tables created."""
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield session
    engine.dispose()


@pytest.fixture
def session_factory(db_session):
    """New sessions on the same temporary database (used by background threads)."""
    return sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)


@pytest.fixture
def seeded_db(db_session):
    """The temporary database with the default rules and demo indicators loaded."""
    seed_default_rules(db_session)
    seed_threat_indicators(db_session)
    return db_session


# ------------------------------------------------------------- HTTP clients


@pytest.fixture
def client(db_session, session_factory):
    """A test client whose requests, and whose start-up work, use the temporary database."""

    def override_get_db():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = override_get_db
    fastapi_app.state.session_factory = session_factory
    with TestClient(fastapi_app) as test_client:  # runs start-up (seeding) on the test database
        yield test_client
    fastapi_app.dependency_overrides.clear()
    fastapi_app.state.session_factory = SessionLocal


@pytest.fixture
def make_user(db_session):
    """Create a user directly in the database (password: a-long-test-password)."""

    def _make_user(username="alice", role=UserRole.ANALYST):
        return create_user(db_session, username=username, password=PASSWORD, role=role)

    return _make_user


@pytest.fixture
def login(client):
    """Log in through the API; the client keeps the session cookie."""

    def _login(username="alice", password=PASSWORD):
        return client.post("/api/auth/login", json={"username": username, "password": password})

    return _login


@pytest.fixture
def admin_client(client, make_user):
    """The main test client, signed in as the administrator 'boss'."""
    make_user("boss", UserRole.ADMINISTRATOR)
    assert client.post(
        "/api/auth/login", json={"username": "boss", "password": PASSWORD}
    ).status_code == 200
    return client


@pytest.fixture
def analyst_client(client, make_user):
    """A second client (its own cookies), signed in as the analyst 'nina'."""
    make_user("nina", UserRole.ANALYST)
    second = TestClient(fastapi_app)
    assert second.post(
        "/api/auth/login", json={"username": "nina", "password": PASSWORD}
    ).status_code == 200
    return second


@pytest.fixture
def audit_entries(db_session):
    """Read audit entries straight from the database, oldest first."""

    def _entries(action=None):
        statement = select(AuditLog).order_by(AuditLog.id)
        if action is not None:
            statement = statement.where(AuditLog.action == action)
        return list(db_session.scalars(statement))

    return _entries


# ------------------------------------------------------------- test data


@pytest.fixture
def raw_event():
    """Build a raw event dict whose timestamp is `seconds_ago` before now."""

    def build(event_type: str, seconds_ago: float = 1.0, **fields):
        return {
            "event_type": event_type,
            "timestamp": (utc_now() - timedelta(seconds=seconds_ago)).isoformat(),
            **fields,
        }

    return build


@pytest.fixture
def make_result():
    """Build a detection finding, with sensible defaults, for the alert service."""

    def build(**overrides) -> DetectionResult:
        now = utc_now()
        values = {
            "source_type": AlertSource.RULE,
            "rule_key": "brute_force_login",
            "title": "Test alert",
            "description": "A test finding.",
            "severity": AlertSeverity.HIGH,
            "dedup_key": "test-key",
            "first_event_at": now,
            "last_event_at": now,
            "event_ids": [],
            "score": 0.5,
            "source_ip": "203.0.113.7",
            "details": {},
            "mitre_techniques": ["T1110"],
        }
        return DetectionResult(**(values | overrides))

    return build


@pytest.fixture
def alert_factory(db_session, make_result):
    """Create alerts (each with its own dedup key unless one is given)."""
    counter = itertools.count(1)

    def build(**overrides):
        overrides.setdefault("dedup_key", f"alert-{next(counter)}")
        alert, _ = upsert_alert(db_session, make_result(**overrides))
        return alert

    return build


@pytest.fixture
def incident_factory(db_session, raw_event, make_result):
    """Create an incident from one alert that has three real events. Returns (incident, alert, events)."""
    counter = itertools.count(1)

    def build(
        source_ip="203.0.113.7",
        username="admin",
        asset_id="srv-web-01",
        severity=AlertSeverity.HIGH,
        techniques=("T1110",),
    ):
        number = next(counter)
        raws = [
            raw_event(
                "login_failure", seconds_ago=10 - i, source_ip=source_ip,
                destination_ip="10.0.0.5", username=username, asset_id=asset_id,
            )
            for i in range(3)
        ]
        events = ingest_events(db_session, raws).accepted
        result = make_result(
            dedup_key=f"incident-alert-{number}",
            title=f"Test alert {number}",
            source_ip=source_ip,
            destination_ip="10.0.0.5",
            username=username,
            asset_id=asset_id,
            severity=severity,
            mitre_techniques=list(techniques),
            event_ids=[event.id for event in events],
            first_event_at=events[0].timestamp,
            last_event_at=events[-1].timestamp,
        )
        alert, _ = upsert_alert(db_session, result)
        return correlate_alert(db_session, alert).incident, alert, events

    return build


@pytest.fixture
def fake_provider():
    return FakeProvider()


@pytest.fixture
def sim_manager(session_factory):
    """A simulation manager on the temporary database; stopped when the test ends."""
    manager = SimulationManager(session_factory=session_factory)
    yield manager
    manager.shutdown()


@pytest.fixture
def wait_until():
    def wait(predicate, timeout: float = 30.0, interval: float = 0.1) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return False

    return wait

@pytest.fixture
def use_test_manager(client, sim_manager):
    """Make the simulation API use the test manager (test database, no leftovers)."""
    fastapi_app.dependency_overrides[get_manager] = lambda: sim_manager
    return sim_manager


@pytest.fixture
def await_run(db_session, wait_until):
    """Poll a simulation through the API until it is no longer running."""

    def wait(client, run_id):
        def finished():
            db_session.expire_all()  # the shared test session would otherwise show stale rows
            return client.get(f"/api/simulations/{run_id}").json()["status"] != "running"

        assert wait_until(finished)
        db_session.expire_all()
        return client.get(f"/api/simulations/{run_id}").json()

    return wait