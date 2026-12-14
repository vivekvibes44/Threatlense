from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.db.types import utc_now
from app.models.security_event import EventType, SecurityEvent
from app.services.ingestion import MAX_BATCH_SIZE, ingest_event, ingest_events
from app.services.normalization import EventValidationError


def good_event(**overrides):
    event = {
        "event_type": "login_failure",
        "timestamp": (utc_now() - timedelta(minutes=1)).isoformat(),
        "source_ip": "203.0.113.7",
        "username": "Admin",
    }
    return event | overrides


def count_events(db_session) -> int:
    return db_session.scalar(select(func.count()).select_from(SecurityEvent))


def test_ingested_event_is_stored_with_an_id_and_timestamps(db_session):
    event = ingest_event(db_session, good_event())
    db_session.expire_all()  # force a fresh read from the database

    stored = db_session.get(SecurityEvent, event.id)

    assert stored is not None
    assert stored.event_type is EventType.LOGIN_FAILURE
    assert stored.username == "admin"
    assert stored.timestamp.tzinfo is not None
    assert stored.ingested_at >= stored.timestamp
    assert stored.raw_event["username"] == "Admin"


def test_malformed_event_is_rejected_and_nothing_is_stored(db_session):
    with pytest.raises(EventValidationError):
        ingest_event(db_session, good_event(source_ip="not-an-ip"))

    assert count_events(db_session) == 0


def test_batch_keeps_valid_events_and_reports_the_rest(db_session):
    result = ingest_events(
        db_session,
        [good_event(), good_event(source_ip="nope"), "garbage", good_event(username="bob")],
    )

    assert len(result.accepted) == 2
    assert [item.index for item in result.rejected] == [1, 2]
    assert count_events(db_session) == 2


def test_oversized_batch_is_refused(db_session):
    with pytest.raises(ValueError, match="at most"):
        ingest_events(db_session, [good_event()] * (MAX_BATCH_SIZE + 1))