from datetime import timedelta

import pytest
from sqlalchemy.exc import IntegrityError

from app.db.types import utc_now
from app.models.security_event import (
    EventCategory,
    EventSeverity,
    EventStatus,
    EventType,
    SecurityEvent,
)


def make_event(**overrides) -> SecurityEvent:
    values = {
        "event_type": EventType.FILE_ACCESS,
        "event_category": EventCategory.FILE,
        "timestamp": utc_now(),
        "ingested_at": utc_now(),
        "status": EventStatus.UNKNOWN,
        "severity": EventSeverity.INFO,
        "raw_event": {"k": "v"},
    }
    return SecurityEvent(**(values | overrides))


def test_database_rejects_an_out_of_range_port(db_session):
    db_session.add(make_event(destination_port=70000))

    with pytest.raises(IntegrityError):
        db_session.commit()


def test_json_columns_and_timestamps_round_trip(db_session):
    event = make_event(raw_event={"nested": {"a": [1, 2]}}, normalized_details={"x": 1})
    db_session.add(event)
    db_session.commit()
    db_session.expire_all()

    stored = db_session.get(SecurityEvent, event.id)

    assert stored.raw_event == {"nested": {"a": [1, 2]}}
    assert stored.normalized_details == {"x": 1}
    assert stored.timestamp.utcoffset() == timedelta(0)