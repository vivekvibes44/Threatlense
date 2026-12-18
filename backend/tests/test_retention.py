from app.models.security_event import SecurityEvent
from app.services.ingestion import ingest_events, prune_events
from sqlalchemy import select


def stored_ids(db):
    return list(db.scalars(select(SecurityEvent.id).order_by(SecurityEvent.id)))


def test_the_oldest_events_are_pruned_beyond_the_cap(db_session, raw_event):
    events = ingest_events(
        db_session, [raw_event("file_access", seconds_ago=20 - i) for i in range(10)]
    ).accepted

    removed = prune_events(db_session, 6)

    assert removed == 4
    assert stored_ids(db_session) == [e.id for e in events[4:]]


def test_nothing_is_pruned_under_the_cap(db_session, raw_event):
    ingest_events(db_session, [raw_event("file_access") for _ in range(3)])

    assert prune_events(db_session, 10) == 0
    assert len(stored_ids(db_session)) == 3


def test_pruning_events_keeps_the_alerts_that_used_them(db_session, incident_factory):
    _, alert, _ = incident_factory()

    prune_events(db_session, 0)
    db_session.expire_all()

    assert alert.events == []
    assert alert.event_count == 3  # the alert still remembers how many events triggered it