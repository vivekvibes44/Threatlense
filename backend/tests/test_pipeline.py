import pytest
from sqlalchemy import func, select

from app.core.event_bus import (
    ALERT_CREATED,
    ALERT_UPDATED,
    EVENTS_INGESTED,
    INCIDENT_CREATED,
    bus,
)
from app.models.alert import Alert
from app.services.ingestion import ingest_events
from app.services.pipeline import process_events

TOPICS = (EVENTS_INGESTED, ALERT_CREATED, ALERT_UPDATED, INCIDENT_CREATED)


@pytest.fixture
def messages():
    captured = []

    def handler(topic, payload):
        captured.append((topic, payload))

    for topic in TOPICS:
        bus.subscribe(topic, handler)
    yield captured
    for topic in TOPICS:
        bus.unsubscribe(topic, handler)


def failures(raw_event, count, first_seconds_ago):
    return [
        raw_event(
            "login_failure", seconds_ago=first_seconds_ago - i * 0.5, source_ip="203.0.113.150",
            destination_ip="10.0.0.5", username="admin", asset_id="srv-web-01",
        )
        for i in range(count)
    ]


def test_an_attack_becomes_an_enriched_alert_and_an_incident(seeded_db, raw_event, messages):
    events = ingest_events(seeded_db, failures(raw_event, 6, 20)).accepted

    result = process_events(seeded_db, events)

    assert (result.alerts_created, result.incidents_created) == (1, 1)
    alert = seeded_db.scalars(select(Alert)).one()
    assert alert.enrichment["external_included"] is False
    topics = [topic for topic, _ in messages]
    assert {EVENTS_INGESTED, ALERT_CREATED, INCIDENT_CREATED} <= set(topics)
    created = next(payload for topic, payload in messages if topic == ALERT_CREATED)
    assert created["incident_id"] is not None


def test_a_continuing_attack_updates_the_same_alert(seeded_db, raw_event, messages):
    process_events(seeded_db, ingest_events(seeded_db, failures(raw_event, 5, 20)).accepted)

    second = process_events(seeded_db, ingest_events(seeded_db, failures(raw_event, 3, 10)).accepted)

    assert (second.alerts_created, second.alerts_updated) == (0, 1)
    assert seeded_db.scalar(select(func.count()).select_from(Alert)) == 1
    assert seeded_db.scalars(select(Alert)).one().event_count == 8
    assert ALERT_UPDATED in [topic for topic, _ in messages]


def test_a_failing_detector_does_not_stop_the_pipeline(seeded_db, raw_event, monkeypatch):
    events = ingest_events(seeded_db, failures(raw_event, 6, 20)).accepted

    def broken(db, new_events):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.services.pipeline.run_rules", broken)

    result = process_events(seeded_db, events)

    assert result.alerts_created == 0