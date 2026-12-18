from datetime import timedelta

import pytest

from app.models.alert import AlertSource, AlertStatus
from app.models.enums import AlertSeverity
from app.models.user import UserRole
from app.services import alerts as alert_service
from app.services.alerts import AlertFilters, upsert_alert
from app.services.ingestion import ingest_events


@pytest.fixture
def analyst(make_user):
    return make_user("nina", UserRole.ANALYST)


def test_a_new_detection_creates_an_unconfirmed_alert(db_session, make_result):
    alert, created = upsert_alert(db_session, make_result())

    assert created
    assert alert.status == AlertStatus.NEW
    assert alert.analyst_confirmed_at is None  # detection never confirms anything


def test_a_repeated_detection_merges_into_the_same_alert(db_session, raw_event, make_result):
    events = ingest_events(
        db_session,
        [raw_event("login_failure", seconds_ago=30 - i, source_ip="203.0.113.150") for i in range(3)],
    ).accepted
    first = make_result(
        event_ids=[e.id for e in events[:2]],
        first_event_at=events[0].timestamp, last_event_at=events[1].timestamp,
    )
    second = make_result(
        event_ids=[e.id for e in events],
        first_event_at=events[0].timestamp, last_event_at=events[2].timestamp,
        severity=AlertSeverity.CRITICAL,
    )

    alert, created = upsert_alert(db_session, first)
    merged, merged_created = upsert_alert(db_session, second)

    assert created and not merged_created
    assert merged.id == alert.id
    assert merged.event_count == 3 and len(merged.events) == 3
    assert merged.severity == AlertSeverity.CRITICAL
    assert merged.details["occurrences"] == 2


def test_an_identical_detection_changes_nothing(db_session, make_result):
    result = make_result()
    alert, _ = upsert_alert(db_session, result)

    same, created = upsert_alert(db_session, result)

    assert not created and same.id == alert.id
    assert same.details["occurrences"] == 1


def test_a_resolved_alert_is_not_reused(db_session, make_result, analyst):
    alert, _ = upsert_alert(db_session, make_result())
    alert_service.change_status(
        db_session, alert, AlertStatus.RESOLVED, actor=analyst, ip_address=None
    )

    newer, created = upsert_alert(db_session, make_result())

    assert created and newer.id != alert.id


def test_different_situations_get_different_alerts(db_session, make_result):
    first, _ = upsert_alert(db_session, make_result(dedup_key="one"))
    second, created = upsert_alert(db_session, make_result(dedup_key="two"))

    assert created and second.id != first.id

def test_later_activity_updates_the_existing_alert(db_session, make_result):
    result = make_result()
    alert, _ = upsert_alert(db_session, result)
    from dataclasses import replace
    result = replace(result, last_event_at=result.last_event_at + timedelta(seconds=1))

    same, created = upsert_alert(db_session, result)

    assert not created and same.id == alert.id
    assert same.details["occurrences"] == 2

@pytest.mark.parametrize(
    ("start", "target", "allowed"),
    [
        (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, True),
        (AlertStatus.NEW, AlertStatus.NEW, False),
        (AlertStatus.ACKNOWLEDGED, AlertStatus.NEW, False),
        (AlertStatus.INVESTIGATING, AlertStatus.NEW, False),
        (AlertStatus.RESOLVED, AlertStatus.ACKNOWLEDGED, False),
        (AlertStatus.RESOLVED, AlertStatus.INVESTIGATING, True),
        (AlertStatus.FALSE_POSITIVE, AlertStatus.INVESTIGATING, True),
    ],
)
def test_status_transitions(start, target, allowed, db_session, alert_factory, analyst):
    alert = alert_factory()
    alert.status = start
    db_session.commit()

    if allowed:
        changed = alert_service.change_status(
            db_session, alert, target, actor=analyst, ip_address=None
        )
        assert changed.status == target
    else:
        with pytest.raises(alert_service.InvalidStatusTransitionError):
            alert_service.change_status(db_session, alert, target, actor=analyst, ip_address=None)


def test_status_changes_are_audited(db_session, alert_factory, analyst, audit_entries):
    alert = alert_factory()

    alert_service.change_status(
        db_session, alert, AlertStatus.ACKNOWLEDGED, actor=analyst, ip_address=None
    )

    (entry,) = audit_entries("alert.status_change")
    assert entry.details == {"from": "new", "to": "acknowledged"}


def test_only_an_analyst_can_confirm_an_alert(db_session, alert_factory, analyst, audit_entries):
    alert = alert_factory()

    confirmed = alert_service.confirm_alert(db_session, alert, actor=analyst, ip_address=None)

    assert confirmed.analyst_confirmed_at is not None
    assert confirmed.analyst_confirmed_by_id == analyst.id
    assert confirmed.status == AlertStatus.INVESTIGATING
    assert len(audit_entries("alert.confirm")) == 1


def test_confirming_twice_changes_nothing(db_session, alert_factory, analyst, audit_entries):
    alert = alert_factory()
    alert_service.confirm_alert(db_session, alert, actor=analyst, ip_address=None)

    alert_service.confirm_alert(db_session, alert, actor=analyst, ip_address=None)

    assert len(audit_entries("alert.confirm")) == 1


def test_a_closed_alert_must_be_reopened_before_confirming(db_session, alert_factory, analyst):
    alert = alert_factory()
    alert_service.change_status(
        db_session, alert, AlertStatus.FALSE_POSITIVE, actor=analyst, ip_address=None
    )

    with pytest.raises(alert_service.InvalidStatusTransitionError):
        alert_service.confirm_alert(db_session, alert, actor=analyst, ip_address=None)


def test_alerts_can_be_filtered_sorted_and_paged(db_session, alert_factory):
    alert_factory(severity=AlertSeverity.LOW, source_ip="203.0.113.1")
    alert_factory(severity=AlertSeverity.CRITICAL, source_ip="203.0.113.2")
    alert_factory(
        severity=AlertSeverity.MEDIUM, source_ip="203.0.113.3", source_type=AlertSource.ML_ANOMALY
    )

    critical, critical_total = alert_service.list_alerts(
        db_session, AlertFilters(severity=AlertSeverity.CRITICAL)
    )
    _, anomaly_total = alert_service.list_alerts(
        db_session, AlertFilters(source_type=AlertSource.ML_ANOMALY)
    )
    ordered, _ = alert_service.list_alerts(db_session, AlertFilters(), sort_by="severity")
    page, total = alert_service.list_alerts(
        db_session, AlertFilters(), sort_by="severity", limit=2, offset=1
    )

    assert (critical_total, len(critical), anomaly_total) == (1, 1, 1)
    assert [a.severity for a in ordered] == [
        AlertSeverity.CRITICAL, AlertSeverity.MEDIUM, AlertSeverity.LOW,
    ]
    assert total == 3
    assert [a.severity for a in page] == [AlertSeverity.MEDIUM, AlertSeverity.LOW]


def test_sorting_by_an_unknown_field_is_refused(db_session):
    with pytest.raises(ValueError):
        alert_service.list_alerts(db_session, AlertFilters(), sort_by="nonsense")