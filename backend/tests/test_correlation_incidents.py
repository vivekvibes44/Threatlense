from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.correlation.service import correlate_alert
from app.db.types import utc_now
from app.models.alert import AlertSource
from app.models.enums import AlertSeverity
from app.models.incident import IncidentAlert, IncidentStatus
from app.models.user import UserRole
from app.services import incidents as incident_service
from app.services.incidents import IncidentFilters, alerts_of_incident

IP = "198.51.100.50"


@pytest.fixture
def analyst(make_user):
    return make_user("nina", UserRole.ANALYST)


def test_alerts_from_the_same_address_form_one_incident(db_session, alert_factory):
    first = alert_factory(source_ip=IP, title="Brute force", mitre_techniques=["T1110"])
    second = alert_factory(
        source_ip=IP, title="Port scan", severity=AlertSeverity.MEDIUM, mitre_techniques=["T1046"]
    )

    one = correlate_alert(db_session, first)
    two = correlate_alert(db_session, second)

    assert one.created and not two.created
    assert one.incident.id == two.incident.id
    assert len(alerts_of_incident(db_session, one.incident.id)) == 2
    assert any("shares source address" in reason for reason in two.incident.correlation_reasons)


def test_alerts_about_different_entities_stay_apart(db_session, alert_factory):
    first = alert_factory(source_ip="198.51.100.1", username="u1", asset_id="a1")
    second = alert_factory(source_ip="198.51.100.2", username="u2", asset_id="a2")

    assert (
        correlate_alert(db_session, first).incident.id
        != correlate_alert(db_session, second).incident.id
    )


def test_a_shared_destination_alone_does_not_link_alerts(db_session, alert_factory):
    first = alert_factory(source_ip="198.51.100.1", destination_ip="10.0.2.10", mitre_techniques=[])
    second = alert_factory(source_ip="198.51.100.2", destination_ip="10.0.2.10", mitre_techniques=[])

    assert (
        correlate_alert(db_session, first).incident.id
        != correlate_alert(db_session, second).incident.id
    )


def test_a_shared_account_alone_is_not_enough(db_session, alert_factory):
    first = alert_factory(source_ip="198.51.100.1", username="alice", mitre_techniques=[])
    second = alert_factory(source_ip="198.51.100.2", username="alice", mitre_techniques=[])

    assert (
        correlate_alert(db_session, first).incident.id
        != correlate_alert(db_session, second).incident.id
    )


def test_a_shared_account_in_the_same_attack_stage_links_alerts(db_session, alert_factory):
    first = alert_factory(source_ip="198.51.100.1", username="alice", mitre_techniques=["T1110"])
    second = alert_factory(source_ip="198.51.100.2", username="alice", mitre_techniques=["T1110.003"])

    one = correlate_alert(db_session, first)
    two = correlate_alert(db_session, second)

    assert one.incident.id == two.incident.id
    assert any("same attack stage" in reason for reason in two.incident.correlation_reasons)


def test_a_low_severity_alert_waits_for_a_related_incident(db_session, alert_factory):
    lone = alert_factory(source_ip=IP, severity=AlertSeverity.LOW, mitre_techniques=[])
    assert correlate_alert(db_session, lone).incident is None

    serious = alert_factory(source_ip=IP, severity=AlertSeverity.HIGH)
    outcome = correlate_alert(db_session, serious)

    assert outcome.created
    assert {a.id for a in alerts_of_incident(db_session, outcome.incident.id)} == {
        lone.id, serious.id,
    }


def test_an_alert_long_after_the_incident_starts_a_new_one(db_session, alert_factory):
    long_ago = utc_now() - timedelta(hours=3)
    first = alert_factory(source_ip=IP, first_event_at=long_ago, last_event_at=long_ago)
    one = correlate_alert(db_session, first)

    two = correlate_alert(db_session, alert_factory(source_ip=IP))

    assert two.created and two.incident.id != one.incident.id


def test_many_distinct_techniques_raise_the_incident_severity(db_session, alert_factory):
    outcome = None
    for technique in ("T1110", "T1046", "T1048"):
        alert = alert_factory(
            source_ip=IP, severity=AlertSeverity.MEDIUM, mitre_techniques=[technique]
        )
        outcome = correlate_alert(db_session, alert)

    assert outcome.incident.severity == AlertSeverity.HIGH


def test_two_techniques_do_not_raise_the_severity(db_session, alert_factory):
    outcome = None
    for technique in ("T1110", "T1046"):
        alert = alert_factory(
            source_ip=IP, severity=AlertSeverity.MEDIUM, mitre_techniques=[technique]
        )
        outcome = correlate_alert(db_session, alert)

    assert outcome.incident.severity == AlertSeverity.MEDIUM


def test_a_contained_incident_reopens_when_new_activity_arrives(
    db_session, alert_factory, analyst
):
    incident = correlate_alert(db_session, alert_factory(source_ip=IP)).incident
    incident_service.change_status(
        db_session, incident, IncidentStatus.CONTAINED, actor=analyst, ip_address=None
    )

    outcome = correlate_alert(db_session, alert_factory(source_ip=IP))

    assert outcome.incident.id == incident.id
    assert outcome.incident.status == IncidentStatus.OPEN


def test_a_closed_incident_is_not_joined(db_session, alert_factory, analyst):
    incident = correlate_alert(db_session, alert_factory(source_ip=IP)).incident
    incident_service.change_status(
        db_session, incident, IncidentStatus.CLOSED, actor=analyst, ip_address=None
    )

    outcome = correlate_alert(db_session, alert_factory(source_ip=IP))

    assert outcome.created and outcome.incident.id != incident.id


def test_the_incident_is_named_after_the_rule_alert(db_session, alert_factory):
    indicator = alert_factory(
        source_ip=IP, title="Known bad address", source_type=AlertSource.THREAT_INTEL,
        rule_key="threat_intel_match", mitre_techniques=[],
    )
    rule = alert_factory(source_ip=IP, title="Brute force from the address")

    correlate_alert(db_session, indicator)
    incident = correlate_alert(db_session, rule).incident

    assert incident.title.startswith("Brute force from the address")


def test_the_same_alert_is_never_linked_twice(db_session, alert_factory):
    alert = alert_factory(source_ip=IP)

    first = correlate_alert(db_session, alert)
    second = correlate_alert(db_session, alert)

    assert first.created and not second.created
    assert db_session.scalar(select(func.count()).select_from(IncidentAlert)) == 1


# ---- incident lifecycle


@pytest.mark.parametrize(
    ("start", "target", "allowed"),
    [
        (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, True),
        (IncidentStatus.OPEN, IncidentStatus.CLOSED, True),
        (IncidentStatus.INVESTIGATING, IncidentStatus.OPEN, False),
        (IncidentStatus.CONTAINED, IncidentStatus.INVESTIGATING, True),
        (IncidentStatus.RESOLVED, IncidentStatus.CLOSED, True),
        (IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING, False),
        (IncidentStatus.OPEN, IncidentStatus.OPEN, False),
    ],
)
def test_incident_status_transitions(
    start, target, allowed, db_session, alert_factory, analyst
):
    incident = correlate_alert(db_session, alert_factory(source_ip=IP)).incident
    incident.status = start
    db_session.commit()

    if allowed:
        changed = incident_service.change_status(
            db_session, incident, target, actor=analyst, ip_address=None
        )
        assert changed.status == target
    else:
        with pytest.raises(incident_service.InvalidIncidentChangeError):
            incident_service.change_status(
                db_session, incident, target, actor=analyst, ip_address=None
            )


def test_assignment_needs_an_active_user_and_is_audited(
    db_session, alert_factory, analyst, make_user, audit_entries
):
    incident = correlate_alert(db_session, alert_factory(source_ip=IP)).incident
    gone = make_user("gone")
    gone.is_active = False
    db_session.commit()

    incident_service.assign(db_session, incident, analyst.id, actor=analyst, ip_address=None)
    assert incident.assigned_to_user_id == analyst.id
    with pytest.raises(incident_service.InvalidIncidentChangeError):
        incident_service.assign(db_session, incident, gone.id, actor=analyst, ip_address=None)
    incident_service.assign(db_session, incident, None, actor=analyst, ip_address=None)

    assert incident.assigned_to_user_id is None
    assert audit_entries("incident.update")[0].details == {"assigned_to": "nina"}


def test_incidents_can_be_filtered_and_sorted(db_session, alert_factory):
    critical = correlate_alert(
        db_session, alert_factory(source_ip="198.51.100.1", severity=AlertSeverity.CRITICAL)
    ).incident
    medium = correlate_alert(
        db_session, alert_factory(source_ip="198.51.100.2", severity=AlertSeverity.MEDIUM)
    ).incident

    only_critical, total = incident_service.list_incidents(
        db_session, IncidentFilters(severity=AlertSeverity.CRITICAL)
    )
    by_address, _ = incident_service.list_incidents(
        db_session, IncidentFilters(source_ip="198.51.100.2")
    )
    ordered, _ = incident_service.list_incidents(db_session, IncidentFilters(), sort_by="severity")

    assert (total, only_critical[0].id) == (1, critical.id)
    assert [i.id for i in by_address] == [medium.id]
    assert ordered[0].id == critical.id