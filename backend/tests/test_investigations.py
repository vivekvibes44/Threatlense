import pytest

from app.investigations import service as inv
from app.models.incident import IncidentStatus
from app.models.investigation import EvidenceType, InvestigationStatus, NoteType
from app.models.user import UserRole
from app.services.ingestion import ingest_events


@pytest.fixture
def case(db_session, incident_factory, make_user):
    """(incident, alert, events, analyst, investigation) with an investigation already open."""
    incident, alert, events = incident_factory()
    nina = make_user("nina", UserRole.ANALYST)
    investigation = inv.open_investigation(db_session, incident, actor=nina, ip_address=None)
    return incident, alert, events, nina, investigation


def test_opening_marks_the_incident_and_allows_only_one_per_incident(
    db_session, incident_factory, make_user
):
    incident, _, _ = incident_factory()
    nina = make_user("nina")

    investigation = inv.open_investigation(db_session, incident, actor=nina, ip_address=None)

    assert incident.status == IncidentStatus.INVESTIGATING
    with pytest.raises(inv.InvestigationExistsError) as error:
        inv.open_investigation(db_session, incident, actor=nina, ip_address=None)
    assert error.value.investigation_id == investigation.id


def test_closing_needs_a_conclusion(db_session, case):
    *_, nina, investigation = case

    with pytest.raises(inv.InvalidInvestigationChangeError):
        inv.update_investigation(
            db_session, investigation, actor=nina, ip_address=None,
            status=InvestigationStatus.CLOSED,
        )
    closed = inv.update_investigation(
        db_session, investigation, actor=nina, ip_address=None,
        status=InvestigationStatus.CLOSED, conclusion="False alarm: a scheduled scan.",
    )

    assert closed.status == InvestigationStatus.CLOSED and closed.closed_at is not None


def test_a_closed_investigation_must_be_reopened_before_changes(db_session, case):
    *_, nina, investigation = case
    inv.update_investigation(
        db_session, investigation, actor=nina, ip_address=None,
        status=InvestigationStatus.CLOSED, conclusion="Done",
    )

    with pytest.raises(inv.InvalidInvestigationChangeError):
        inv.add_note(
            db_session, investigation, content="late", note_type=NoteType.NOTE,
            mitre_technique=None, actor=nina, ip_address=None,
        )
    with pytest.raises(inv.InvalidInvestigationChangeError):
        inv.update_investigation(
            db_session, investigation, actor=nina, ip_address=None, findings="changed"
        )

    reopened = inv.update_investigation(
        db_session, investigation, actor=nina, ip_address=None,
        status=InvestigationStatus.IN_PROGRESS,
    )
    assert reopened.closed_at is None


def test_hypotheses_are_kept_apart_from_observed_techniques(db_session, case):
    *_, nina, investigation = case
    inv.add_note(
        db_session, investigation, content="A plain note", note_type=NoteType.NOTE,
        mitre_technique=None, actor=nina, ip_address=None,
    )
    note = inv.add_note(
        db_session, investigation, content="Maybe stolen credentials",
        note_type=NoteType.HYPOTHESIS, mitre_technique="t1078", actor=nina, ip_address=None,
    )

    summary = inv.mitre_summary(db_session, investigation)

    assert note.mitre_technique == "T1078"
    assert [t["id"] for t in summary["observed"]] == ["T1110"]
    assert [h["technique"]["id"] for h in summary["hypotheses"]] == ["T1078"]
    assert summary["hypotheses"][0]["mapping_type"] == "hypothesis"


def test_an_unknown_technique_is_refused(db_session, case):
    *_, nina, investigation = case

    with pytest.raises(inv.InvalidInvestigationChangeError):
        inv.add_note(
            db_session, investigation, content="x", note_type=NoteType.HYPOTHESIS,
            mitre_technique="T9999", actor=nina, ip_address=None,
        )


def test_evidence_must_belong_to_the_incident(db_session, case, incident_factory, raw_event):
    incident, alert, events, nina, investigation = case
    _, other_alert, other_events = incident_factory(
        source_ip="203.0.113.150", username="bob", asset_id="srv-db-01"
    )
    unlinked = ingest_events(db_session, [raw_event("file_access")]).accepted[0]

    def attach(evidence_type, record_id, description="evidence"):
        return inv.add_evidence(
            db_session, investigation, evidence_type=evidence_type, description=description,
            related_record_id=record_id, actor=nina, ip_address=None,
        )

    assert attach(EvidenceType.ALERT, alert.id).related_record_type == "alert"
    assert attach(EvidenceType.EVENT, events[0].id).related_record_type == "event"
    assert attach(EvidenceType.OBSERVATION, 12345).related_record_id is None
    for evidence_type, record_id in (
        (EvidenceType.ALERT, other_alert.id),
        (EvidenceType.EVENT, other_events[0].id),
        (EvidenceType.EVENT, unlinked.id),
        (EvidenceType.ALERT, None),
    ):
        with pytest.raises(inv.UnknownRecordError):
            attach(evidence_type, record_id)


def test_the_timeline_merges_everything_in_time_order(db_session, case):
    incident, alert, events, nina, investigation = case
    inv.add_note(
        db_session, investigation, content="Looks like guessing", note_type=NoteType.HYPOTHESIS,
        mitre_technique="T1078", actor=nina, ip_address=None,
    )
    inv.add_evidence(
        db_session, investigation, evidence_type=EvidenceType.ALERT, description="Key alert",
        related_record_id=alert.id, actor=nina, ip_address=None,
    )

    timeline = inv.build_timeline(db_session, investigation)

    assert {item.kind for item in timeline} >= {
        "incident", "investigation", "alert", "event", "hypothesis", "evidence",
    }
    times = [item.timestamp for item in timeline]
    assert times == sorted(times)


def test_updates_are_audited_without_the_text(db_session, case, audit_entries):
    *_, nina, investigation = case

    inv.update_investigation(
        db_session, investigation, actor=nina, ip_address=None, findings="a confidential finding"
    )

    (entry,) = audit_entries("investigation.update")
    assert entry.details == {"fields": ["findings"], "status": "open"}
    assert "confidential" not in str(entry.details)