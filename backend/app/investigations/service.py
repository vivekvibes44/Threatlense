from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.types import utc_now
from app.mitre import service as mitre
from app.models.alert import Alert, alert_events
from app.models.audit_log import AuditOutcome
from app.models.incident import Incident, IncidentAlert, IncidentStatus
from app.models.investigation import (
    Evidence,
    EvidenceType,
    Investigation,
    InvestigationNote,
    InvestigationStatus,
    NoteType,
)
from app.models.response_action import ResponseAction
from app.models.security_event import SecurityEvent
from app.models.threat_indicator import ThreatIndicator
from app.models.user import User
from app.services.audit import (
    INVESTIGATION_EVIDENCE,
    INVESTIGATION_NOTE,
    INVESTIGATION_OPEN,
    INVESTIGATION_UPDATE,
    record_event,
)
from app.services.incidents import alerts_of_incident

ALLOWED_TRANSITIONS: dict[InvestigationStatus, set[InvestigationStatus]] = {
    InvestigationStatus.OPEN: {InvestigationStatus.IN_PROGRESS, InvestigationStatus.CLOSED},
    InvestigationStatus.IN_PROGRESS: {InvestigationStatus.OPEN, InvestigationStatus.CLOSED},
    InvestigationStatus.CLOSED: {InvestigationStatus.IN_PROGRESS},  # reopen
}


class InvestigationExistsError(Exception):
    """The incident already has an investigation."""

    def __init__(self, investigation_id: int) -> None:
        super().__init__("This incident already has an investigation")
        self.investigation_id = investigation_id


class InvalidInvestigationChangeError(ValueError):
    """The requested change is not allowed."""


class UnknownRecordError(ValueError):
    """The record an evidence item points to does not exist or is not related to the incident."""


@dataclass(frozen=True)
class TimelineItem:
    timestamp: datetime
    kind: str  # incident, investigation, alert, event, note, hypothesis, evidence, response
    title: str
    detail: str | None = None
    severity: str | None = None
    actor: str | None = None
    reference_type: str | None = None
    reference_id: int | None = None


def get_investigation(db: Session, investigation_id: int) -> Investigation | None:
    return db.get(Investigation, investigation_id)


def list_investigations(
    db: Session,
    *,
    status: InvestigationStatus | None,
    incident_id: int | None,
    limit: int,
    offset: int,
) -> tuple[list[Investigation], int]:
    from sqlalchemy import func

    conditions = []
    if status is not None:
        conditions.append(Investigation.status == status)
    if incident_id is not None:
        conditions.append(Investigation.incident_id == incident_id)
    total = db.scalar(select(func.count()).select_from(Investigation).where(*conditions)) or 0
    rows = db.scalars(
        select(Investigation)
        .where(*conditions)
        .order_by(Investigation.updated_at.desc(), Investigation.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows), total


def open_investigation(
    db: Session,
    incident: Incident,
    *,
    actor: User,
    ip_address: str | None,
    title: str | None = None,
) -> Investigation:
    existing = db.scalars(
        select(Investigation).where(Investigation.incident_id == incident.id)
    ).first()
    if existing is not None:
        raise InvestigationExistsError(existing.id)
    if incident.status == IncidentStatus.CLOSED:
        raise InvalidInvestigationChangeError("A closed incident cannot be investigated")

    investigation = Investigation(
        incident_id=incident.id,
        title=(title or f"Investigation of incident #{incident.id}: {incident.title}")[:200],
        status=InvestigationStatus.OPEN,
        opened_by_user_id=actor.id,
    )
    db.add(investigation)
    if incident.status == IncidentStatus.OPEN:
        incident.status = IncidentStatus.INVESTIGATING
    db.commit()
    record_event(
        db,
        action=INVESTIGATION_OPEN,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="investigation",
        target_id=str(investigation.id),
        ip_address=ip_address,
        details={"incident_id": incident.id},
    )
    return investigation


def update_investigation(
    db: Session,
    investigation: Investigation,
    *,
    actor: User,
    ip_address: str | None,
    status: InvestigationStatus | None = None,
    findings: str | None = None,
    conclusion: str | None = None,
) -> Investigation:
    reopening = (
        investigation.status == InvestigationStatus.CLOSED
        and status == InvestigationStatus.IN_PROGRESS
    )
    if investigation.status == InvestigationStatus.CLOSED and not reopening:
        raise InvalidInvestigationChangeError("Reopen the investigation before changing it")

    changed: list[str] = []
    if findings is not None and findings != investigation.findings:
        investigation.findings = findings
        changed.append("findings")
    if conclusion is not None and conclusion != investigation.conclusion:
        investigation.conclusion = conclusion
        changed.append("conclusion")

    if status is not None and status != investigation.status:
        if status not in ALLOWED_TRANSITIONS[investigation.status]:
            raise InvalidInvestigationChangeError(
                f"An investigation cannot change from {investigation.status.value} "
                f"to {status.value}"
            )
        if status == InvestigationStatus.CLOSED:
            if not (investigation.conclusion or "").strip():
                raise InvalidInvestigationChangeError(
                    "Write a conclusion before closing the investigation"
                )
            investigation.closed_at = utc_now()
        elif reopening:
            investigation.closed_at = None
        investigation.status = status
        changed.append("status")

    if changed:
        db.commit()
        record_event(
            db,
            action=INVESTIGATION_UPDATE,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            target_type="investigation",
            target_id=str(investigation.id),
            ip_address=ip_address,
            # Only which fields changed is logged, never the text itself.
            details={"fields": changed, "status": investigation.status.value},
        )
    return investigation


def _require_open(investigation: Investigation) -> None:
    if investigation.status == InvestigationStatus.CLOSED:
        raise InvalidInvestigationChangeError("Reopen the investigation before adding to it")


def add_note(
    db: Session,
    investigation: Investigation,
    *,
    content: str,
    note_type: NoteType,
    mitre_technique: str | None,
    actor: User,
    ip_address: str | None,
) -> InvestigationNote:
    _require_open(investigation)
    technique_id: str | None = None
    if mitre_technique is not None:
        technique = mitre.get_technique(mitre_technique)
        if technique is None:
            raise InvalidInvestigationChangeError(f"Unknown ATT&CK technique {mitre_technique}")
        technique_id = technique["id"]

    note = InvestigationNote(
        investigation_id=investigation.id,
        author_user_id=actor.id,
        author_username=actor.username,
        content=content,
        note_type=note_type,
        mitre_technique=technique_id,
    )
    db.add(note)
    db.commit()
    record_event(
        db,
        action=INVESTIGATION_NOTE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="investigation",
        target_id=str(investigation.id),
        ip_address=ip_address,
        details={"note_id": note.id, "note_type": note_type.value},
    )
    return note


def _belongs_to_incident(
    db: Session, incident_id: int, evidence_type: EvidenceType, record_id: int
) -> bool:
    if evidence_type == EvidenceType.ALERT:
        return (
            db.scalars(
                select(IncidentAlert).where(
                    IncidentAlert.incident_id == incident_id,
                    IncidentAlert.alert_id == record_id,
                )
            ).first()
            is not None
        )
    if evidence_type == EvidenceType.EVENT:
        return (
            db.execute(
                select(alert_events.c.event_id)
                .join(IncidentAlert, IncidentAlert.alert_id == alert_events.c.alert_id)
                .where(
                    IncidentAlert.incident_id == incident_id,
                    alert_events.c.event_id == record_id,
                )
                .limit(1)
            ).first()
            is not None
        )
    return db.get(ThreatIndicator, record_id) is not None


def add_evidence(
    db: Session,
    investigation: Investigation,
    *,
    evidence_type: EvidenceType,
    description: str,
    related_record_id: int | None,
    actor: User,
    ip_address: str | None,
) -> Evidence:
    _require_open(investigation)
    record_type: str | None = None
    if evidence_type != EvidenceType.OBSERVATION:
        if related_record_id is None:
            raise UnknownRecordError(f"Evidence of type {evidence_type.value} needs a record id")
        if not _belongs_to_incident(db, investigation.incident_id, evidence_type, related_record_id):
            raise UnknownRecordError(
                f"That {evidence_type.value} does not exist or is not related to this incident"
            )
        record_type = evidence_type.value
    else:
        related_record_id = None

    evidence = Evidence(
        investigation_id=investigation.id,
        evidence_type=evidence_type,
        description=description,
        related_record_type=record_type,
        related_record_id=related_record_id,
        collected_by_user_id=actor.id,
        collected_by_username=actor.username,
    )
    db.add(evidence)
    db.commit()
    record_event(
        db,
        action=INVESTIGATION_EVIDENCE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="investigation",
        target_id=str(investigation.id),
        ip_address=ip_address,
        details={"evidence_id": evidence.id, "type": evidence_type.value},
    )
    return evidence


def list_notes(db: Session, investigation_id: int) -> list[InvestigationNote]:
    return list(
        db.scalars(
            select(InvestigationNote)
            .where(InvestigationNote.investigation_id == investigation_id)
            .order_by(InvestigationNote.created_at, InvestigationNote.id)
        )
    )


def list_evidence(db: Session, investigation_id: int) -> list[Evidence]:
    return list(
        db.scalars(
            select(Evidence)
            .where(Evidence.investigation_id == investigation_id)
            .order_by(Evidence.collected_at, Evidence.id)
        )
    )


def mitre_summary(db: Session, investigation: Investigation) -> dict[str, Any]:
    """ATT&CK techniques for the investigation, with observed and hypothesised kept apart."""
    incident = db.get(Incident, investigation.incident_id)
    hypotheses = []
    for note in list_notes(db, investigation.id):
        if note.note_type == NoteType.HYPOTHESIS and note.mitre_technique:
            technique = mitre.get_technique(note.mitre_technique)
            hypotheses.append(
                {
                    "technique": technique or {"id": note.mitre_technique},
                    "mapping_type": "hypothesis",
                    "note_id": note.id,
                    "author": note.author_username,
                    "created_at": note.created_at,
                    "text": note.content,
                }
            )
    return {
        "observed": mitre.describe(incident.mitre_techniques) if incident else [],
        "hypotheses": hypotheses,
    }

def _incident_of(db: Session, investigation: Investigation) -> Incident:
    incident = db.get(Incident, investigation.incident_id)
    if incident is None:  # cannot happen (foreign key), but keeps the type checker honest
        raise LookupError(f"Incident {investigation.incident_id} is missing")
    return incident

def build_timeline(
    db: Session, investigation: Investigation, *, max_events: int = 100, max_items: int = 500
) -> list[TimelineItem]:
    """Everything that happened in this incident, oldest first."""
    incident = _incident_of(db, investigation)
    alerts = alerts_of_incident(db, incident.id)
    opener = db.get(User, investigation.opened_by_user_id) if investigation.opened_by_user_id else None

    items = [
        TimelineItem(
            incident.created_at,
            "incident",
            f"Incident created: {incident.title}",
            severity=incident.severity.value,
            reference_type="incident",
            reference_id=incident.id,
        ),
        TimelineItem(
            investigation.created_at,
            "investigation",
            "Investigation opened",
            actor=opener.username if opener else None,
            reference_type="investigation",
            reference_id=investigation.id,
        ),
    ]

    for alert in alerts:
        items.append(
            TimelineItem(
                alert.created_at,
                "alert",
                f"Alert raised: {alert.title}",
                detail=alert.source_type.value,
                severity=alert.severity.value,
                reference_type="alert",
                reference_id=alert.id,
            )
        )

    if alerts:
        events = db.scalars(
            select(SecurityEvent)
            .join(alert_events, alert_events.c.event_id == SecurityEvent.id)
            .where(alert_events.c.alert_id.in_([alert.id for alert in alerts]))
            .distinct()
            .order_by(SecurityEvent.timestamp.desc())
            .limit(max_events)
        )
        for event in events:
            items.append(
                TimelineItem(
                    event.timestamp,
                    "event",
                    f"{event.event_type.value}: {event.username or '-'} from {event.source_ip or '-'}",
                    detail=f"status {event.status.value}",
                    reference_type="event",
                    reference_id=event.id,
                )
            )

    for note in list_notes(db, investigation.id):
        is_hypothesis = note.note_type == NoteType.HYPOTHESIS
        items.append(
            TimelineItem(
                note.created_at,
                "hypothesis" if is_hypothesis else "note",
                ("Hypothesis" + (f" ({note.mitre_technique})" if note.mitre_technique else ""))
                if is_hypothesis
                else "Note added",
                detail=note.content[:300],
                actor=note.author_username,
                reference_type="note",
                reference_id=note.id,
            )
        )

    for evidence in list_evidence(db, investigation.id):
        items.append(
            TimelineItem(
                evidence.collected_at,
                "evidence",
                f"Evidence attached ({evidence.evidence_type.value})",
                detail=evidence.description[:300],
                actor=evidence.collected_by_username,
                reference_type=evidence.related_record_type,
                reference_id=evidence.related_record_id,
            )
        )

    for action in db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == incident.id)
    ):
        label = f"{action.action_type.value} {action.target}"
        items.append(
            TimelineItem(
                action.proposed_at,
                "response",
                f"Response proposed: {label}",
                detail=action.reason[:300],
                actor=action.proposed_by_username,
                reference_type="response_action",
                reference_id=action.id,
            )
        )
        if action.decided_at is not None:
            items.append(
                TimelineItem(
                    action.decided_at,
                    "response",
                    f"Response {'approved' if action.executed_at or action.status.value == 'approved' else 'rejected'}: {label}",
                    detail=action.decision_comment,
                    actor=action.decided_by_username,
                    reference_type="response_action",
                    reference_id=action.id,
                )
            )
        if action.executed_at is not None:
            items.append(
                TimelineItem(
                    action.executed_at,
                    "response",
                    f"Simulated execution {action.status.value}: {label}",
                    reference_type="response_action",
                    reference_id=action.id,
                )
            )

    items.sort(key=lambda item: item.timestamp)
    return items[-max_items:]