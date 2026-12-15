from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.mitre import service as mitre
from app.models.alert import Alert
from app.models.enums import SEVERITY_RANK, AlertSeverity
from app.models.incident import Incident, IncidentAlert, IncidentStatus
from app.services.alerts import OPEN_STATUSES
from app.services.incidents import refresh_incident

MIN_LINK_SCORE = 3
MAX_REASONS = 20
CANDIDATE_STATUSES = (
    IncidentStatus.OPEN,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
)

# (earlier stage, later stage) pairs of ATT&CK tactics that commonly follow each other.
TACTIC_PROGRESSIONS = {
    ("TA0007", "TA0006"),  # Discovery -> Credential Access
    ("TA0006", "TA0001"),  # Credential Access -> Initial Access
    ("TA0006", "TA0003"),  # Credential Access -> Persistence
    ("TA0006", "TA0004"),  # Credential Access -> Privilege Escalation
    ("TA0001", "TA0004"),  # Initial Access -> Privilege Escalation
    ("TA0003", "TA0010"),  # Persistence -> Exfiltration
    ("TA0004", "TA0010"),  # Privilege Escalation -> Exfiltration
}


@dataclass(frozen=True)
class Relatedness:
    score: int
    shared_entity: bool
    reasons: list[str]


@dataclass(frozen=True)
class CorrelationResult:
    incident: Incident | None
    created: bool  # a new incident was created
    changed: bool  # the incident is new or its summary changed


def _tactics(technique_ids: list[str]) -> set[str]:
    tactics: set[str] = set()
    for technique_id in technique_ids:
        technique = mitre.get_technique(technique_id)
        if technique is not None:
            tactics.update(tactic["id"] for tactic in technique["tactics"])
    return tactics


def score_relatedness(alert: Alert, incident: Incident) -> Relatedness:
    """How strongly an alert belongs with an incident, and why."""
    score = 0
    shared_entity = False
    reasons: list[str] = []

    if alert.source_ip and alert.source_ip in incident.source_ips:
        score += 3
        shared_entity = True
        reasons.append(f"shares source address {alert.source_ip}")
    if alert.username and alert.username in incident.affected_users:
        score += 2
        shared_entity = True
        reasons.append(f"involves the same account '{alert.username}'")
    if alert.asset_id and alert.asset_id in incident.affected_assets:
        score += 2
        shared_entity = True
        reasons.append(f"involves the same asset {alert.asset_id}")
    if alert.destination_ip and alert.destination_ip in incident.destination_ips:
        score += 1
        reasons.append(f"involves the same destination {alert.destination_ip}")

    if shared_entity:
        alert_tactics = _tactics(alert.mitre_techniques)
        incident_tactics = _tactics(incident.mitre_techniques)
        if alert_tactics & incident_tactics:
            score += 1
            reasons.append("belongs to the same attack stage")
        elif any(
            (a, b) in TACTIC_PROGRESSIONS or (b, a) in TACTIC_PROGRESSIONS
            for a in alert_tactics
            for b in incident_tactics
        ):
            score += 1
            reasons.append("belongs to a consecutive attack stage")

    return Relatedness(score=score, shared_entity=shared_entity, reasons=reasons)


def _is_linkable(relatedness: Relatedness) -> bool:
    return relatedness.shared_entity and relatedness.score >= MIN_LINK_SCORE


def _add_reason(incident: Incident, text: str) -> None:
    if text not in incident.correlation_reasons:
        incident.correlation_reasons = [*incident.correlation_reasons, text][-MAX_REASONS:]


def _link(db: Session, incident: Incident, alert: Alert, relatedness: Relatedness) -> None:
    reason = "; ".join(relatedness.reasons) or "related alert"
    db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id, reason=reason[:255]))
    db.flush()
    _add_reason(incident, f"Alert #{alert.id} ({alert.title}): {reason}")


def _snapshot(incident: Incident) -> tuple:
    return (incident.severity, incident.last_observed_at, incident.title, incident.status)


def correlate_alert(db: Session, alert: Alert) -> CorrelationResult:
    """Attach an alert to the incident it belongs to, or start a new incident for it."""
    settings = get_settings()
    window = timedelta(minutes=settings.correlation_window_minutes)

    # Already part of an incident: just refresh that incident's summary.
    link = db.scalars(select(IncidentAlert).where(IncidentAlert.alert_id == alert.id)).first()
    if link is not None:
        incident = db.get(Incident, link.incident_id)
        if incident is None:  # cannot happen (foreign key), but keeps the type checker honest
            raise LookupError(f"Incident {link.incident_id} is missing")
        before = _snapshot(incident)
        refresh_incident(db, incident)
        db.commit()
        return CorrelationResult(incident, created=False, changed=_snapshot(incident) != before)

    # Otherwise look for the best matching recent incident.
    candidates = db.scalars(
        select(Incident)
        .where(
            Incident.status.in_(CANDIDATE_STATUSES),
            Incident.last_observed_at >= alert.first_event_at - window,
        )
        .order_by(Incident.last_observed_at.desc())
        .limit(50)
    )
    best: tuple[Incident, Relatedness] | None = None
    for incident in candidates:
        relatedness = score_relatedness(alert, incident)
        if _is_linkable(relatedness) and (best is None or relatedness.score > best[1].score):
            best = (incident, relatedness)

    if best is not None:
        incident, relatedness = best
        before = _snapshot(incident)
        _link(db, incident, alert, relatedness)
        if incident.status == IncidentStatus.CONTAINED:
            incident.status = IncidentStatus.OPEN
            _add_reason(incident, "Reopened: a new related alert arrived after containment")
        refresh_incident(db, incident)
        db.commit()
        return CorrelationResult(incident, created=False, changed=_snapshot(incident) != before)

    # No match. Only serious enough alerts start an incident on their own.
    if SEVERITY_RANK[alert.severity] < SEVERITY_RANK[AlertSeverity(settings.incident_min_severity)]:
        return CorrelationResult(None, created=False, changed=False)

    incident = Incident(
        title=alert.title[:200],
        description="",
        severity=alert.severity,
        status=IncidentStatus.OPEN,
        first_observed_at=alert.first_event_at,
        last_observed_at=alert.last_event_at,
        source_ips=[],
        destination_ips=[],
        affected_users=[],
        affected_assets=[],
        mitre_techniques=[],
        correlation_reasons=[f"Started by alert #{alert.id}: {alert.title}"],
    )
    db.add(incident)
    db.flush()
    db.add(
        IncidentAlert(incident_id=incident.id, alert_id=alert.id, reason="Alert that started this incident")
    )
    db.flush()
    refresh_incident(db, incident)

    # Pull in recent lone alerts that turn out to belong to this incident.
    lone_alerts = db.scalars(
        select(Alert).where(
            Alert.id != alert.id,
            Alert.status.in_(OPEN_STATUSES),
            Alert.last_event_at >= alert.first_event_at - window,
            Alert.id.not_in(select(IncidentAlert.alert_id)),
        )
    )
    for other in lone_alerts:
        relatedness = score_relatedness(other, incident)
        if _is_linkable(relatedness):
            _link(db, incident, other, relatedness)
            refresh_incident(db, incident)

    db.commit()
    return CorrelationResult(incident, created=True, changed=True)