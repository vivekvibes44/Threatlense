from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert, AlertSource
from app.models.audit_log import AuditOutcome
from app.models.enums import SEVERITY_RANK, AlertSeverity, highest_severity
from app.models.incident import Incident, IncidentAlert, IncidentStatus
from app.models.user import User
from app.services.audit import INCIDENT_UPDATE, record_event

MULTI_STAGE_TECHNIQUES = 3  # this many distinct techniques raises the severity one level

ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.OPEN: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.CONTAINED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.RESOLVED: {IncidentStatus.INVESTIGATING, IncidentStatus.CLOSED},
    IncidentStatus.CLOSED: set(),  # closed is final
}


class InvalidIncidentChangeError(ValueError):
    """The requested incident change is not allowed."""


@dataclass(frozen=True)
class IncidentFilters:
    severity: AlertSeverity | None = None
    status: IncidentStatus | None = None
    assigned_to_user_id: int | None = None
    source_ip: str | None = None
    since: datetime | None = None  # created_at lower bound
    until: datetime | None = None  # created_at upper bound


def _raised(severity: AlertSeverity) -> AlertSeverity:
    ordered = sorted(SEVERITY_RANK, key=SEVERITY_RANK.__getitem__)
    return ordered[min(ordered.index(severity) + 1, len(ordered) - 1)]


def alerts_of_incident(db: Session, incident_id: int) -> list[Alert]:
    statement = (
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
        .order_by(Alert.first_event_at, Alert.id)
    )
    return list(db.scalars(statement))


def incident_for_alert(db: Session, alert_id: int) -> Incident | None:
    return db.scalars(
        select(Incident)
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
        .where(IncidentAlert.alert_id == alert_id)
    ).first()


def get_incident(db: Session, incident_id: int) -> Incident | None:
    return db.get(Incident, incident_id)


def list_incidents(
    db: Session,
    filters: IncidentFilters,
    *,
    sort_by: str = "created_at",
    descending: bool = True,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Incident], int]:
    conditions = []
    if filters.severity is not None:
        conditions.append(Incident.severity == filters.severity)
    if filters.status is not None:
        conditions.append(Incident.status == filters.status)
    if filters.assigned_to_user_id is not None:
        conditions.append(Incident.assigned_to_user_id == filters.assigned_to_user_id)
    if filters.source_ip is not None:
        with_source = (
            select(IncidentAlert.incident_id)
            .join(Alert, Alert.id == IncidentAlert.alert_id)
            .where(Alert.source_ip == filters.source_ip)
        )
        conditions.append(Incident.id.in_(with_source))
    if filters.since is not None:
        conditions.append(Incident.created_at >= filters.since)
    if filters.until is not None:
        conditions.append(Incident.created_at <= filters.until)

    if sort_by == "severity":
        ordering = case(dict(SEVERITY_RANK), value=Incident.severity)
    elif sort_by == "last_observed_at":
        ordering = Incident.last_observed_at
    elif sort_by == "created_at":
        ordering = Incident.created_at
    else:
        raise ValueError(f"Cannot sort incidents by {sort_by}")

    total = db.scalar(select(func.count()).select_from(Incident).where(*conditions)) or 0
    statement = (
        select(Incident)
        .where(*conditions)
        .order_by(ordering.desc() if descending else ordering.asc(), Incident.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(statement)), total


def refresh_incident(db: Session, incident: Incident) -> None:
    """Recompute an incident's summary from its alerts. The caller commits."""
    alerts = alerts_of_incident(db, incident.id)
    if not alerts:
        return

    techniques = sorted({t for alert in alerts for t in alert.mitre_techniques})
    severity = highest_severity(alert.severity for alert in alerts)
    multi_stage = len(techniques) >= MULTI_STAGE_TECHNIQUES
    if multi_stage:
        severity = _raised(severity)

    incident.first_observed_at = min(alert.first_event_at for alert in alerts)
    incident.last_observed_at = max(alert.last_event_at for alert in alerts)
    incident.severity = severity
    incident.source_ips = sorted({a.source_ip for a in alerts if a.source_ip})
    incident.destination_ips = sorted({a.destination_ip for a in alerts if a.destination_ip})
    incident.affected_users = sorted({a.username for a in alerts if a.username})
    incident.affected_assets = sorted({a.asset_id for a in alerts if a.asset_id})
    incident.mitre_techniques = techniques

    # The alert that names the incident: the most severe one, preferring rule-based
    # alerts (which describe real behaviour) over indicator matches and anomalies.
    lead = max(
        alerts,
        key=lambda a: (SEVERITY_RANK[a.severity], a.source_type == AlertSource.RULE, a.last_event_at),
    )
    extra = len(alerts) - 1
    incident.title = (lead.title if extra == 0 else f"{lead.title} (+{extra} related)")[:200]

    parts = [
        f"{len(alerts)} alert(s) between {incident.first_observed_at:%Y-%m-%d %H:%M} and "
        f"{incident.last_observed_at:%Y-%m-%d %H:%M} UTC."
    ]
    if incident.source_ips:
        parts.append(f"Source addresses: {', '.join(incident.source_ips[:5])}.")
    if incident.affected_users:
        parts.append(f"Accounts: {', '.join(incident.affected_users[:5])}.")
    if incident.affected_assets:
        parts.append(f"Assets: {', '.join(incident.affected_assets[:5])}.")
    if techniques:
        parts.append(f"Observed ATT&CK techniques: {', '.join(techniques)}.")
    if multi_stage:
        parts.append("Several distinct techniques were observed, so the severity was raised.")
    incident.description = " ".join(parts)


def change_status(
    db: Session,
    incident: Incident,
    new_status: IncidentStatus,
    *,
    actor: User,
    ip_address: str | None,
) -> Incident:
    if new_status == incident.status or new_status not in ALLOWED_TRANSITIONS[incident.status]:
        raise InvalidIncidentChangeError(
            f"An incident cannot change from {incident.status.value} to {new_status.value}"
        )
    previous = incident.status
    incident.status = new_status
    db.commit()
    record_event(
        db,
        action=INCIDENT_UPDATE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="incident",
        target_id=str(incident.id),
        ip_address=ip_address,
        details={"status": {"from": previous.value, "to": new_status.value}},
    )
    return incident


def assign(
    db: Session,
    incident: Incident,
    user_id: int | None,
    *,
    actor: User,
    ip_address: str | None,
) -> Incident:
    """Assign the incident to an active user, or clear the assignment with None."""
    assignee: User | None = None
    if user_id is not None:
        assignee = db.get(User, user_id)
        if assignee is None or not assignee.is_active:
            raise InvalidIncidentChangeError("The user does not exist or is not active")

    incident.assigned_to_user_id = assignee.id if assignee else None
    db.commit()
    record_event(
        db,
        action=INCIDENT_UPDATE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="incident",
        target_id=str(incident.id),
        ip_address=ip_address,
        details={"assigned_to": assignee.username if assignee else None},
    )
    return incident