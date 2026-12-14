from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.db.types import utc_now
from app.detection.results import DetectionResult
from app.models.alert import Alert, AlertSource, AlertStatus
from app.models.audit_log import AuditOutcome
from app.models.detection_rule import DetectionRule
from app.models.enums import SEVERITY_RANK, AlertSeverity, highest_severity
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.services.audit import ALERT_CONFIRM, ALERT_STATUS_CHANGE, record_event

# A new detection merges into an open alert when the alert's last event is this recent.
ALERT_MERGE_WINDOW = timedelta(minutes=15)
MAX_EVENTS_PER_ALERT = 200
OPEN_STATUSES = (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING)

ALLOWED_TRANSITIONS: dict[AlertStatus, set[AlertStatus]] = {
    AlertStatus.NEW: {
        AlertStatus.ACKNOWLEDGED,
        AlertStatus.INVESTIGATING,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    },
    AlertStatus.ACKNOWLEDGED: {
        AlertStatus.INVESTIGATING,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    },
    AlertStatus.INVESTIGATING: {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE},
    AlertStatus.RESOLVED: {AlertStatus.INVESTIGATING},  # reopen
    AlertStatus.FALSE_POSITIVE: {AlertStatus.INVESTIGATING},  # reopen
}


class InvalidStatusTransitionError(ValueError):
    """The requested alert status change is not allowed."""


@dataclass(frozen=True)
class AlertFilters:
    severity: AlertSeverity | None = None
    status: AlertStatus | None = None
    source_type: AlertSource | None = None
    rule_key: str | None = None
    source_ip: str | None = None
    since: datetime | None = None  # created_at lower bound
    until: datetime | None = None  # created_at upper bound


def _load_events(db: Session, event_ids: list[int]) -> list[SecurityEvent]:
    if not event_ids:
        return []
    statement = (
        select(SecurityEvent)
        .where(SecurityEvent.id.in_(event_ids))
        .order_by(SecurityEvent.timestamp, SecurityEvent.id)
    )
    return list(db.scalars(statement))


def upsert_alert(
    db: Session, result: DetectionResult, rule: DetectionRule | None = None
) -> tuple[Alert, bool]:
    """Create an alert for a finding, or merge it into the open alert for the same situation.

    Returns (alert, created). `created` is False when an existing alert was
    updated or left unchanged.
    """
    existing = db.scalars(
        select(Alert)
        .where(
            Alert.dedup_key == result.dedup_key,
            Alert.status.in_(OPEN_STATUSES),
            Alert.last_event_at >= result.first_event_at - ALERT_MERGE_WINDOW,
        )
        .order_by(Alert.id.desc())
        .limit(1)
    ).first()

    if existing is None:
        alert = Alert(
            title=result.title,
            description=result.description,
            severity=result.severity,
            source_type=result.source_type,
            rule_id=rule.id if rule is not None else None,
            rule_key=result.rule_key,
            status=AlertStatus.NEW,
            score=result.score,
            dedup_key=result.dedup_key,
            source_ip=result.source_ip,
            destination_ip=result.destination_ip,
            username=result.username,
            asset_id=result.asset_id,
            first_event_at=result.first_event_at,
            last_event_at=result.last_event_at,
            event_count=len(result.event_ids),
            details={**result.details, "occurrences": 1},
            enrichment=None,
            mitre_techniques=list(result.mitre_techniques),
            events=_load_events(db, result.event_ids[-MAX_EVENTS_PER_ALERT:]),
        )
        db.add(alert)
        db.commit()
        return alert, True

    # Merge into the existing alert. Event ids grow over time, so ids above the
    # newest already-attached one are the genuinely new events.
    attached_ids = {event.id for event in existing.events}
    newest_known = max(attached_ids, default=0)
    fresh_ids = [event_id for event_id in result.event_ids if event_id > newest_known]
    severity = highest_severity([existing.severity, result.severity])
    changed = (
        bool(fresh_ids)
        or severity != existing.severity
        or result.last_event_at > existing.last_event_at
    )
    if not changed:
        return existing, False

    room = MAX_EVENTS_PER_ALERT - len(attached_ids)
    if fresh_ids and room > 0:
        existing.events.extend(_load_events(db, fresh_ids[-room:]))
    existing.event_count += len(fresh_ids)
    existing.first_event_at = min(existing.first_event_at, result.first_event_at)
    existing.last_event_at = max(existing.last_event_at, result.last_event_at)
    existing.severity = severity
    scores = [score for score in (existing.score, result.score) if score is not None]
    existing.score = max(scores) if scores else None
    existing.details = {
        **existing.details,
        **result.details,
        "occurrences": int(existing.details.get("occurrences", 1)) + 1,
    }
    db.commit()
    return existing, False


def get_alert(db: Session, alert_id: int) -> Alert | None:
    return db.get(Alert, alert_id)


def list_alerts(
    db: Session,
    filters: AlertFilters,
    *,
    sort_by: str = "created_at",
    descending: bool = True,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Alert], int]:
    """One page of alerts and the total number matching the filters."""
    conditions = []
    if filters.severity is not None:
        conditions.append(Alert.severity == filters.severity)
    if filters.status is not None:
        conditions.append(Alert.status == filters.status)
    if filters.source_type is not None:
        conditions.append(Alert.source_type == filters.source_type)
    if filters.rule_key is not None:
        conditions.append(Alert.rule_key == filters.rule_key)
    if filters.source_ip is not None:
        conditions.append(Alert.source_ip == filters.source_ip)
    if filters.since is not None:
        conditions.append(Alert.created_at >= filters.since)
    if filters.until is not None:
        conditions.append(Alert.created_at <= filters.until)

    if sort_by == "severity":
        ordering = case(dict(SEVERITY_RANK), value=Alert.severity)
    elif sort_by == "last_event_at":
        ordering = Alert.last_event_at
    elif sort_by == "created_at":
        ordering = Alert.created_at
    else:
        raise ValueError(f"Cannot sort alerts by {sort_by}")

    total = db.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0
    statement = (
        select(Alert)
        .where(*conditions)
        .order_by(ordering.desc() if descending else ordering.asc(), Alert.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(statement)), total


def change_status(
    db: Session,
    alert: Alert,
    new_status: AlertStatus,
    *,
    actor: User,
    ip_address: str | None,
) -> Alert:
    if new_status == alert.status or new_status not in ALLOWED_TRANSITIONS[alert.status]:
        raise InvalidStatusTransitionError(
            f"An alert cannot change from {alert.status.value} to {new_status.value}"
        )
    previous = alert.status
    alert.status = new_status
    db.commit()
    record_event(
        db,
        action=ALERT_STATUS_CHANGE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="alert",
        target_id=str(alert.id),
        ip_address=ip_address,
        details={"from": previous.value, "to": new_status.value},
    )
    return alert


def confirm_alert(db: Session, alert: Alert, *, actor: User, ip_address: str | None) -> Alert:
    """Record that an analyst confirmed the alert as a real finding (never automatic)."""
    if alert.analyst_confirmed_at is not None:
        return alert
    if alert.status not in OPEN_STATUSES:
        raise InvalidStatusTransitionError("Reopen the alert before confirming it")

    alert.analyst_confirmed_at = utc_now()
    alert.analyst_confirmed_by_id = actor.id
    if alert.status in (AlertStatus.NEW, AlertStatus.ACKNOWLEDGED):
        alert.status = AlertStatus.INVESTIGATING
    db.commit()
    record_event(
        db,
        action=ALERT_CONFIRM,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="alert",
        target_id=str(alert.id),
        ip_address=ip_address,
    )
    return alert