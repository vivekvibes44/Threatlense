from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert, alert_events
from app.models.security_event import (
    EventCategory,
    EventSeverity,
    EventStatus,
    EventType,
    SecurityEvent,
)


@dataclass(frozen=True)
class EventFilters:
    event_type: EventType | None = None
    category: EventCategory | None = None
    severity: EventSeverity | None = None
    status: EventStatus | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    asset_id: str | None = None
    simulation_run_id: int | None = None
    since: datetime | None = None  # event time lower bound
    until: datetime | None = None  # event time upper bound
    after_id: int | None = None  # only events stored after this id (for live views)


def list_events(
    db: Session,
    filters: EventFilters,
    *,
    descending: bool = True,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[SecurityEvent], int]:
    """One page of events and the total number matching the filters."""
    conditions = []
    if filters.event_type is not None:
        conditions.append(SecurityEvent.event_type == filters.event_type)
    if filters.category is not None:
        conditions.append(SecurityEvent.event_category == filters.category)
    if filters.severity is not None:
        conditions.append(SecurityEvent.severity == filters.severity)
    if filters.status is not None:
        conditions.append(SecurityEvent.status == filters.status)
    if filters.source_ip is not None:
        conditions.append(SecurityEvent.source_ip == filters.source_ip)
    if filters.destination_ip is not None:
        conditions.append(SecurityEvent.destination_ip == filters.destination_ip)
    if filters.username is not None:
        conditions.append(SecurityEvent.username == filters.username.strip().lower())
    if filters.asset_id is not None:
        conditions.append(SecurityEvent.asset_id == filters.asset_id.strip().lower())
    if filters.simulation_run_id is not None:
        conditions.append(SecurityEvent.simulation_run_id == filters.simulation_run_id)
    if filters.since is not None:
        conditions.append(SecurityEvent.timestamp >= filters.since)
    if filters.until is not None:
        conditions.append(SecurityEvent.timestamp <= filters.until)
    if filters.after_id is not None:
        conditions.append(SecurityEvent.id > filters.after_id)

    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*conditions)) or 0
    ordering = (
        (SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        if descending
        else (SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
    )
    statement = select(SecurityEvent).where(*conditions).order_by(*ordering).limit(limit).offset(offset)
    return list(db.scalars(statement)), total


def get_event(db: Session, event_id: int) -> SecurityEvent | None:
    return db.get(SecurityEvent, event_id)


def alerts_for_event(db: Session, event_id: int) -> list[Alert]:
    """The alerts this event helped trigger."""
    statement = (
        select(Alert)
        .join(alert_events, alert_events.c.alert_id == Alert.id)
        .where(alert_events.c.event_id == event_id)
        .order_by(Alert.created_at.desc())
    )
    return list(db.scalars(statement))