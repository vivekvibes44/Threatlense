from collections import Counter
from datetime import UTC, datetime, time, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.types import utc_now
from app.models.alert import Alert, AlertSource
from app.models.enums import AlertSeverity
from app.models.incident import Incident, IncidentStatus
from app.models.response_action import ResponseAction, ResponseStatus
from app.models.security_event import EventCategory, SecurityEvent
from app.models.simulation_run import SimulationRun, SimulationStatus
from app.services.alerts import OPEN_STATUSES

ACTIVE_INCIDENT_STATUSES = (
    IncidentStatus.OPEN,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
)


def _count(db: Session, model: Any, *conditions: Any) -> int:
    return db.scalar(select(func.count()).select_from(model).where(*conditions)) or 0


def summary(db: Session) -> dict[str, Any]:
    """Headline numbers. Every figure is computed from the database."""
    by_category = {category.value: 0 for category in EventCategory}
    for category, count in db.execute(
        select(SecurityEvent.event_category, func.count()).group_by(SecurityEvent.event_category)
    ):
        by_category[category.value] = count

    open_by_severity = {severity.value: 0 for severity in AlertSeverity}
    for severity, count in db.execute(
        select(Alert.severity, func.count())
        .where(Alert.status.in_(OPEN_STATUSES))
        .group_by(Alert.severity)
    ):
        open_by_severity[severity.value] = count

    return {
        "total_events": _count(db, SecurityEvent),
        "events_by_category": by_category,
        "total_alerts": _count(db, Alert),
        "open_alerts": sum(open_by_severity.values()),
        "open_alerts_by_severity": open_by_severity,
        "critical_alerts": open_by_severity[AlertSeverity.CRITICAL.value],
        "high_alerts": open_by_severity[AlertSeverity.HIGH.value],
        "open_incidents": _count(db, Incident, Incident.status.in_(ACTIVE_INCIDENT_STATUSES)),
        "active_simulations": _count(
            db, SimulationRun, SimulationRun.status == SimulationStatus.RUNNING
        ),
        "threat_intel_matches": _count(db, Alert, Alert.source_type == AlertSource.THREAT_INTEL),
        "ml_anomalies": _count(db, Alert, Alert.source_type == AlertSource.ML_ANOMALY),
        "pending_response_actions": _count(
            db, ResponseAction, ResponseAction.status == ResponseStatus.PENDING_APPROVAL
        ),
    }


def events_timeline(
    db: Session, *, minutes: int = 60, bucket_minutes: int = 5
) -> list[dict[str, Any]]:
    """Events per time bucket over the last hour (by when they happened)."""
    bucket_seconds = bucket_minutes * 60
    buckets = max(1, minutes // bucket_minutes)
    end_epoch = (int(utc_now().timestamp()) // bucket_seconds + 1) * bucket_seconds
    start_epoch = end_epoch - buckets * bucket_seconds
    start = datetime.fromtimestamp(start_epoch, tz=UTC)

    counts = [0] * buckets
    for timestamp in db.scalars(select(SecurityEvent.timestamp).where(SecurityEvent.timestamp >= start)):
        index = (int(timestamp.timestamp()) - start_epoch) // bucket_seconds
        if 0 <= index < buckets:
            counts[index] += 1
    return [
        {"start": datetime.fromtimestamp(start_epoch + i * bucket_seconds, tz=UTC), "count": count}
        for i, count in enumerate(counts)
    ]


def incident_trends(db: Session, *, days: int = 14) -> list[dict[str, Any]]:
    """Incidents and alerts created per day (UTC) over the last `days` days."""
    first_day = utc_now().date() - timedelta(days=days - 1)
    start = datetime.combine(first_day, time.min, tzinfo=UTC)
    incidents = Counter(
        created.date() for created in db.scalars(select(Incident.created_at).where(Incident.created_at >= start))
    )
    alerts = Counter(
        created.date() for created in db.scalars(select(Alert.created_at).where(Alert.created_at >= start))
    )
    return [
        {
            "date": (first_day + timedelta(days=offset)).isoformat(),
            "incidents": incidents[first_day + timedelta(days=offset)],
            "alerts": alerts[first_day + timedelta(days=offset)],
        }
        for offset in range(days)
    ]


def recent_activity(db: Session, *, limit: int = 15) -> list[dict[str, Any]]:
    """The newest alerts and incidents, mixed and sorted by time."""
    items: list[dict[str, Any]] = [
        {
            "kind": "alert",
            "id": alert.id,
            "title": alert.title,
            "severity": alert.severity.value,
            "timestamp": alert.created_at,
        }
        for alert in db.scalars(select(Alert).order_by(Alert.created_at.desc()).limit(limit))
    ]
    items.extend(
        {
            "kind": "incident",
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity.value,
            "timestamp": incident.created_at,
        }
        for incident in db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(limit))
    )
    items.sort(key=lambda item: item["timestamp"], reverse=True)
    return items[:limit]