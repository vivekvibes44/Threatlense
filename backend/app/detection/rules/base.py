import ipaddress
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any, ClassVar

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.models.detection_rule import DetectionRule
from app.models.enums import SEVERITY_RANK, AlertSeverity
from app.models.security_event import EventType, SecurityEvent


class DetectionRuleBase(ABC):
    """One detection technique. Rules read events and return findings; they never write."""

    rule_key: ClassVar[str]

    @abstractmethod
    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        """Return findings caused by new_events (looking at history around them)."""


def scaled_severity(base: AlertSeverity, observed: float, threshold: float) -> AlertSeverity:
    """One level more severe when activity is 3x the threshold or more."""
    if threshold <= 0 or observed < 3 * threshold:
        return base
    ordered = sorted(SEVERITY_RANK, key=SEVERITY_RANK.__getitem__)
    return ordered[min(ordered.index(base) + 1, len(ordered) - 1)]


def strength(observed: float, threshold: float) -> float:
    """A 0-1 heuristic: 0.5 at the threshold, 1.0 at twice the threshold or more."""
    if threshold <= 0:
        return 1.0
    return round(min(1.0, observed / (2 * threshold)), 2)


def window_bounds(events: Sequence[SecurityEvent], window_seconds: int) -> tuple[datetime, datetime]:
    """The window that ends at the newest of the given events."""
    end = max(event.timestamp for event in events)
    return end - timedelta(seconds=window_seconds), end


def events_in_window(
    db: Session,
    *conditions: Any,
    event_types: Sequence[EventType],
    start: datetime,
    end: datetime,
) -> list[SecurityEvent]:
    statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type.in_(list(event_types)),
            SecurityEvent.timestamp >= start,
            SecurityEvent.timestamp <= end,
            *conditions,
        )
        .order_by(SecurityEvent.timestamp, SecurityEvent.id)
    )
    return list(db.scalars(statement))


def same_or_null(column: Any, value: Any) -> Any:
    """column == value, or column IS NULL when value is None."""
    return column == value if value is not None else column.is_(None)


def is_private_ip(value: str | None) -> bool:
    if value is None:
        return False
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False