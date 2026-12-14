from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models.alert import AlertSource
from app.models.enums import AlertSeverity


@dataclass(frozen=True)
class DetectionResult:
    """What a detector found.

    A short-lived in-memory object (not a table). The alert service turns it
    into a new alert or merges it into an existing one.
    """

    source_type: AlertSource
    rule_key: str | None
    title: str
    description: str
    severity: AlertSeverity
    dedup_key: str
    first_event_at: datetime
    last_event_at: datetime
    event_ids: list[int]
    score: float | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    asset_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    mitre_techniques: list[str] = field(default_factory=list)