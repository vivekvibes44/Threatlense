from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field

from app.models.alert import AlertSource, AlertStatus
from app.models.enums import AlertSeverity
from app.schemas.event import EventRead


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    severity: AlertSeverity
    source_type: AlertSource  # rule, ml_anomaly or threat_intel: never merged
    rule_key: str | None
    status: AlertStatus
    score: float | None
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    asset_id: str | None
    first_event_at: datetime
    last_event_at: datetime
    event_count: int
    mitre_techniques: list[str]
    analyst_confirmed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    incident_id: int | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def analyst_confirmed(self) -> bool:
        return self.analyst_confirmed_at is not None


class AlertDetail(AlertRead):
    details: dict[str, Any]
    enrichment: dict[str, Any] | None
    observed_mitre: list[dict[str, Any]] = Field(default_factory=list)
    events: list[EventRead] = Field(default_factory=list)


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class EnrichRequest(BaseModel):
    include_external: bool = False