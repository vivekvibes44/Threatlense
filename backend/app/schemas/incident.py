from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AlertSeverity
from app.models.incident import IncidentStatus
from app.schemas.alert import AlertRead


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    severity: AlertSeverity
    status: IncidentStatus
    first_observed_at: datetime
    last_observed_at: datetime
    assigned_to_user_id: int | None
    source_ips: list[str]
    destination_ips: list[str]
    affected_users: list[str]
    affected_assets: list[str]
    mitre_techniques: list[str]
    correlation_reasons: list[str]
    created_at: datetime
    updated_at: datetime
    alert_count: int = 0


class IncidentDetail(IncidentRead):
    alerts: list[AlertRead] = Field(default_factory=list)
    observed_mitre: list[dict[str, Any]] = Field(default_factory=list)
    investigation_id: int | None = None


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    assigned_to_user_id: int | None = None  # send null to clear the assignment