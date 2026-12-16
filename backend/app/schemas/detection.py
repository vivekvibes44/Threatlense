import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import AlertSeverity


class DetectionRuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_key: str
    name: str
    description: str
    detection_type: str
    enabled: bool
    threshold: int
    window_seconds: int
    severity: AlertSeverity
    event_types: list[str]
    mitre_techniques: list[str]
    parameters: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class DetectionRuleUpdate(BaseModel):
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=1_000_000_000)
    window_seconds: int | None = Field(default=None, ge=1, le=31_536_000)
    severity: AlertSeverity | None = None
    parameters: dict[str, Any] | None = None

    @field_validator("parameters")
    @classmethod
    def parameters_must_be_small(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None and len(json.dumps(value, default=str)) > 2000:
            raise ValueError("parameters are too large")
        return value