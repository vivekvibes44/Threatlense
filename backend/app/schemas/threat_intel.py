from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.threat_indicator import IndicatorType, Reputation


class IndicatorRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    value: str
    indicator_type: IndicatorType
    threat_category: str
    confidence: int
    reputation: Reputation
    source: str
    is_demo: bool
    first_observed: datetime
    last_observed: datetime
    description: str


class ProviderResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    indicator_type: IndicatorType
    value: str
    reputation: Reputation
    confidence: int | None
    summary: str
    details: dict[str, Any]
    is_demo: bool


class LookupResponseRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    indicator_type: IndicatorType
    value: str
    verdict: Reputation
    results: list[ProviderResultRead]
    errors: list[dict[str, str]]
    external_skipped_reason: str | None


class ThreatIntelStatus(BaseModel):
    providers: list[str]
    notice: str