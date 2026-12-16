from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.ai.service import AssistantTask


class AssistantRequest(BaseModel):
    task: AssistantTask
    alert_id: int | None = Field(default=None, ge=1)
    alert_ids: list[int] | None = Field(default=None, max_length=4)
    incident_id: int | None = Field(default=None, ge=1)
    technique_id: str | None = Field(default=None, pattern=r"^[Tt]\d{4}(\.\d{3})?$")
    focus: str | None = Field(default=None, max_length=500)


class AssistantResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    task: str
    answer: str
    provider: str
    model: str
    warnings: list[str]
    context_summary: dict[str, Any]
    generated_at: datetime
    disclaimer: str


class AssistantStatus(BaseModel):
    enabled: bool
    provider: str | None
    model: str | None
    reason: str | None
    tasks: list[dict[str, Any]]
    data_notice: str