from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.response_action import ResponseActionType, ResponseStatus


class ResponseActionCreate(BaseModel):
    incident_id: int = Field(ge=1)
    action_type: ResponseActionType
    target: str = Field(min_length=1, max_length=255)
    reason: str = Field(min_length=3, max_length=2000)


class DecisionRequest(BaseModel):
    comment: str | None = Field(default=None, max_length=1000)


class ResponseActionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    action_type: ResponseActionType
    target: str
    reason: str
    status: ResponseStatus
    proposed_by_username: str
    proposed_at: datetime
    decided_by_username: str | None
    decided_at: datetime | None
    decision_comment: str | None
    executed_at: datetime | None
    execution_result: dict[str, Any] | None