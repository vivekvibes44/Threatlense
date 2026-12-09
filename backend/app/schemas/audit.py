from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.audit_log import AuditOutcome


class AuditLogRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    occurred_at: datetime
    action: str
    outcome: AuditOutcome
    actor_user_id: int | None
    actor_username: str | None
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict[str, Any] | None