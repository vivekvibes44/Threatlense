import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now


class ResponseActionType(enum.StrEnum):
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    ISOLATE_ENDPOINT = "isolate_endpoint"


class ResponseStatus(enum.StrEnum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"


class ResponseAction(Base):
    """A proposed response. Execution is always simulated, never real."""

    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    action_type: Mapped[ResponseActionType] = mapped_column(
        string_enum(ResponseActionType, "response_action_type", 32)
    )
    target: Mapped[str] = mapped_column(String(255))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[ResponseStatus] = mapped_column(
        string_enum(ResponseStatus, "response_status", 32),
        index=True,
        default=ResponseStatus.PENDING_APPROVAL,
    )

    proposed_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    proposed_by_username: Mapped[str] = mapped_column(String(50))
    proposed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)

    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_by_username: Mapped[str | None] = mapped_column(String(50))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_comment: Mapped[str | None] = mapped_column(Text)

    executed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    execution_result: Mapped[dict[str, Any] | None] = mapped_column(JSON)