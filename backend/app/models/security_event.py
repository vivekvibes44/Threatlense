import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now

BENIGN_LABEL = "benign"  # ground-truth label for normal simulated traffic

class EventType(enum.StrEnum):
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    NETWORK_CONNECTION = "network_connection"
    FILE_ACCESS = "file_access"
    PRIVILEGE_CHANGE = "privilege_change"
    DATA_TRANSFER = "data_transfer"
    ENDPOINT_ACTIVITY = "endpoint_activity"


class EventCategory(enum.StrEnum):
    AUTHENTICATION = "authentication"
    NETWORK = "network"
    FILE = "file"
    PRIVILEGE = "privilege"
    ENDPOINT = "endpoint"


class EventSeverity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventStatus(enum.StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class SecurityEvent(Base):
    """One normalized security event."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(
            "source_port IS NULL OR source_port BETWEEN 0 AND 65535",
            name="source_port_range",
        ),
        CheckConstraint(
            "destination_port IS NULL OR destination_port BETWEEN 0 AND 65535",
            name="destination_port_range",
        ),
        Index("ix_security_events_timestamp", "timestamp"),
        Index("ix_security_events_type_source_time", "event_type", "source_ip", "timestamp"),
        Index("ix_security_events_username_time", "username", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_type: Mapped[EventType] = mapped_column(string_enum(EventType, "event_type", 32))
    event_category: Mapped[EventCategory] = mapped_column(
        string_enum(EventCategory, "event_category", 32)
    )
    # When the event happened, and when we received it (both UTC).
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)

    source_ip: Mapped[str | None] = mapped_column(String(45))  # 45 fits any IPv6 text form
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None]
    destination_port: Mapped[int | None]

    username: Mapped[str | None] = mapped_column(String(64))
    asset_id: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[EventStatus] = mapped_column(string_enum(EventStatus, "event_status"))
    severity: Mapped[EventSeverity] = mapped_column(
        string_enum(EventSeverity, "event_severity")
    )

    raw_event: Mapped[dict[str, Any]] = mapped_column(JSON)
    normalized_details: Mapped[dict[str, Any] | None] = mapped_column(JSON)
        # Set only for simulated events. sim_label is the ground truth ("benign" or
    # the scenario name) used to evaluate detection. Detection and feature code
    # must never read it.
    simulation_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("simulation_runs.id", ondelete="SET NULL"), index=True
    )
    sim_label: Mapped[str | None] = mapped_column(String(32))