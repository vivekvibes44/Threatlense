import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now
from app.models.enums import AlertSeverity


class IncidentStatus(enum.StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Incident(Base):
    """A broader security situation made of one or more related alerts."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[AlertSeverity] = mapped_column(
        string_enum(AlertSeverity, "incident_severity"), index=True
    )
    status: Mapped[IncidentStatus] = mapped_column(
        string_enum(IncidentStatus, "incident_status"), index=True, default=IncidentStatus.OPEN
    )
    first_observed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_observed_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    assigned_to_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    # Entities involved, collected from the alerts.
    source_ips: Mapped[list[str]] = mapped_column(JSON)
    destination_ips: Mapped[list[str]] = mapped_column(JSON)
    affected_users: Mapped[list[str]] = mapped_column(JSON)
    affected_assets: Mapped[list[str]] = mapped_column(JSON)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON)
    # Plain-language explanation of why alerts were grouped together.
    correlation_reasons: Mapped[list[str]] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now
    )


class IncidentAlert(Base):
    """Links an alert to the incident it belongs to (at most one incident per alert)."""

    __tablename__ = "incident_alerts"
    __table_args__ = (UniqueConstraint("alert_id", name="alert_in_one_incident"),)

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    reason: Mapped[str] = mapped_column(String(255))
    added_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)