import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Column, Float, ForeignKey, Index, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now
from app.models.enums import AlertSeverity
from app.models.security_event import SecurityEvent


class AlertSource(enum.StrEnum):
    """Where a finding came from. These four kinds are never merged."""

    RULE = "rule"
    ML_ANOMALY = "ml_anomaly"
    THREAT_INTEL = "threat_intel"


class AlertStatus(enum.StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


# Which events triggered an alert (many alerts can share an event).
alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True),
    Index("ix_alert_events_event_id", "event_id"),
)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[AlertSeverity] = mapped_column(
        string_enum(AlertSeverity, "alert_severity"), index=True
    )
    source_type: Mapped[AlertSource] = mapped_column(
        string_enum(AlertSource, "alert_source", 32), index=True
    )
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("detection_rules.id", ondelete="SET NULL"))
    rule_key: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[AlertStatus] = mapped_column(
        string_enum(AlertStatus, "alert_status"), index=True, default=AlertStatus.NEW
    )
    # Confidence for rules, anomaly score for machine learning.
    score: Mapped[float | None] = mapped_column(Float)
    # Identifies "the same situation" so repeated detections update one alert.
    dedup_key: Mapped[str] = mapped_column(String(160), index=True)

    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    username: Mapped[str | None] = mapped_column(String(64))
    asset_id: Mapped[str | None] = mapped_column(String(64))

    first_event_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_event_at: Mapped[datetime] = mapped_column(UTCDateTime)
    event_count: Mapped[int] = mapped_column(default=0)

    details: Mapped[dict[str, Any]] = mapped_column(JSON)
    enrichment: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON)

    analyst_confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    analyst_confirmed_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now
    )

    events: Mapped[list[SecurityEvent]] = relationship(
        secondary=alert_events, order_by=SecurityEvent.timestamp
    )