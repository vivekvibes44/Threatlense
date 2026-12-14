from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now
from app.models.enums import AlertSeverity


class DetectionRule(Base):
    """A configurable detection rule. Defaults are seeded at startup."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        CheckConstraint("threshold >= 1", name="threshold_positive"),
        CheckConstraint("window_seconds >= 1", name="window_positive"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text)
    detection_type: Mapped[str] = mapped_column(String(32))
    enabled: Mapped[bool] = mapped_column(default=True)
    threshold: Mapped[int]
    window_seconds: Mapped[int]
    severity: Mapped[AlertSeverity] = mapped_column(string_enum(AlertSeverity, "rule_severity"))
    event_types: Mapped[list[str]] = mapped_column(JSON)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now
    )