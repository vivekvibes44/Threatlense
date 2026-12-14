import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now


class IndicatorType(enum.StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"


class Reputation(enum.StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    UNKNOWN = "unknown"


class ThreatIndicator(Base):
    """An indicator of compromise (IOC). The seeded rows are demonstration data."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "value", name="indicator_unique"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        Index("ix_threat_indicators_value", "value"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    value: Mapped[str] = mapped_column(String(255))
    indicator_type: Mapped[IndicatorType] = mapped_column(
        string_enum(IndicatorType, "indicator_type")
    )
    threat_category: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[int]
    reputation: Mapped[Reputation] = mapped_column(string_enum(Reputation, "reputation"))
    source: Mapped[str] = mapped_column(String(64))
    is_demo: Mapped[bool] = mapped_column(default=True)
    first_observed: Mapped[datetime] = mapped_column(UTCDateTime)
    last_observed: Mapped[datetime] = mapped_column(UTCDateTime)
    description: Mapped[str] = mapped_column(Text)


class ThreatIntelCache(Base):
    """Cached answers from external providers, so we ask each question once per day."""

    __tablename__ = "threat_intel_cache"
    __table_args__ = (
        UniqueConstraint("provider", "indicator_type", "value", name="cache_entry_unique"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    indicator_type: Mapped[IndicatorType] = mapped_column(
        string_enum(IndicatorType, "cache_indicator_type")
    )
    value: Mapped[str] = mapped_column(String(255))
    result: Mapped[dict[str, Any]] = mapped_column(JSON)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)