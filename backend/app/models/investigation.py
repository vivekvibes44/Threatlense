import enum
from datetime import datetime

from sqlalchemy import ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now


class InvestigationStatus(enum.StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class EvidenceType(enum.StrEnum):
    EVENT = "event"
    ALERT = "alert"
    INDICATOR = "indicator"
    OBSERVATION = "observation"


class NoteType(enum.StrEnum):
    NOTE = "note"
    HYPOTHESIS = "hypothesis"

class Investigation(Base):
    """An analyst's structured work on one incident."""

    __tablename__ = "investigations"
    __table_args__ = (UniqueConstraint("incident_id", name="one_investigation_per_incident"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[InvestigationStatus] = mapped_column(
        string_enum(InvestigationStatus, "investigation_status"),
        index=True,
        default=InvestigationStatus.OPEN,
    )
    findings: Mapped[str | None] = mapped_column(Text)
    conclusion: Mapped[str | None] = mapped_column(Text)
    opened_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now
    )
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    author_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    author_username: Mapped[str] = mapped_column(String(50))
    content: Mapped[str] = mapped_column(Text)
    note_type: Mapped[NoteType] = mapped_column(
        string_enum(NoteType, "note_type"), default=NoteType.NOTE
    )
    # An analyst's guess about an ATT&CK technique. It is never mixed up with the
    # "observed" techniques that come from detection rules.
    mitre_technique: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    evidence_type: Mapped[EvidenceType] = mapped_column(string_enum(EvidenceType, "evidence_type"))
    description: Mapped[str] = mapped_column(Text)
    related_record_type: Mapped[str | None] = mapped_column(String(32))
    related_record_id: Mapped[int | None]
    collected_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    collected_by_username: Mapped[str] = mapped_column(String(50))
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)