import enum
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, string_enum, utc_now


class SimulationMode(enum.StrEnum):
    RANDOM = "random"
    SCENARIO = "scenario"


class SimulationStatus(enum.StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    STOPPED = "stopped"
    FAILED = "failed"


class SimulationRun(Base):
    """One start-to-finish run of the event simulator."""

    __tablename__ = "simulation_runs"
    __table_args__ = (Index("ix_simulation_runs_status", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    mode: Mapped[SimulationMode] = mapped_column(string_enum(SimulationMode, "simulation_mode"))
    scenario: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[SimulationStatus] = mapped_column(
        string_enum(SimulationStatus, "simulation_status")
    )
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    started_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    events_generated: Mapped[int] = mapped_column(default=0)
    alerts_generated: Mapped[int] = mapped_column(default=0)
    error_message: Mapped[str | None] = mapped_column(String(255))