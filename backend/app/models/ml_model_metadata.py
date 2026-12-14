from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Float, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, utc_now


class MLModelMetadata(Base):
    """Describes one trained anomaly-detection model (the model file is stored on disk)."""

    __tablename__ = "ml_model_metadata"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    algorithm: Mapped[str] = mapped_column(String(32))
    version: Mapped[int]
    trained_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    training_windows: Mapped[int]
    feature_names: Mapped[list[str]] = mapped_column(JSON)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON)
    # Mean and standard deviation of every feature in the training data,
    # used to explain which features made a window look unusual.
    baseline_stats: Mapped[dict[str, Any]] = mapped_column(JSON)
    # Windows scoring below this value are reported as anomalies.
    score_threshold: Mapped[float] = mapped_column(Float)
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    artifact_filename: Mapped[str] = mapped_column(String(128))
    is_active: Mapped[bool] = mapped_column(default=False, index=True)
    created_by_user_id: Mapped[int | None]