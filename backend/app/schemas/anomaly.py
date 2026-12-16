from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class MLModelRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    algorithm: str
    version: int
    trained_at: datetime
    training_windows: int
    feature_names: list[str]
    parameters: dict[str, Any]
    score_threshold: float
    metrics: dict[str, Any] | None
    is_active: bool


class TrainRequest(BaseModel):
    contamination: float = Field(default=0.02, gt=0, le=0.5)
    n_estimators: int = Field(default=100, ge=10, le=500)


class TrainingDataSummary(BaseModel):
    benign_windows: int
    attack_windows: int
    minimum_benign_windows: int


class AnomalyStatus(BaseModel):
    active_model: MLModelRead | None
    training_data: TrainingDataSummary