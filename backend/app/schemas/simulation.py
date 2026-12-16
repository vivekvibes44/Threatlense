from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.simulation_run import SimulationMode, SimulationStatus


class SimulationStartRequest(BaseModel):
    mode: SimulationMode
    scenario: str | None = Field(default=None, max_length=32)
    interval_seconds: float | None = Field(default=None, gt=0, le=60)
    events_per_tick: int | None = Field(default=None, ge=0, le=500)
    attack_probability: float | None = Field(default=None, ge=0, le=0.5)
    max_events: int | None = Field(default=None, ge=1, le=100_000)
    max_duration_seconds: int | None = Field(default=None, ge=10, le=3600)
    backfill_minutes: int | None = Field(default=None, ge=0, le=240)
    backfill_events_per_minute: int | None = Field(default=None, ge=1, le=60)
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)

    @model_validator(mode="after")
    def scenario_matches_mode(self) -> "SimulationStartRequest":
        if self.mode == SimulationMode.SCENARIO and not self.scenario:
            raise ValueError("A scenario is required in scenario mode")
        if self.mode == SimulationMode.RANDOM and self.scenario:
            raise ValueError("A scenario can only be used in scenario mode")
        return self


class SimulationRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    mode: SimulationMode
    scenario: str | None
    status: SimulationStatus
    started_at: datetime
    ended_at: datetime | None
    started_by_user_id: int | None
    config: dict[str, Any]
    events_generated: int
    alerts_generated: int
    error_message: str | None


class ScenarioRead(BaseModel):
    key: str
    name: str
    description: str
    expected_rules: list[str]
    techniques: list[str]