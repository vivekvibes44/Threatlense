from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/ folder: config.py -> core -> app -> backend
BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings, loaded from environment variables and backend/.env."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ThreatLens AI"
    environment: Literal["development", "test", "production"] = "development"
    database_url: str = f"sqlite:///{(BASE_DIR / 'threatlens.db').as_posix()}"


@lru_cache
def get_settings() -> Settings:
    """Return the settings object, created once and reused."""
    return Settings()