from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from pydantic import Field, SecretStr, field_validator

# backend/ folder: config.py -> core -> app -> backend
BASE_DIR = Path(__file__).resolve().parents[2]

MIN_JWT_SECRET_LENGTH = 32


class Settings(BaseSettings):
    """Application settings, loaded from environment variables and backend/.env."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,  # never echo a bad secret back in an error
    )

    app_name: str = "ThreatLens AI"
    environment: Literal["development", "test", "production"] = "development"
    database_url: str = f"sqlite:///{(BASE_DIR / 'threatlens.db').as_posix()}"

    # Authentication. The secret has no default on purpose: without it the
    # application refuses to start instead of running with a guessable key.
    jwt_secret_key: SecretStr
    access_token_expire_minutes: int = 480  # one working shift
    auth_cookie_name: str = "threatlens_session"

    # Browser origins allowed to send state-changing requests (CSRF defence).
    # Override with a JSON list, e.g. ALLOWED_ORIGINS=["https://soc.example.com"]
    allowed_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Login throttling (failures are counted from the audit log).
    login_max_failures: int = Field(default=5, ge=1)           # per username and IP
    login_max_failures_per_ip: int = Field(default=20, ge=1)   # across all usernames
    login_failure_window_minutes: int = Field(default=15, ge=1)

    @field_validator("jwt_secret_key")
    @classmethod
    def secret_must_be_long_enough(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(
                f"JWT_SECRET_KEY must be at least {MIN_JWT_SECRET_LENGTH} characters"
            )
        return value

    @property
    def cookie_secure(self) -> bool:
        """The Secure cookie flag needs HTTPS, so only production uses it."""
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    """Return the settings object, created once and reused."""
    return Settings()  # pyright: ignore[reportCallIssue]