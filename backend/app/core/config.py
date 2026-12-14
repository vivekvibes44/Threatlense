from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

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
    log_level: str = "INFO"

    # --- Authentication -------------------------------------------------
    # The secret has no default on purpose: without it the application refuses
    # to start instead of running with a guessable key.
    jwt_secret_key: SecretStr
    access_token_expire_minutes: int = 480  # one working shift
    auth_cookie_name: str = "threatlens_session"

    # Browser origins allowed to send state-changing requests (CSRF defence).
    # Override with a JSON list, e.g. ALLOWED_ORIGINS=["https://soc.example.com"]
    allowed_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Login throttling (failures are counted from the audit log).
    login_max_failures: int = Field(default=5, ge=1)  # per username and IP
    login_max_failures_per_ip: int = Field(default=20, ge=1)  # across all usernames
    login_failure_window_minutes: int = Field(default=15, ge=1)

    # --- Simulation limits (keep a small machine responsive) -------------
    simulation_max_concurrent_runs: int = Field(default=1, ge=1, le=3)
    simulation_max_events_per_run: int = Field(default=5000, ge=1, le=100_000)
    simulation_max_events_per_tick: int = Field(default=50, ge=1, le=500)
    simulation_min_interval_seconds: float = Field(default=0.2, ge=0.05)
    max_stored_events: int = Field(default=50_000, ge=1000)  # retention cap

    # --- Correlation ---------------------------------------------------
    correlation_window_minutes: int = Field(default=30, ge=1)
    incident_min_severity: Literal["low", "medium", "high", "critical"] = "medium"

    # --- Response workflow ----------------------------------------------
    # False means the person who proposes an action cannot also approve it.
    response_allow_self_approval: bool = False

    # --- Machine learning -------------------------------------------------
    ml_model_dir: Path = BASE_DIR / "ml_models"
    ml_window_seconds: int = Field(default=60, ge=10)

    # --- Threat intelligence (all optional) -------------------------------
    virustotal_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None
    threat_intel_timeout_seconds: float = Field(default=5.0, gt=0)
    threat_intel_cache_hours: int = Field(default=24, ge=1)

    # --- AI assistant (optional) -------------------------------------------
    llm_provider: Literal["disabled", "anthropic", "openai"] = "disabled"
    llm_model: str = ""
    llm_api_key: SecretStr | None = None
    llm_base_url: str = ""  # optional override, e.g. an OpenAI-compatible server
    llm_timeout_seconds: float = Field(default=30.0, gt=0)
    llm_max_output_tokens: int = Field(default=1024, ge=64, le=8192)

    # --- WebSockets ---------------------------------------------------------
    websocket_max_connections: int = Field(default=50, ge=1)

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