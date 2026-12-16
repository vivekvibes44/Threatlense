from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from app.core.config import Settings, get_settings


@dataclass(frozen=True)
class LLMRequest:
    system: str
    user: str
    max_tokens: int


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    provider: str


class LLMProvider(ABC):
    """The only thing the rest of the application knows about language models."""

    name: ClassVar[str]

    def __init__(self, model: str) -> None:
        self.model = model

    @abstractmethod
    def complete(self, request: LLMRequest) -> LLMResponse:
        """Send one request. Raises ExternalServiceError on any failure."""


def build_provider(settings: Settings | None = None) -> tuple[LLMProvider | None, str | None]:
    """Create the configured provider, or explain why there isn't one."""
    settings = settings or get_settings()
    kind = settings.llm_provider
    if kind == "disabled":
        return None, "The assistant is disabled (LLM_PROVIDER=disabled)."

    model = settings.llm_model.strip()
    if not model:
        return None, "LLM_MODEL is not set."
    api_key = settings.llm_api_key.get_secret_value() if settings.llm_api_key else None
    base_url = settings.llm_base_url.strip() or None
    timeout = settings.llm_timeout_seconds

    # Imported here to avoid a circular import (the adapters import this module).
    if kind == "anthropic":
        if not api_key:
            return None, "LLM_API_KEY is not set."
        from app.ai.providers.anthropic_provider import AnthropicProvider

        return AnthropicProvider(model=model, api_key=api_key, base_url=base_url, timeout=timeout), None

    if not api_key and base_url is None:
        return None, "LLM_API_KEY is not set (it may be left empty only with a custom LLM_BASE_URL)."
    from app.ai.providers.openai_provider import OpenAIProvider

    return OpenAIProvider(model=model, api_key=api_key, base_url=base_url, timeout=timeout), None