from app.ai.provider import LLMProvider, LLMRequest, LLMResponse
from app.core.http_client import ExternalServiceError, request_json

DEFAULT_BASE_URL = "https://api.anthropic.com"
API_VERSION = "2023-06-01"


class AnthropicProvider(LLMProvider):
    """Anthropic's Messages API."""

    name = "anthropic"

    def __init__(self, *, model: str, api_key: str, base_url: str | None, timeout: float) -> None:
        super().__init__(model)
        self._api_key = api_key
        self._base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self._timeout = timeout

    def complete(self, request: LLMRequest) -> LLMResponse:
        body = request_json(
            "POST",
            f"{self._base_url}/v1/messages",
            headers={"x-api-key": self._api_key, "anthropic-version": API_VERSION},
            body={
                "model": self.model,
                "max_tokens": request.max_tokens,
                "system": request.system,
                "messages": [{"role": "user", "content": request.user}],
            },
            timeout=self._timeout,
            max_bytes=2_000_000,
        )
        blocks = body.get("content")
        if not isinstance(blocks, list):
            raise ExternalServiceError("unexpected response from the assistant provider")
        text = "".join(
            block.get("text", "")
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ).strip()
        if not text:
            raise ExternalServiceError("the assistant provider returned no text")
        return LLMResponse(text=text, model=str(body.get("model", self.model)), provider=self.name)