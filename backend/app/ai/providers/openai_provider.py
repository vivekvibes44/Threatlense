from app.ai.provider import LLMProvider, LLMRequest, LLMResponse
from app.core.http_client import ExternalServiceError, request_json

OFFICIAL_BASE_URL = "https://api.openai.com/v1"


class OpenAIProvider(LLMProvider):
    """The OpenAI chat-completions API, and servers that copy it."""

    name = "openai"

    def __init__(
        self, *, model: str, api_key: str | None, base_url: str | None, timeout: float
    ) -> None:
        super().__init__(model)
        self._api_key = api_key
        self._base_url = (base_url or OFFICIAL_BASE_URL).rstrip("/")
        self._timeout = timeout

    def complete(self, request: LLMRequest) -> LLMResponse:
        # OpenAI replaced max_tokens with max_completion_tokens; many compatible
        # servers only know the older name.
        token_parameter = (
            "max_completion_tokens" if self._base_url == OFFICIAL_BASE_URL else "max_tokens"
        )
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        headers["User-Agent"] = "ThreatLensAI/1.0"
        body = request_json(
            "POST",
            f"{self._base_url}/chat/completions",
            headers=headers,
            body={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": request.system},
                    {"role": "user", "content": request.user},
                ],
                token_parameter: request.max_tokens,
            },
            timeout=self._timeout,
            max_bytes=2_000_000,
        )

        text = ""
        choices = body.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            content = (choices[0].get("message") or {}).get("content")
            if isinstance(content, str):
                text = content.strip()
            elif isinstance(content, list):  # some servers return content parts
                text = "".join(
                    part.get("text", "") for part in content if isinstance(part, dict)
                ).strip()
        if not text:
            raise ExternalServiceError("the assistant provider returned no text")
        return LLMResponse(text=text, model=str(body.get("model", self.model)), provider=self.name)