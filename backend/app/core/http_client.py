import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


class ExternalServiceError(Exception):
    """An outside service failed, timed out or returned something unusable."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class RateLimitedError(ExternalServiceError):
    def __init__(self, retry_after_seconds: int | None = None) -> None:
        super().__init__("rate limited by the external service", status_code=429)
        self.retry_after_seconds = retry_after_seconds

def request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    max_bytes: int = 1_000_000,
) -> dict[str, Any]:
    """Make one HTTP request and return the JSON object in the response.

    Uses only the standard library. Every failure becomes ExternalServiceError
    with a short message that never contains the URL, headers or keys.
    """
    parsed_url = urlparse(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise ExternalServiceError("invalid URL")

    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method.upper())
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    for name, value in (headers or {}).items():
        request.add_header(name, value)

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            raise RateLimitedError(
                int(retry_after) if retry_after and retry_after.isdigit() else None
            ) from None
        raise ExternalServiceError(f"service returned HTTP {exc.code}", status_code=exc.code) from None
    except (urllib.error.URLError, OSError) as exc:
        raise ExternalServiceError(f"request failed ({type(exc).__name__})") from None

    if len(raw) > max_bytes:
        raise ExternalServiceError("response too large")
    try:
        parsed_body = json.loads(raw)
    except ValueError:
        raise ExternalServiceError("response was not valid JSON") from None
    if not isinstance(parsed_body, dict):
        raise ExternalServiceError("unexpected response shape")
    return parsed_body