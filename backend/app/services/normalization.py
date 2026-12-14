import json
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from app.db.types import utc_now
from app.models.security_event import (
    EventCategory,
    EventStatus,
    EventType,
    SecurityEvent,
)
from app.schemas.event import RawEvent

MAX_RAW_EVENT_BYTES = 8192
MAX_FUTURE_SKEW = timedelta(minutes=5)  # tolerate small clock differences
MAX_USERNAME_LENGTH = 64
MAX_ASSET_ID_LENGTH = 64
MAX_ACTION_LENGTH = 64
MAX_DETAIL_KEYS = 20
MAX_DETAIL_KEY_LENGTH = 40
MAX_DETAIL_VALUE_LENGTH = 256

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_DETAIL_KEY_UNSAFE = re.compile(r"[^a-z0-9_]")

# The category always comes from the event type, never from the input.
EVENT_CATEGORIES: dict[EventType, EventCategory] = {
    EventType.LOGIN_SUCCESS: EventCategory.AUTHENTICATION,
    EventType.LOGIN_FAILURE: EventCategory.AUTHENTICATION,
    EventType.NETWORK_CONNECTION: EventCategory.NETWORK,
    EventType.DATA_TRANSFER: EventCategory.NETWORK,
    EventType.FILE_ACCESS: EventCategory.FILE,
    EventType.PRIVILEGE_CHANGE: EventCategory.PRIVILEGE,
    EventType.ENDPOINT_ACTIVITY: EventCategory.ENDPOINT,
}

# For logins, the outcome is part of the event type itself.
LOGIN_STATUS: dict[EventType, EventStatus] = {
    EventType.LOGIN_SUCCESS: EventStatus.SUCCESS,
    EventType.LOGIN_FAILURE: EventStatus.FAILURE,
}


class EventValidationError(ValueError):
    """The event cannot be accepted. `errors` lists every reason found."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


def _preserve_raw(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe copy of the original event, or reject it."""
    try:
        serialized = json.dumps(raw, default=str, allow_nan=False)
    except (TypeError, ValueError):
        raise EventValidationError(["event cannot be stored as JSON"]) from None
    if len(serialized.encode("utf-8")) > MAX_RAW_EVENT_BYTES:
        raise EventValidationError([f"event is larger than {MAX_RAW_EVENT_BYTES} bytes"])
    return json.loads(serialized)


def _clean_text(
    value: str | None, *, field: str, max_length: int, notes: list[str]
) -> str | None:
    """Remove control characters, trim, lowercase and cap the length."""
    if value is None:
        return None
    cleaned = _CONTROL_CHARACTERS.sub("", value).strip().lower()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        notes.append(f"{field} truncated to {max_length} characters")
        cleaned = cleaned[:max_length]
    return cleaned


def _clean_details(details: dict[str, Any] | None, notes: list[str]) -> dict[str, Any]:
    """Keep a bounded set of simple key/value pairs."""
    cleaned: dict[str, Any] = {}
    for key, value in (details or {}).items():
        if len(cleaned) >= MAX_DETAIL_KEYS:
            notes.append(f"details limited to {MAX_DETAIL_KEYS} entries")
            break
        clean_key = _DETAIL_KEY_UNSAFE.sub("_", str(key).strip().lower())[:MAX_DETAIL_KEY_LENGTH]
        if not clean_key:
            continue
        if isinstance(value, str):
            cleaned[clean_key] = _CONTROL_CHARACTERS.sub("", value)[:MAX_DETAIL_VALUE_LENGTH]
        elif value is None or isinstance(value, (bool, int)):
            cleaned[clean_key] = value
        elif isinstance(value, float) and math.isfinite(value):
            cleaned[clean_key] = value
        else:
            notes.append(f"detail '{clean_key}' dropped: unsupported value")
    return cleaned


def _describe(error: Mapping[str, Any]) -> str:
    location = ".".join(str(part) for part in error["loc"])
    return f"{location}: {error['msg']}"


def normalize_event(raw: Any, *, now: datetime | None = None) -> SecurityEvent:
    """Validate and clean one raw event, returning an unsaved SecurityEvent.

    Raises EventValidationError when the event cannot be accepted.
    """
    now = now or utc_now()
    if not isinstance(raw, Mapping):
        raise EventValidationError(["event must be a JSON object"])

    raw_copy = _preserve_raw(raw)
    try:
        parsed = RawEvent.model_validate(dict(raw))
    except ValidationError as exc:
        raise EventValidationError([_describe(error) for error in exc.errors()]) from None

    notes: list[str] = []

    timestamp = parsed.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
        notes.append("timestamp had no timezone; assumed UTC")
    else:
        timestamp = timestamp.astimezone(UTC)
    if timestamp > now + MAX_FUTURE_SKEW:
        raise EventValidationError(["timestamp is in the future"])

    status = parsed.status
    expected_status = LOGIN_STATUS.get(parsed.event_type)
    if expected_status is not None and status != expected_status:
        if status != EventStatus.UNKNOWN:
            notes.append(
                f"status '{status.value}' replaced by '{expected_status.value}' "
                "to match event_type"
            )
        status = expected_status

    username = _clean_text(
        parsed.username, field="username", max_length=MAX_USERNAME_LENGTH, notes=notes
    )
    asset_id = _clean_text(
        parsed.asset_id, field="asset_id", max_length=MAX_ASSET_ID_LENGTH, notes=notes
    )
    action = _clean_text(
        parsed.action, field="action", max_length=MAX_ACTION_LENGTH, notes=notes
    )

    details = _clean_details(parsed.details, notes)
    if notes:
        details["normalization_notes"] = notes

    return SecurityEvent(
        event_type=parsed.event_type,
        event_category=EVENT_CATEGORIES[parsed.event_type],
        timestamp=timestamp,
        ingested_at=now,
        source_ip=str(parsed.source_ip) if parsed.source_ip is not None else None,
        destination_ip=(
            str(parsed.destination_ip) if parsed.destination_ip is not None else None
        ),
        source_port=parsed.source_port,
        destination_port=parsed.destination_port,
        username=username,
        asset_id=asset_id,
        action=action,
        status=status,
        severity=parsed.severity,
        raw_event=raw_copy,
        normalized_details=details or None,
    )