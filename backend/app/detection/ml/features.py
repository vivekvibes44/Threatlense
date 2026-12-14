from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from app.models.security_event import EventType, SecurityEvent

FEATURE_NAMES = [
    "event_count",
    "login_count",
    "failed_login_ratio",
    "unique_destination_ports",
    "unique_destination_ips",
    "unique_usernames",
    "connection_count",
    "bytes_sent_mb",
    "off_hours_ratio",
]

BUSINESS_START_HOUR = 6  # UTC
BUSINESS_END_HOUR = 20


@dataclass(frozen=True)
class WindowFeatures:
    """The numbers describing one source address during one time window."""

    source_ip: str
    window_start: datetime
    event_ids: list[int]
    values: list[float]  # in FEATURE_NAMES order


def window_start_for(timestamp: datetime, window_seconds: int) -> datetime:
    """Round a timestamp down to the start of its window."""
    epoch = int(timestamp.timestamp())
    return datetime.fromtimestamp(epoch - epoch % window_seconds, tz=UTC)


def _bytes_sent(event: SecurityEvent) -> float:
    details = event.normalized_details or {}
    value = details.get("bytes_sent", details.get("bytes_out"))
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return 0.0
    return float(value)


def _features(group: Sequence[SecurityEvent]) -> list[float]:
    failures = sum(1 for e in group if e.event_type == EventType.LOGIN_FAILURE)
    logins = sum(
        1 for e in group if e.event_type in (EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILURE)
    )
    connections = sum(1 for e in group if e.event_type == EventType.NETWORK_CONNECTION)
    off_hours = sum(
        1 for e in group if not BUSINESS_START_HOUR <= e.timestamp.hour < BUSINESS_END_HOUR
    )
    return [
        float(len(group)),
        float(logins),
        failures / logins if logins else 0.0,
        float(len({e.destination_port for e in group if e.destination_port is not None})),
        float(len({e.destination_ip for e in group if e.destination_ip is not None})),
        float(len({e.username for e in group if e.username is not None})),
        float(connections),
        sum(_bytes_sent(e) for e in group) / 1_000_000,
        off_hours / len(group),
    ]


def build_windows(events: Sequence[SecurityEvent], window_seconds: int) -> list[WindowFeatures]:
    """Group events by (source address, time window) and describe each group.

    Events without a source address cannot be attributed and are skipped. The
    result is ordered by window start. This function never reads `sim_label`.
    """
    grouped: dict[tuple[str, datetime], list[SecurityEvent]] = defaultdict(list)
    for event in events:
        if event.source_ip is not None:
            grouped[(event.source_ip, window_start_for(event.timestamp, window_seconds))].append(
                event
            )

    return [
        WindowFeatures(
            source_ip=source_ip,
            window_start=start,
            event_ids=[event.id for event in group],
            values=_features(group),
        )
        for (source_ip, start), group in sorted(
            grouped.items(), key=lambda item: (item[0][1], item[0][0])
        )
    ]