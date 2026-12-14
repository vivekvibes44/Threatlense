
from datetime import UTC, datetime

import pytest

from app.models.security_event import (
    EventCategory,
    EventSeverity,
    EventStatus,
    EventType,
)
from app.services.normalization import EventValidationError, normalize_event


NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
TS = "2026-12-10T11:59:00Z"


def test_normalizes_a_complete_event():
    raw = {
        "event_type": "login_failure",
        "timestamp": TS,
        "source_ip": "203.0.113.7",
        "destination_ip": "10.0.0.5",
        "source_port": 51514,
        "destination_port": 22,
        "username": "  Admin ",
        "asset_id": "SRV-Web-01",
        "action": "SSH_Login",
        "severity": "LOW",
        "details": {"auth_method": "password"},
    }

    event = normalize_event(raw, now=NOW)

    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.event_category is EventCategory.AUTHENTICATION
    assert event.timestamp == datetime(2026, 12, 10, 11, 59, tzinfo=UTC)
    assert event.ingested_at == NOW
    assert event.source_ip == "203.0.113.7"
    assert event.destination_port == 22
    assert event.username == "admin"
    assert event.asset_id == "srv-web-01"
    assert event.action == "ssh_login"
    assert event.status is EventStatus.FAILURE
    assert event.severity is EventSeverity.LOW
    assert event.normalized_details == {"auth_method": "password"}

    assert event.raw_event is not None
    assert event.raw_event["username"] == "  Admin "


def test_accepts_common_field_aliases():
    raw = {
        "type": "network_connection",
        "ts": TS,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "sport": "40000",
        "dport": "443",
        "user": "Alice",
        "host": "WEB-01",
    }

    event = normalize_event(raw, now=NOW)

    assert event.event_type is EventType.NETWORK_CONNECTION
    assert (event.source_ip, event.destination_ip) == ("10.0.0.5", "10.0.0.9")
    assert (event.source_port, event.destination_port) == (40000, 443)
    assert event.username == "alice"
    assert event.asset_id == "web-01"


def test_category_comes_from_the_event_type_not_from_the_input():
    raw = {
        "event_type": "login_success",
        "timestamp": TS,
        "event_category": "file",
    }

    event = normalize_event(raw, now=NOW)

    assert event.event_category is EventCategory.AUTHENTICATION


def test_timestamp_without_timezone_is_assumed_utc_and_noted():
    raw = {
        "event_type": "file_access",
        "timestamp": "2026-12-10T11:59:00",
    }

    event = normalize_event(raw, now=NOW)

    assert event.timestamp == datetime(2026, 12, 10, 11, 59, tzinfo=UTC)

    assert event.normalized_details is not None
    assert "assumed UTC" in event.normalized_details["normalization_notes"][0]


def test_timestamps_are_converted_to_utc():
    with_offset = normalize_event(
        {
            "event_type": "file_access",
            "timestamp": "2026-12-10T17:29:00+05:30",
        },
        now=NOW,
    )

    from_unix = normalize_event(
        {
            "event_type": "file_access",
            "timestamp": 1_700_000_000,
        },
        now=NOW,
    )

    assert with_offset.timestamp == datetime(2026, 12, 10, 11, 59, tzinfo=UTC)
    assert from_unix.timestamp == datetime(2023, 11, 14, 22, 13, 20, tzinfo=UTC)


def test_login_status_follows_the_event_type():
    failure = normalize_event(
        {"event_type": "login_failure", "timestamp": TS},
        now=NOW,
    )

    conflicting = normalize_event(
        {
            "event_type": "login_failure",
            "timestamp": TS,
            "status": "success",
        },
        now=NOW,
    )

    assert failure.status is EventStatus.FAILURE
    assert conflicting.status is EventStatus.FAILURE

    assert conflicting.normalized_details is not None
    assert "replaced" in conflicting.normalized_details["normalization_notes"][0]


def test_text_fields_are_cleaned():
    raw = {
        "event_type": "login_failure",
        "timestamp": TS,
        "username": "ad\x00min\nFAKE LOG LINE",
        "asset_id": "x" * 100,
    }

    event = normalize_event(raw, now=NOW)

    assert event.username == "adminfake log line"

    assert event.asset_id is not None
    assert len(event.asset_id) == 64

    assert event.normalized_details is not None
    notes = event.normalized_details["normalization_notes"]

    assert any("asset_id truncated" in note for note in notes)


def test_details_are_sanitized():
    raw = {
        "event_type": "data_transfer",
        "timestamp": TS,
        "details": {
            "Bytes Sent": 1024,
            "nested": {"a": 1},
            "note": "ok\x00",
        },
    }

    event = normalize_event(raw, now=NOW)

    assert event.normalized_details is not None
    assert event.normalized_details["bytes_sent"] == 1024
    assert event.normalized_details["note"] == "ok"
    assert "nested" not in event.normalized_details

    assert any(
        "nested" in note
        for note in event.normalized_details["normalization_notes"]
    )


def test_oversized_event_is_rejected():
    raw = {
        "event_type": "file_access",
        "timestamp": TS,
        "padding": "x" * 9000,
    }

    with pytest.raises(EventValidationError, match="larger than"):
        normalize_event(raw, now=NOW)


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ({"timestamp": TS}, ""),
        ({"event_type": "teleport", "timestamp": TS}, "event_type"),
        ({"event_type": "login_failure"}, ""),
        (
            {"event_type": "login_failure", "timestamp": "not a time"},
            "timestamp",
        ),
        (
            {
                "event_type": "login_failure",
                "timestamp": TS,
                "source_ip": "999.1.1.1",
            },
            "source_ip",
        ),
        (
            {
                "event_type": "login_failure",
                "timestamp": TS,
                "destination_port": 70000,
            },
            "destination_port",
        ),
        (
            {
                "event_type": "login_failure",
                "timestamp": "2026-12-10T13:30:00Z",
            },
            "future",
        ),
        (
            {
                "event_type": "data_transfer",
                "timestamp": TS,
                "details": {"ratio": float("nan")},
            },
            "JSON",
        ),
        ("just a string", "JSON object"),
        (["a", "list"], "JSON object"),
    ],
)
def test_malformed_events_are_rejected(raw, fragment):
    with pytest.raises(EventValidationError) as excinfo:
        normalize_event(raw, now=NOW)

    assert fragment in str(excinfo.value)
