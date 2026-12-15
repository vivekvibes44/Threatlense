import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from app.models.security_event import BENIGN_LABEL
from app.simulator.profiles import BENIGN_EXTERNAL, SERVERS, USERS


@dataclass(frozen=True)
class SimEvent:
    """A raw event as a source would send it, plus its ground-truth label."""

    raw: dict[str, Any]
    label: str


# (event type, weight): mostly ordinary activity with a little realistic noise,
# such as the occasional mistyped password.
BENIGN_MIX = (
    ("login_success", 30),
    ("login_failure", 2),
    ("network_connection", 38),
    ("file_access", 15),
    ("data_transfer", 5),
    ("endpoint_activity", 8),
    ("privilege_change", 2),
)
FILE_PATHS = (
    "/shares/finance/q3-report.xlsx",
    "/shares/hr/policies.pdf",
    "/shares/eng/design-notes.md",
    "/shares/sales/pipeline.csv",
)
PROCESSES = ("chrome.exe", "outlook.exe", "code.exe", "teams.exe", "excel.exe")


def ephemeral_port(rng: random.Random) -> int:
    return rng.randint(49152, 65535)


def _benign(rng: random.Random, when: datetime) -> SimEvent:
    kind = rng.choices([name for name, _ in BENIGN_MIX], weights=[w for _, w in BENIGN_MIX])[0]
    user = rng.choice(USERS)
    server = rng.choice(SERVERS)
    raw: dict[str, Any] = {
        "event_type": kind,
        "timestamp": when.isoformat(),
        "source_ip": user.home_ip,
        "source_port": ephemeral_port(rng),
        "username": user.username,
    }

    if kind in ("login_success", "login_failure"):
        raw.update(
            destination_ip=server.ip,
            destination_port=rng.choice(server.ports),
            asset_id=server.asset_id,
            action="login",
            details={"auth_method": rng.choice(("password", "sso", "key"))},
        )
    elif kind == "network_connection":
        if rng.random() < 0.7:
            raw.update(
                destination_ip=server.ip,
                destination_port=rng.choice(server.ports),
                asset_id=server.asset_id,
            )
        else:
            raw.update(
                destination_ip=rng.choice(BENIGN_EXTERNAL),
                destination_port=443,
                asset_id=user.workstation,
            )
        raw.update(action="connect", status="success", details={"protocol": "tcp"})
    elif kind == "file_access":
        raw.update(
            destination_ip="10.0.2.30",
            destination_port=445,
            asset_id="srv-file-01",
            action=rng.choice(("read", "write")),
            status="success",
            details={"file_path": rng.choice(FILE_PATHS)},
        )
    elif kind == "data_transfer":
        destination = rng.choice(BENIGN_EXTERNAL) if rng.random() < 0.3 else server.ip
        raw.update(
            destination_ip=destination,
            destination_port=443,
            asset_id=user.workstation,
            action="upload",
            status="success",
            details={"bytes_sent": rng.randint(10_000, 3_000_000), "protocol": "https"},
        )
    elif kind == "endpoint_activity":
        raw.update(
            asset_id=user.workstation,
            action="process_start",
            status="success",
            details={"process": rng.choice(PROCESSES)},
        )
    else:  # privilege_change: a harmless, low-privilege change
        raw.update(
            asset_id=server.asset_id,
            action="role_change",
            status="success",
            details={
                "new_privilege": rng.choice(("reader", "editor", "viewer")),
                "changed_by": "helpdesk",
            },
        )
    return SimEvent(raw, BENIGN_LABEL)


def benign_events(rng: random.Random, now: datetime, count: int) -> list[SimEvent]:
    """Ordinary events stamped within the last second."""
    return [
        _benign(rng, now - timedelta(milliseconds=rng.randint(0, 900))) for _ in range(count)
    ]


def backfill_batches(
    rng: random.Random,
    end: datetime,
    minutes: int,
    per_minute: int,
    batch_size: int = 500,
) -> Iterator[list[SimEvent]]:
    """Ordinary history for the last `minutes` minutes, oldest first, in batches."""
    batch: list[SimEvent] = []
    for minute in range(minutes, 0, -1):
        start = end - timedelta(minutes=minute)
        for offset in sorted(rng.uniform(0, 59.9) for _ in range(per_minute)):
            batch.append(_benign(rng, start + timedelta(seconds=offset)))
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch