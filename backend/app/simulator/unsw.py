"""Attack scenarios built from sampled UNSW-NB15 traffic. Only records are created; nothing is sent."""

import json
import random
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.models.security_event import BENIGN_LABEL
from app.simulator.generator import SimEvent

PROFILE_PATH = Path(__file__).resolve().parents[1] / "data" / "unsw_profiles.json"


@lru_cache
def _profiles() -> dict[str, Any]:
    if not PROFILE_PATH.exists():
        return {}
    return json.loads(PROFILE_PATH.read_text(encoding="utf-8"))


def _key(category: str) -> str:
    return "unsw_" + category.lower().replace(" ", "_")


def keys() -> tuple[str, ...]:
    return tuple(_key(c) for c in _profiles() if c != "Normal")


def info() -> list[dict[str, Any]]:
    return [
        {
            "key": _key(category),
            "name": f"Kaggle-style: {category}",
            "description": f"Network traffic patterned on UNSW-NB15 '{category}' records, with normal traffic around it.",
            "expected_rules": ["ML anomaly (not guaranteed)"],
            "techniques": [],
        }
        for category in _profiles()
        if category != "Normal"
    ]


def _window(rng: random.Random, flows: list, start: datetime, label: str) -> list[SimEvent]:
    events = []
    for offset, src, sport, dst, dport, proto, state, service, sbytes, dbytes, duration in flows:
        raw = {
            "event_type": "network_connection",
            "timestamp": (start + timedelta(seconds=offset)).isoformat(),
            "source_ip": src,
            "source_port": rng.randint(1024, 65535) if sport else None,
            "destination_ip": dst,
            "destination_port": dport or None,
            "action": "connect",
            "details": {
                "dataset": "UNSW-NB15 pattern",
                "protocol": proto,
                "state": state,
                "service": service,
                "bytes_sent": int(sbytes * rng.uniform(0.85, 1.15)),
                "bytes_received": int(dbytes * rng.uniform(0.85, 1.15)),
                "duration_seconds": duration,
            },
        }
        events.append(SimEvent(raw, label))
    return events


def build(key: str, rng: random.Random, now: datetime) -> list[SimEvent]:
    data = _profiles()
    category = next(c for c in data if _key(c) == key)
    start = now.replace(second=0, microsecond=0) - timedelta(minutes=1)  # one whole past minute
    events = _window(rng, rng.choice(data[category]), start, key)
    normal = data.get("Normal", [])
    for window in rng.sample(normal, k=min(2, len(normal))):
        events += _window(rng, window, start, BENIGN_LABEL)
    return sorted(events, key=lambda event: event.raw["timestamp"])


def burst(queue, default: int) -> int:
    """Send dataset patterns in large batches; keep the hand-written attacks at their slow pace."""
    if queue and (queue[0].raw.get("details") or {}).get("dataset"):
        return 200
    return default