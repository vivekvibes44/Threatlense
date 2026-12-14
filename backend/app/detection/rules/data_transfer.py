from collections import defaultdict
from collections.abc import Sequence

from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import (
    DetectionRuleBase,
    events_in_window,
    is_private_ip,
    scaled_severity,
    strength,
    window_bounds,
)
from app.models.alert import AlertSource
from app.models.detection_rule import DetectionRule
from app.models.security_event import EventType, SecurityEvent

BYTES_PER_MB = 1_000_000


def _bytes_sent(event: SecurityEvent) -> float:
    details = event.normalized_details or {}
    value = details.get("bytes_sent", details.get("bytes_out"))
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return 0.0
    return float(value)


def _group_key(event: SecurityEvent) -> tuple[str, str] | None:
    if event.source_ip is not None:
        return ("source_ip", event.source_ip)
    if event.asset_id is not None:
        return ("asset_id", event.asset_id)
    return None


class DataTransferRule(DetectionRuleBase):
    """Large amounts of data sent out, which may mean data exfiltration.

    `threshold` is a number of megabytes within the window.
    """

    rule_key = "unusual_data_transfer"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        external_only = bool(rule.parameters.get("external_only", True))

        groups: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
        for event in new_events:
            key = _group_key(event)
            if key is not None:
                groups[key].append(event)

        results: list[DetectionResult] = []
        for (kind, value), group in groups.items():
            start, end = window_bounds(group, rule.window_seconds)
            transfers = [
                event
                for event in events_in_window(
                    db,
                    getattr(SecurityEvent, kind) == value,
                    event_types=[EventType.DATA_TRANSFER],
                    start=start,
                    end=end,
                )
                if not external_only
                or (event.destination_ip is not None and not is_private_ip(event.destination_ip))
            ]
            total_mb = sum(_bytes_sent(event) for event in transfers) / BYTES_PER_MB
            if not transfers or total_mb < rule.threshold:
                continue

            destinations = sorted({e.destination_ip for e in transfers if e.destination_ip})
            last = transfers[-1]
            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Unusual outbound data transfer from {value}",
                    description=(
                        f"{value} sent {total_mb:.0f} MB in {len(transfers)} transfers within "
                        f"{rule.window_seconds} seconds (threshold {rule.threshold} MB)."
                    ),
                    severity=scaled_severity(rule.severity, total_mb, rule.threshold),
                    dedup_key=f"{self.rule_key}:{value}",
                    first_event_at=transfers[0].timestamp,
                    last_event_at=last.timestamp,
                    event_ids=[event.id for event in transfers],
                    score=strength(total_mb, rule.threshold),
                    source_ip=last.source_ip,
                    destination_ip=last.destination_ip,
                    username=last.username,
                    asset_id=last.asset_id,
                    details={
                        "total_megabytes": round(total_mb, 1),
                        "transfers": len(transfers),
                        "destinations": destinations[:5],
                        "threshold_megabytes": rule.threshold,
                        "window_seconds": rule.window_seconds,
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results