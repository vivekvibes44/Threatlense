from collections import defaultdict
from collections.abc import Sequence

from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import (
    DetectionRuleBase,
    events_in_window,
    same_or_null,
    scaled_severity,
    strength,
    window_bounds,
)
from app.models.alert import AlertSource
from app.models.detection_rule import DetectionRule
from app.models.security_event import EventType, SecurityEvent


class PortScanRule(DetectionRuleBase):
    """One source touching many distinct ports on the same target."""

    rule_key = "port_scanning"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        groups: dict[tuple[str, str | None], list[SecurityEvent]] = defaultdict(list)
        for event in new_events:
            if event.source_ip is not None:
                groups[(event.source_ip, event.destination_ip)].append(event)

        results: list[DetectionResult] = []
        for (source_ip, destination_ip), group in groups.items():
            start, end = window_bounds(group, rule.window_seconds)
            connections = events_in_window(
                db,
                SecurityEvent.source_ip == source_ip,
                same_or_null(SecurityEvent.destination_ip, destination_ip),
                event_types=[EventType.NETWORK_CONNECTION],
                start=start,
                end=end,
            )
            ports = sorted(
                {event.destination_port for event in connections if event.destination_port is not None}
            )
            if len(ports) < rule.threshold:
                continue

            target = destination_ip or "multiple hosts"
            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Port scan from {source_ip} against {target}",
                    description=(
                        f"{source_ip} connected to {len(ports)} distinct ports on {target} "
                        f"within {rule.window_seconds} seconds (threshold {rule.threshold})."
                    ),
                    severity=scaled_severity(rule.severity, len(ports), rule.threshold),
                    dedup_key=f"{self.rule_key}:{source_ip}:{destination_ip or '*'}",
                    first_event_at=connections[0].timestamp,
                    last_event_at=connections[-1].timestamp,
                    event_ids=[event.id for event in connections],
                    score=strength(len(ports), rule.threshold),
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    asset_id=connections[-1].asset_id,
                    details={
                        "distinct_ports": len(ports),
                        "sample_ports": ports[:15],
                        "connections": len(connections),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results