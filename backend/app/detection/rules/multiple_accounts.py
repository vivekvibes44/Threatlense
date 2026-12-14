from collections import defaultdict
from collections.abc import Sequence

from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import (
    DetectionRuleBase,
    events_in_window,
    scaled_severity,
    strength,
    window_bounds,
)
from app.models.alert import AlertSource
from app.models.detection_rule import DetectionRule
from app.models.security_event import EventType, SecurityEvent


class MultipleAccountsRule(DetectionRuleBase):
    """One source failing against many different accounts (password spraying)."""

    rule_key = "multiple_account_targeting"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in new_events:
            if event.source_ip is not None:
                groups[event.source_ip].append(event)

        results: list[DetectionResult] = []
        for source_ip, group in groups.items():
            start, end = window_bounds(group, rule.window_seconds)
            failures = events_in_window(
                db,
                SecurityEvent.source_ip == source_ip,
                event_types=[EventType.LOGIN_FAILURE],
                start=start,
                end=end,
            )
            usernames = sorted({event.username for event in failures if event.username})
            if len(usernames) < rule.threshold:
                continue

            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Multiple accounts targeted from {source_ip}",
                    description=(
                        f"{source_ip} failed to log in to {len(usernames)} different accounts "
                        f"within {rule.window_seconds} seconds (threshold {rule.threshold}). "
                        "This pattern is typical of password spraying."
                    ),
                    severity=scaled_severity(rule.severity, len(usernames), rule.threshold),
                    dedup_key=f"{self.rule_key}:{source_ip}",
                    first_event_at=failures[0].timestamp,
                    last_event_at=failures[-1].timestamp,
                    event_ids=[event.id for event in failures],
                    score=strength(len(usernames), rule.threshold),
                    source_ip=source_ip,
                    destination_ip=failures[-1].destination_ip,
                    asset_id=failures[-1].asset_id,
                    details={
                        "distinct_accounts": len(usernames),
                        "accounts": usernames[:10],
                        "failed_attempts": len(failures),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results