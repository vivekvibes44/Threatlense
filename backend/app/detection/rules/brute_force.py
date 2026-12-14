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


class BruteForceRule(DetectionRuleBase):
    """Many failed logins from one source against the same account."""

    rule_key = "brute_force_login"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        groups: dict[tuple[str, str | None], list[SecurityEvent]] = defaultdict(list)
        for event in new_events:
            if event.source_ip is not None:
                groups[(event.source_ip, event.username)].append(event)

        results: list[DetectionResult] = []
        for (source_ip, username), group in groups.items():
            start, end = window_bounds(group, rule.window_seconds)
            failures = events_in_window(
                db,
                SecurityEvent.source_ip == source_ip,
                same_or_null(SecurityEvent.username, username),
                event_types=[EventType.LOGIN_FAILURE],
                start=start,
                end=end,
            )
            if len(failures) < rule.threshold:
                continue

            account = username or "unknown"
            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Brute-force login attempts from {source_ip}",
                    description=(
                        f"{len(failures)} failed logins from {source_ip} against account "
                        f"'{account}' within {rule.window_seconds} seconds "
                        f"(threshold {rule.threshold})."
                    ),
                    severity=scaled_severity(rule.severity, len(failures), rule.threshold),
                    dedup_key=f"{self.rule_key}:{source_ip}:{username or '-'}",
                    first_event_at=failures[0].timestamp,
                    last_event_at=failures[-1].timestamp,
                    event_ids=[event.id for event in failures],
                    score=strength(len(failures), rule.threshold),
                    source_ip=source_ip,
                    destination_ip=failures[-1].destination_ip,
                    username=username,
                    asset_id=failures[-1].asset_id,
                    details={
                        "failed_attempts": len(failures),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results