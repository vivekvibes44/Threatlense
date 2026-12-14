from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import DetectionRuleBase, strength
from app.models.alert import AlertSource
from app.models.detection_rule import DetectionRule
from app.models.security_event import EventType, SecurityEvent


class SuspiciousLoginRule(DetectionRuleBase):
    """A successful login from a never-before-seen address, outside business hours.

    Here `threshold` is the number of earlier logins needed to establish a
    baseline for the user, and `window_seconds` is how far back history goes.
    """

    rule_key = "suspicious_login"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        start_hour = int(rule.parameters.get("business_hours_start", 6))
        end_hour = int(rule.parameters.get("business_hours_end", 20))
        lookback = timedelta(seconds=rule.window_seconds)

        results: list[DetectionResult] = []
        for event in new_events:
            if event.username is None or event.source_ip is None:
                continue
            hour = event.timestamp.hour  # timestamps are UTC
            if start_hour <= hour < end_hour:
                continue  # inside business hours

            previous_sources = list(
                db.scalars(
                    select(SecurityEvent.source_ip).where(
                        SecurityEvent.event_type == EventType.LOGIN_SUCCESS,
                        SecurityEvent.username == event.username,
                        SecurityEvent.id != event.id,
                        SecurityEvent.timestamp >= event.timestamp - lookback,
                        SecurityEvent.timestamp <= event.timestamp,
                    )
                )
            )
            known_sources = {ip for ip in previous_sources if ip}
            if len(previous_sources) < rule.threshold or event.source_ip in known_sources:
                continue

            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Suspicious login for '{event.username}' from a new address",
                    description=(
                        f"'{event.username}' logged in from {event.source_ip} at {hour:02d}:00 UTC, "
                        f"outside business hours ({start_hour:02d}:00 to {end_hour:02d}:00 UTC), "
                        f"from an address not seen in the previous {len(previous_sources)} logins."
                    ),
                    severity=rule.severity,
                    dedup_key=f"{self.rule_key}:{event.username}:{event.source_ip}",
                    first_event_at=event.timestamp,
                    last_event_at=event.timestamp,
                    event_ids=[event.id],
                    score=strength(len(previous_sources), rule.threshold),
                    source_ip=event.source_ip,
                    destination_ip=event.destination_ip,
                    username=event.username,
                    asset_id=event.asset_id,
                    details={
                        "hour_utc": hour,
                        "business_hours_utc": f"{start_hour:02d}:00-{end_hour:02d}:00",
                        "baseline_logins": len(previous_sources),
                        "previously_seen_sources": sorted(known_sources)[:10],
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results