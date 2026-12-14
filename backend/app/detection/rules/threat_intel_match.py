from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import DetectionRuleBase
from app.models.alert import AlertSource
from app.models.detection_rule import DetectionRule
from app.models.enums import AlertSeverity
from app.models.security_event import SecurityEvent
from app.models.threat_indicator import IndicatorType, Reputation, ThreatIndicator


class ThreatIntelMatchRule(DetectionRuleBase):
    """Traffic involving an address on the local indicator list.

    The seeded indicators are demonstration data, and the alert says so.
    """

    rule_key = "threat_intel_match"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        addresses = {
            ip for event in new_events for ip in (event.source_ip, event.destination_ip) if ip
        }
        if not addresses:
            return []

        indicators = db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == IndicatorType.IP,
                ThreatIndicator.value.in_(addresses),
            )
        )

        results: list[DetectionResult] = []
        for indicator in indicators:
            related = [
                event
                for event in new_events
                if indicator.value in (event.source_ip, event.destination_ip)
            ]
            if not related:
                continue

            severity = (
                rule.severity if indicator.reputation == Reputation.MALICIOUS else AlertSeverity.MEDIUM
            )
            note = " (demonstration indicator)" if indicator.is_demo else ""
            first = related[0]
            results.append(
                DetectionResult(
                    source_type=AlertSource.THREAT_INTEL,
                    rule_key=self.rule_key,
                    title=f"Traffic involving known {indicator.reputation.value} address {indicator.value}",
                    description=(
                        f"{indicator.value} is listed as {indicator.reputation.value} "
                        f"({indicator.threat_category}, confidence {indicator.confidence}) by "
                        f"{indicator.source}{note}. {len(related)} new event(s) involve it."
                    ),
                    severity=severity,
                    dedup_key=f"{self.rule_key}:{indicator.value}",
                    first_event_at=related[0].timestamp,
                    last_event_at=related[-1].timestamp,
                    event_ids=[event.id for event in related],
                    score=indicator.confidence / 100,
                    source_ip=first.source_ip,
                    destination_ip=first.destination_ip,
                    username=first.username,
                    asset_id=first.asset_id,
                    details={
                        "indicator": indicator.value,
                        "threat_category": indicator.threat_category,
                        "reputation": indicator.reputation.value,
                        "confidence": indicator.confidence,
                        "source": indicator.source,
                        "demo_data": indicator.is_demo,
                    },
                    mitre_techniques=[],  # no technique is claimed for a bare indicator match
                )
            )
        return results