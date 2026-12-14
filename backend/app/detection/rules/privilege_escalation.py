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
from app.models.security_event import EventStatus, EventType, SecurityEvent

DEFAULT_ELEVATED = ("admin", "administrator", "root", "domain_admin", "sudo")


def _details(event: SecurityEvent) -> dict:
    return event.normalized_details or {}


def _granted(event: SecurityEvent) -> str | None:
    value = _details(event).get("new_privilege")
    return value.lower() if isinstance(value, str) else None


class PrivilegeEscalationRule(DetectionRuleBase):
    """An account being granted administrator-level privileges."""

    rule_key = "privilege_escalation"

    def evaluate(
        self, db: Session, rule: DetectionRule, new_events: Sequence[SecurityEvent]
    ) -> list[DetectionResult]:
        elevated = {
            str(value).lower()
            for value in rule.parameters.get("elevated_privileges", DEFAULT_ELEVATED)
        }

        groups: dict[tuple[str | None, str | None], list[SecurityEvent]] = defaultdict(list)
        for event in new_events:
            if event.status == EventStatus.SUCCESS and _granted(event) in elevated:
                groups[(event.asset_id, event.username)].append(event)

        results: list[DetectionResult] = []
        for (asset_id, username), group in groups.items():
            start, end = window_bounds(group, rule.window_seconds)
            grants = [
                event
                for event in events_in_window(
                    db,
                    same_or_null(SecurityEvent.asset_id, asset_id),
                    same_or_null(SecurityEvent.username, username),
                    event_types=[EventType.PRIVILEGE_CHANGE],
                    start=start,
                    end=end,
                )
                if event.status == EventStatus.SUCCESS and _granted(event) in elevated
            ]
            if len(grants) < rule.threshold:
                continue

            privileges = sorted(
                {
                    privilege
                    for event in grants
                    if (privilege := _granted(event)) is not None
                }
            )
            actors = sorted(
                {str(_details(e)["changed_by"]) for e in grants if _details(e).get("changed_by")}
            )
            account = username or "unknown account"
            where = asset_id or "unknown asset"
            results.append(
                DetectionResult(
                    source_type=AlertSource.RULE,
                    rule_key=self.rule_key,
                    title=f"Privilege escalation for '{account}' on {where}",
                    description=(
                        f"'{account}' was granted elevated privileges ({', '.join(privileges)}) "
                        f"on {where}. Verify that this change was authorized."
                    ),
                    severity=scaled_severity(rule.severity, len(grants), rule.threshold),
                    dedup_key=f"{self.rule_key}:{asset_id or '-'}:{username or '-'}",
                    first_event_at=grants[0].timestamp,
                    last_event_at=grants[-1].timestamp,
                    event_ids=[event.id for event in grants],
                    score=strength(len(grants), rule.threshold),
                    source_ip=grants[-1].source_ip,
                    destination_ip=grants[-1].destination_ip,
                    username=username,
                    asset_id=asset_id,
                    details={
                        "granted_privileges": privileges,
                        "changed_by": actors,
                        "changes": len(grants),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                    },
                    mitre_techniques=list(rule.mitre_techniques),
                )
            )
        return results