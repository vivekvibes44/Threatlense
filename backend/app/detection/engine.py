import logging
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.results import DetectionResult
from app.detection.rules.base import DetectionRuleBase
from app.detection.rules.brute_force import BruteForceRule
from app.detection.rules.data_transfer import DataTransferRule
from app.detection.rules.multiple_accounts import MultipleAccountsRule
from app.detection.rules.port_scan import PortScanRule
from app.detection.rules.privilege_escalation import PrivilegeEscalationRule
from app.detection.rules.suspicious_login import SuspiciousLoginRule
from app.detection.rules.threat_intel_match import ThreatIntelMatchRule
from app.models.detection_rule import DetectionRule
from app.models.security_event import SecurityEvent

logger = logging.getLogger(__name__)

RULE_IMPLEMENTATIONS: dict[str, DetectionRuleBase] = {
    rule.rule_key: rule
    for rule in (
        BruteForceRule(),
        MultipleAccountsRule(),
        PortScanRule(),
        SuspiciousLoginRule(),
        PrivilegeEscalationRule(),
        DataTransferRule(),
        ThreatIntelMatchRule(),
    )
}


def run_rules(
    db: Session, new_events: Sequence[SecurityEvent]
) -> list[tuple[DetectionRule, DetectionResult]]:
    """Evaluate every enabled rule against newly stored events.

    Returns (rule, finding) pairs. One failing rule is logged and skipped; it
    never stops the others.
    """
    if not new_events:
        return []

    rules = db.scalars(
        select(DetectionRule).where(DetectionRule.enabled.is_(True)).order_by(DetectionRule.id)
    ).all()

    findings: list[tuple[DetectionRule, DetectionResult]] = []
    for rule in rules:
        implementation = RULE_IMPLEMENTATIONS.get(rule.rule_key)
        if implementation is None:
            logger.warning("No implementation for rule %s", rule.rule_key)
            continue

        wanted = set(rule.event_types)
        relevant = [event for event in new_events if event.event_type.value in wanted]
        if not relevant:
            continue

        try:
            for result in implementation.evaluate(db, rule, relevant):
                findings.append((rule, result))
        except Exception:  # noqa: BLE001 - isolate rule failures
            logger.exception("Detection rule %s failed", rule.rule_key)
            db.rollback()
    return findings