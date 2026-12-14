from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.defaults import DEFAULT_RULES
from app.models.audit_log import AuditOutcome
from app.models.detection_rule import DetectionRule
from app.models.enums import AlertSeverity
from app.models.user import User
from app.services.audit import RULE_UPDATE, record_event


def seed_default_rules(db: Session) -> int:
    """Insert any default rule that is missing. Existing (possibly edited) rules are untouched."""
    existing = set(db.scalars(select(DetectionRule.rule_key)))
    created = 0
    for definition in DEFAULT_RULES:
        if definition["rule_key"] in existing:
            continue
        db.add(DetectionRule(**definition))
        created += 1
    if created:
        db.commit()
    return created


def list_rules(db: Session) -> list[DetectionRule]:
    return list(db.scalars(select(DetectionRule).order_by(DetectionRule.id)))


def get_rule(db: Session, rule_id: int) -> DetectionRule | None:
    return db.get(DetectionRule, rule_id)


def update_rule(
    db: Session,
    rule: DetectionRule,
    *,
    actor: User,
    ip_address: str | None,
    enabled: bool | None = None,
    threshold: int | None = None,
    window_seconds: int | None = None,
    severity: AlertSeverity | None = None,
    parameters: dict[str, Any] | None = None,
) -> DetectionRule:
    """Change a rule's settings and record what changed in the audit log."""
    changes: dict[str, Any] = {}

    def apply(name: str, new_value: Any) -> None:
        if new_value is None:
            return
        old_value = getattr(rule, name)
        if old_value != new_value:
            changes[name] = {"from": _plain(old_value), "to": _plain(new_value)}
            setattr(rule, name, new_value)

    apply("enabled", enabled)
    apply("threshold", threshold)
    apply("window_seconds", window_seconds)
    apply("severity", severity)
    if parameters is not None:
        apply("parameters", {**rule.parameters, **parameters})

    if changes:
        db.commit()
        record_event(
            db,
            action=RULE_UPDATE,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            target_type="detection_rule",
            target_id=str(rule.id),
            ip_address=ip_address,
            details={"rule_key": rule.rule_key, "changes": changes},
        )
    return rule


def _plain(value: Any) -> Any:
    """Make enum values JSON-friendly for the audit log."""
    return value.value if hasattr(value, "value") else value