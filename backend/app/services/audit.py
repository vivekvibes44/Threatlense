from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog, AuditOutcome
from app.models.user import User

# Action names, grouped as "area.verb".
AUTH_LOGIN = "auth.login"
AUTH_LOGOUT = "auth.logout"
USER_CREATE = "user.create"
AUTHZ_DENIED = "authz.denied"
ALERT_STATUS_CHANGE = "alert.status_change"
ALERT_CONFIRM = "alert.confirm"
RULE_UPDATE = "detection_rule.update"
SIMULATION_START = "simulation.start"
SIMULATION_STOP = "simulation.stop"
EVENTS_INGEST = "events.ingest"
MODEL_TRAIN = "ml_model.train"
MODEL_ACTIVATE = "ml_model.activate"
INCIDENT_UPDATE = "incident.update"
INVESTIGATION_OPEN = "investigation.open"
INVESTIGATION_UPDATE = "investigation.update"
INVESTIGATION_NOTE = "investigation.note"
INVESTIGATION_EVIDENCE = "investigation.evidence"
RESPONSE_PROPOSE = "response.propose"
RESPONSE_APPROVE = "response.approve"
RESPONSE_REJECT = "response.reject"
RESPONSE_EXECUTE = "response.execute"
ASSISTANT_QUERY = "assistant.query"


def record_event(
    db: Session,
    *,
    action: str,
    outcome: AuditOutcome,
    actor: User | None = None,
    actor_username: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one entry. Never pass passwords, tokens or other secrets in details."""
    entry = AuditLog(
        action=action,
        outcome=outcome,
        actor_user_id=actor.id if actor else None,
        actor_username=actor.username if actor else actor_username,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=details,
    )
    db.add(entry)
    db.commit()
    return entry


def list_audit_entries(
    db: Session,
    *,
    action: str | None,
    outcome: AuditOutcome | None,
    actor_username: str | None,
    since: datetime | None,
    until: datetime | None,
    limit: int,
    offset: int,
) -> tuple[list[AuditLog], int]:
    """Return one page of entries (newest first) and the total number matching."""
    conditions = []
    if action is not None:
        conditions.append(AuditLog.action == action)
    if outcome is not None:
        conditions.append(AuditLog.outcome == outcome)
    if actor_username is not None:
        conditions.append(AuditLog.actor_username == actor_username)
    if since is not None:
        conditions.append(AuditLog.occurred_at >= since)
    if until is not None:
        conditions.append(AuditLog.occurred_at <= until)

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conditions)) or 0
    statement = (
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(statement)), total