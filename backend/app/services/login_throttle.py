import math
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.types import utc_now
from app.models.audit_log import AuditLog, AuditOutcome
from app.services.audit import AUTH_LOGIN


@dataclass(frozen=True)
class ThrottleDecision:
    blocked: bool
    retry_after_seconds: int = 0


def _same_ip(ip_address: str | None):
    if ip_address is None:
        return AuditLog.ip_address.is_(None)
    return AuditLog.ip_address == ip_address


def _failure_times(db: Session, *conditions) -> list[datetime]:
    statement = (
        select(AuditLog.occurred_at)
        .where(
            AuditLog.action == AUTH_LOGIN,
            AuditLog.outcome == AuditOutcome.FAILURE,
            *conditions,
        )
        .order_by(AuditLog.occurred_at)
    )
    return list(db.scalars(statement))


def check_login_allowed(
    db: Session,
    *,
    username: str,
    ip_address: str | None,
    max_failures: int,
    max_failures_per_ip: int,
    window: timedelta,
    now: datetime | None = None,
) -> ThrottleDecision:
    """Decide whether a login attempt may proceed, using recent failures in the audit log."""
    now = now or utc_now()
    window_start = now - window

    # A successful login for this username clears its earlier failures.
    last_success = db.scalar(
        select(func.max(AuditLog.occurred_at)).where(
            AuditLog.action == AUTH_LOGIN,
            AuditLog.outcome == AuditOutcome.SUCCESS,
            AuditLog.actor_username == username,
            AuditLog.occurred_at >= window_start,
        )
    )
    counted_since = max(window_start, last_success) if last_success else window_start

    pair_failures = _failure_times(
        db,
        AuditLog.actor_username == username,
        _same_ip(ip_address),
        AuditLog.occurred_at > counted_since,
    )
    ip_failures = _failure_times(
        db, _same_ip(ip_address), AuditLog.occurred_at >= window_start
    )

    waits: list[timedelta] = []
    if len(pair_failures) >= max_failures:
        waits.append(pair_failures[0] + window - now)
    if len(ip_failures) >= max_failures_per_ip:
        waits.append(ip_failures[0] + window - now)

    if not waits:
        return ThrottleDecision(blocked=False)
    return ThrottleDecision(
        blocked=True, retry_after_seconds=max(1, math.ceil(max(waits).total_seconds()))
    )