from datetime import timedelta
from functools import lru_cache

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.models.audit_log import AuditOutcome
from app.models.user import User
from app.services.audit import AUTH_LOGIN, record_event
from app.services.login_throttle import check_login_allowed
from app.services.users import USERNAME_PATTERN, get_user_by_username, normalize_username

# Stored instead of anything that does not look like a username, so a password
# typed into the username box never lands in the audit log.
INVALID_USERNAME_PLACEHOLDER = "(invalid)"


class InvalidCredentialsError(Exception):
    """Unknown user, wrong password or disabled account (deliberately not distinguished)."""


class LoginThrottledError(Exception):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("Too many failed login attempts")
        self.retry_after_seconds = retry_after_seconds


@lru_cache
def _decoy_hash() -> str:
    """A valid hash used so unknown usernames cost the same time as real ones."""
    return hash_password("decoy-password-that-never-matches")


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    """Return the user if the credentials are valid and the account is active."""
    user = get_user_by_username(db, username)
    if user is None:
        verify_password(password, _decoy_hash())
        return None

    password_ok = verify_password(password, user.password_hash)
    if not password_ok or not user.is_active:
        return None
    return user


def login_user(
    db: Session, *, username: str, password: str, ip_address: str | None
) -> User:
    """Throttle, authenticate and audit one login attempt."""
    settings = get_settings()
    normalized = normalize_username(username)
    audited_username = (
        normalized if USERNAME_PATTERN.fullmatch(normalized) else INVALID_USERNAME_PLACEHOLDER
    )

    decision = check_login_allowed(
        db,
        username=audited_username,
        ip_address=ip_address,
        max_failures=settings.login_max_failures,
        max_failures_per_ip=settings.login_max_failures_per_ip,
        window=timedelta(minutes=settings.login_failure_window_minutes),
    )
    if decision.blocked:
        record_event(
            db,
            action=AUTH_LOGIN,
            outcome=AuditOutcome.BLOCKED,
            actor_username=audited_username,
            ip_address=ip_address,
        )
        raise LoginThrottledError(decision.retry_after_seconds)

    user = authenticate_user(db, username, password)
    if user is None:
        record_event(
            db,
            action=AUTH_LOGIN,
            outcome=AuditOutcome.FAILURE,
            actor_username=audited_username,
            ip_address=ip_address,
        )
        raise InvalidCredentialsError

    record_event(
        db, action=AUTH_LOGIN, outcome=AuditOutcome.SUCCESS, actor=user, ip_address=ip_address
    )
    return user