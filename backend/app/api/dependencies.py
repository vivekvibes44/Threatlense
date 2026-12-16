from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.database import get_db
from app.models.audit_log import AuditOutcome
from app.models.user import User, UserRole
from app.services.audit import AUTHZ_DENIED, record_event

DbSession = Annotated[Session, Depends(get_db)]


def get_client_ip(request: Request) -> str | None:
    """Address of the direct peer. Behind a reverse proxy this is the proxy's address."""
    return request.client.host if request.client else None


def _not_authenticated() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")


def _user_from_session(request: Request, db: Session) -> User | None:
    """The active user the session cookie belongs to, or None."""
    settings = get_settings()
    token = request.cookies.get(settings.auth_cookie_name)
    if token is None:
        return None

    try:
        user_id = decode_access_token(token, settings.jwt_secret_key.get_secret_value())
    except jwt.InvalidTokenError:
        return None

    # Load the user on every request: role and active status come from the
    # database, never from the token, so changes take effect immediately.
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        return None
    return user


def get_optional_user(request: Request, db: DbSession) -> User | None:
    return _user_from_session(request, db)


def get_current_user(request: Request, db: DbSession) -> User:
    """Identify the caller from the session cookie, or raise 401."""
    user = _user_from_session(request, db)
    if user is None:
        raise _not_authenticated()
    return user


OptionalUser = Annotated[User | None, Depends(get_optional_user)]
CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Build a dependency that only lets the given roles through, else 403."""

    def dependency(request: Request, db: DbSession, user: CurrentUser) -> User:
        if user.role not in allowed_roles:
            record_event(
                db,
                action=AUTHZ_DENIED,
                outcome=AuditOutcome.DENIED,
                actor=user,
                ip_address=get_client_ip(request),
                details={"method": request.method, "path": request.url.path},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return user

    return dependency


require_admin = require_roles(UserRole.ADMINISTRATOR)

class PageParams:
    """Standard ?limit=&offset= parameters for every list endpoint."""

    def __init__(
        self, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)
    ) -> None:
        self.limit = limit
        self.offset = offset


Pagination = Annotated[PageParams, Depends()]