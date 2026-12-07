from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.database import get_db
from app.models.user import User, UserRole

DbSession = Annotated[Session, Depends(get_db)]


def _not_authenticated() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")


def get_current_user(request: Request, db: DbSession) -> User:
    """Identify the caller from the session cookie, or raise 401."""
    settings = get_settings()
    token = request.cookies.get(settings.auth_cookie_name)
    if token is None:
        raise _not_authenticated()

    try:
        user_id = decode_access_token(token, settings.jwt_secret_key.get_secret_value())
    except jwt.InvalidTokenError:
        raise _not_authenticated() from None

    # Load the user on every request: role and active status come from the
    # database, never from the token, so changes take effect immediately.
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _not_authenticated()
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Build a dependency that only lets the given roles through, else 403."""

    def dependency(user: CurrentUser) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return user

    return dependency


require_admin = require_roles(UserRole.ADMINISTRATOR)