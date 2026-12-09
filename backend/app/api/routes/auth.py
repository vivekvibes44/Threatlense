from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status

from app.api.dependencies import (
    CurrentUser,
    DbSession,
    OptionalUser,
    get_client_ip,
)
from app.core.config import get_settings
from app.core.security import create_access_token
from app.models.audit_log import AuditOutcome
from app.models.user import User
from app.schemas.auth import LoginRequest
from app.schemas.user import UserRead
from app.services.audit import AUTH_LOGOUT, record_event
from app.services.auth import InvalidCredentialsError, LoginThrottledError, login_user

router = APIRouter(prefix="/auth", tags=["auth"])

# The cookie is only sent to API URLs.
COOKIE_PATH = "/api"


@router.post("/login", response_model=UserRead)
def login(payload: LoginRequest, request: Request, response: Response, db: DbSession) -> User:
    """Check credentials and start a session by setting the cookie."""
    settings = get_settings()
    try:
        user = login_user(
            db,
            username=payload.username,
            password=payload.password,
            ip_address=get_client_ip(request),
        )
    except LoginThrottledError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from None
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        ) from None

    token = create_access_token(
        user_id=user.id,
        secret_key=settings.jwt_secret_key.get_secret_value(),
        expires_in=timedelta(minutes=settings.access_token_expire_minutes),
    )
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=token,
        max_age=settings.access_token_expire_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path=COOKIE_PATH,
    )
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: DbSession, user: OptionalUser) -> None:
    """End the session by removing the cookie."""
    settings = get_settings()
    if user is not None:
        record_event(
            db,
            action=AUTH_LOGOUT,
            outcome=AuditOutcome.SUCCESS,
            actor=user,
            ip_address=get_client_ip(request),
        )
    response.delete_cookie(
        key=settings.auth_cookie_name,
        path=COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )


@router.get("/me", response_model=UserRead)
def read_current_user(user: CurrentUser) -> User:
    """Return the logged-in user (the frontend uses this to check its session)."""
    return user