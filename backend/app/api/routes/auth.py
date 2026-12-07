from datetime import timedelta

from fastapi import APIRouter, HTTPException, Response, status

from app.api.dependencies import CurrentUser, DbSession
from app.core.config import get_settings
from app.core.security import create_access_token
from app.models.user import User
from app.schemas.auth import LoginRequest
from app.schemas.user import UserRead
from app.services.auth import authenticate_user

router = APIRouter(prefix="/auth", tags=["auth"])

# The cookie is only sent to API URLs.
COOKIE_PATH = "/api"


@router.post("/login", response_model=UserRead)
def login(payload: LoginRequest, response: Response, db: DbSession) -> User:
    """Check credentials and start a session by setting the cookie."""
    settings = get_settings()
    user = authenticate_user(db, payload.username, payload.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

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
def logout(response: Response) -> None:
    """End the session by removing the cookie."""
    settings = get_settings()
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