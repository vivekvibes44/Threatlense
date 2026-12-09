from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from app.api.dependencies import DbSession, get_client_ip, require_admin
from app.models.audit_log import AuditOutcome
from app.models.user import User
from app.schemas.user import UserCreate, UserRead
from app.services.audit import USER_CREATE, record_event
from app.services.users import (
    UserAlreadyExistsError,
    UserValidationError,
    create_user,
)

# Every endpoint in this router requires an administrator.
router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(require_admin)])


@router.get("", response_model=list[UserRead])
def list_users(db: DbSession) -> list[User]:
    return list(db.scalars(select(User).order_by(User.id)))


@router.post("", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user_account(
    payload: UserCreate,
    request: Request,
    db: DbSession,
    admin: Annotated[User, Depends(require_admin)],
) -> User:
    try:
        user = create_user(
            db, username=payload.username, password=payload.password, role=payload.role
        )
    except UserValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    except UserAlreadyExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    record_event(
        db,
        action=USER_CREATE,
        outcome=AuditOutcome.SUCCESS,
        actor=admin,
        target_type="user",
        target_id=str(user.id),
        ip_address=get_client_ip(request),
        details={"username": user.username, "role": user.role.value},
    )
    return user