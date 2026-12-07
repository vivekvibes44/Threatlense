from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from app.api.dependencies import DbSession, require_admin
from app.models.user import User
from app.schemas.user import UserCreate, UserRead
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
def create_user_account(payload: UserCreate, db: DbSession) -> User:
    try:
        return create_user(
            db, username=payload.username, password=payload.password, role=payload.role
        )
    except UserValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    except UserAlreadyExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))