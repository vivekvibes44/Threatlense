import re

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.user import User, UserRole

USERNAME_PATTERN = re.compile(r"^[a-z0-9._-]{3,50}$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


class UserValidationError(ValueError):
    """The username or password does not meet the rules."""


class UserAlreadyExistsError(Exception):
    """A user with this username already exists."""


def normalize_username(username: str) -> str:
    return username.strip().lower()


def get_user_by_username(db: Session, username: str) -> User | None:
    statement = select(User).where(User.username == normalize_username(username))
    return db.execute(statement).scalar_one_or_none()


def create_user(
    db: Session, *, username: str, password: str, role: UserRole
) -> User:
    """Validate input, hash the password and store a new user."""
    username = normalize_username(username)
    if not USERNAME_PATTERN.fullmatch(username):
        raise UserValidationError(
            "Username must be 3-50 characters: letters, digits, '.', '_' or '-'."
        )
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise UserValidationError(
            f"Password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters long."
        )

    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise UserAlreadyExistsError(f"User '{username}' already exists.") from exc
    return user