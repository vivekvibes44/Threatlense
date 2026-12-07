from functools import lru_cache

from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models.user import User
from app.services.users import get_user_by_username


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