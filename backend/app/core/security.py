from datetime import timedelta

import jwt
from pwdlib import PasswordHash

from app.db.types import utc_now

# Fixed on purpose: decoding always names the allowed algorithm, so a token
# claiming a different one (or "none") is rejected.
JWT_ALGORITHM = "HS256"

# "recommended" selects Argon2id with safe default parameters.
_password_hasher = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Return an Argon2 hash (including salt and parameters) for storage."""
    return _password_hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Check a password against a stored hash."""
    return _password_hasher.verify(password, hashed_password)


def create_access_token(*, user_id: int, secret_key: str, expires_in: timedelta) -> str:
    """Create a signed token that identifies a user until it expires."""
    issued_at = utc_now()
    payload = {"sub": str(user_id), "iat": issued_at, "exp": issued_at + expires_in}
    return jwt.encode(payload, secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str, secret_key: str) -> int:
    """Return the user id in a valid token, or raise jwt.InvalidTokenError."""
    payload = jwt.decode(
        token,
        secret_key,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["exp", "iat", "sub"]},
    )
    try:
        return int(payload["sub"])
    except ValueError as exc:
        raise jwt.InvalidTokenError("Token subject is not a user id") from exc