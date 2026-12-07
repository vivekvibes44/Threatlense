from pwdlib import PasswordHash

# "recommended" selects Argon2id with safe default parameters.
_password_hasher = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Return an Argon2 hash (including salt and parameters) for storage."""
    return _password_hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Check a password against a stored hash."""
    return _password_hasher.verify(password, hashed_password)