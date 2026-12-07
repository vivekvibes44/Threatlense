from datetime import timedelta

import jwt
import pytest

from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

SECRET = "unit-test-secret-key-with-at-least-32-chars"


def test_hash_is_argon2_and_not_the_plain_password():
    hashed = hash_password("correct horse battery")

    assert hashed != "correct horse battery"
    assert hashed.startswith("$argon2")


def test_correct_password_verifies_and_wrong_password_fails():
    hashed = hash_password("correct horse battery")

    assert verify_password("correct horse battery", hashed)
    assert not verify_password("wrong password!!", hashed)


def test_same_password_produces_different_hashes():
    assert hash_password("same-password-1") != hash_password("same-password-1")


def test_access_token_round_trip():
    token = create_access_token(user_id=42, secret_key=SECRET, expires_in=timedelta(hours=1))

    assert decode_access_token(token, SECRET) == 42


def test_expired_token_is_rejected():
    token = create_access_token(user_id=1, secret_key=SECRET, expires_in=timedelta(seconds=-5))

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token, SECRET)


def test_token_signed_with_another_secret_is_rejected():
    token = create_access_token(
        user_id=1, secret_key="a-completely-different-secret-key-value-1", expires_in=timedelta(hours=1)
    )

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(token, SECRET)


def test_unsigned_token_claiming_alg_none_is_rejected():
    unsigned = jwt.encode({"sub": "1"}, key=None, algorithm="none")

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(unsigned, SECRET)