from app.core.security import hash_password, verify_password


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