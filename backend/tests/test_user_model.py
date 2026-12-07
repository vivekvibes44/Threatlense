import pytest
from sqlalchemy.exc import IntegrityError

from app.models.user import User, UserRole


def test_timestamps_come_back_as_timezone_aware_utc(db_session):
    user = User(username="alice", password_hash="x", role=UserRole.ANALYST)
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)  # reload from the database

    assert user.created_at.tzinfo is not None
    utc_offset = user.created_at.utcoffset()
    assert utc_offset is not None
    assert utc_offset.total_seconds() == 0


def test_database_rejects_uppercase_username(db_session):
    db_session.add(User(username="Alice", password_hash="x", role=UserRole.ANALYST))

    with pytest.raises(IntegrityError):
        db_session.commit()