import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.models.audit_log import AuditOutcome
from app.services.audit import record_event


def test_deleting_a_user_keeps_the_audit_trail(db_session, make_user):
    user = make_user()
    entry = record_event(
        db_session, action="demo.action", outcome=AuditOutcome.SUCCESS, actor=user
    )

    db_session.delete(user)
    db_session.commit()
    db_session.refresh(entry)

    assert entry.actor_user_id is None
    assert entry.actor_username == "alice"


def test_database_rejects_an_unknown_outcome(db_session):
    with pytest.raises(IntegrityError):
        db_session.execute(
            text(
                "INSERT INTO audit_logs (occurred_at, action, outcome) "
                "VALUES ('2026-12-01 10:00:00', 'demo.action', 'maybe')"
            )
        )