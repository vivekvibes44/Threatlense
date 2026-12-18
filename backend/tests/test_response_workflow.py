import pytest

from app.core.config import get_settings
from app.core.event_bus import RESPONSE_UPDATED, bus
from app.models.audit_log import AuditOutcome
from app.models.incident import IncidentStatus
from app.models.response_action import ResponseActionType, ResponseStatus
from app.models.user import User, UserRole
from app.response import service as response


@pytest.fixture
def case(db_session, incident_factory, make_user):
    """(incident, proposer, approver, alice) where alice is a real application account
    that has the same name as the user the incident is about."""
    alice = make_user("alice")
    incident, _, _ = incident_factory(
        source_ip="203.0.113.7", username="alice", asset_id="srv-web-01"
    )
    nina = make_user("nina", UserRole.ANALYST)
    boss = make_user("boss", UserRole.ADMINISTRATOR)
    return incident, nina, boss, alice


def propose(db, incident, user, action_type=ResponseActionType.BLOCK_IP, target="203.0.113.7"):
    return response.propose_action(
        db, incident, action_type=action_type, target=target, reason="Source of the attack",
        actor=user, ip_address=None,
    )


@pytest.mark.parametrize(
    ("action_type", "target"),
    [
        (ResponseActionType.BLOCK_IP, "8.8.8.8"),
        (ResponseActionType.BLOCK_IP, "not-an-address"),
        (ResponseActionType.DISABLE_ACCOUNT, "zed"),
        (ResponseActionType.ISOLATE_ENDPOINT, "srv-nope-01"),
    ],
)
def test_targets_must_be_involved_in_the_incident(db_session, case, action_type, target):
    incident, nina, *_ = case

    with pytest.raises(response.InvalidTargetError):
        propose(db_session, incident, nina, action_type, target)


@pytest.mark.parametrize(
    ("action_type", "target"),
    [
        (ResponseActionType.BLOCK_IP, " 203.0.113.7 "),
        (ResponseActionType.BLOCK_IP, "10.0.0.5"),
        (ResponseActionType.DISABLE_ACCOUNT, "alice"),
        (ResponseActionType.ISOLATE_ENDPOINT, "srv-web-01"),
    ],
)
def test_involved_targets_are_accepted(db_session, case, action_type, target):
    incident, nina, *_ = case

    action = propose(db_session, incident, nina, action_type, target)

    assert action.status == ResponseStatus.PENDING_APPROVAL
    assert action.target == target.strip()


def test_a_second_identical_proposal_is_a_duplicate_until_the_first_is_decided(db_session, case):
    incident, nina, boss, _ = case
    first = propose(db_session, incident, nina)

    with pytest.raises(response.DuplicateActionError):
        propose(db_session, incident, nina)
    response.decide(db_session, first, approve=False, comment=None, actor=boss, ip_address=None)

    assert propose(db_session, incident, nina).id != first.id


def test_a_finished_incident_cannot_receive_proposals(db_session, case):
    incident, nina, *_ = case
    incident.status = IncidentStatus.CLOSED
    db_session.commit()

    with pytest.raises(response.InvalidStateError):
        propose(db_session, incident, nina)


def test_approval_by_someone_else_executes_a_simulated_action(db_session, case):
    incident, nina, boss, _ = case
    action = propose(db_session, incident, nina)

    done = response.decide(
        db_session, action, approve=True, comment="Agreed", actor=boss, ip_address=None
    )

    assert done.status == ResponseStatus.EXECUTED
    assert done.decided_by_username == "boss" and done.executed_at is not None
    assert done.execution_result["simulated"] is True
    assert "SIMULATED" in done.execution_result["notice"]


def test_you_cannot_approve_your_own_proposal(db_session, case, audit_entries):
    incident, nina, *_ = case
    action = propose(db_session, incident, nina)

    with pytest.raises(response.SelfApprovalError):
        response.decide(db_session, action, approve=True, comment=None, actor=nina, ip_address=None)

    assert action.status == ResponseStatus.PENDING_APPROVAL
    assert audit_entries("response.approve")[-1].outcome == AuditOutcome.DENIED


def test_you_can_withdraw_your_own_proposal(db_session, case):
    incident, nina, *_ = case
    action = propose(db_session, incident, nina)

    withdrawn = response.decide(
        db_session, action, approve=False, comment="Mistake", actor=nina, ip_address=None
    )

    assert withdrawn.status == ResponseStatus.REJECTED


def test_self_approval_can_be_allowed_by_a_setting(db_session, case, monkeypatch):
    incident, nina, *_ = case
    monkeypatch.setattr(get_settings(), "response_allow_self_approval", True)
    action = propose(db_session, incident, nina)

    done = response.decide(db_session, action, approve=True, comment=None, actor=nina, ip_address=None)

    assert done.status == ResponseStatus.EXECUTED


def test_an_action_can_only_be_decided_once(db_session, case):
    incident, nina, boss, _ = case
    action = propose(db_session, incident, nina)
    response.decide(db_session, action, approve=False, comment=None, actor=boss, ip_address=None)

    with pytest.raises(response.InvalidStateError):
        response.decide(db_session, action, approve=True, comment=None, actor=boss, ip_address=None)


def test_simulated_account_disabling_never_touches_the_real_user(db_session, case):
    incident, nina, boss, alice = case
    action = propose(db_session, incident, nina, ResponseActionType.DISABLE_ACCOUNT, "alice")

    done = response.decide(
        db_session, action, approve=True, comment=None, actor=boss, ip_address=None
    )

    assert done.status == ResponseStatus.EXECUTED
    assert db_session.get(User, alice.id).is_active is True


def test_every_step_is_audited_and_announced(db_session, case, audit_entries):
    incident, nina, boss, _ = case
    messages = []

    def capture(topic, payload):
        messages.append(payload["status"])

    bus.subscribe(RESPONSE_UPDATED, capture)
    try:
        action = propose(db_session, incident, nina)
        response.decide(db_session, action, approve=True, comment=None, actor=boss, ip_address=None)
    finally:
        bus.unsubscribe(RESPONSE_UPDATED, capture)

    audited = {entry.action for entry in audit_entries()}
    assert {"response.propose", "response.approve", "response.execute"} <= audited
    assert messages == ["pending_approval", "executed"]