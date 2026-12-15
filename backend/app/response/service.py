"""Simulated incident response.

Nothing in this module contacts a firewall, a directory, an endpoint agent or
any other real system. Executing an approved action only records what *would*
have happened, in the action's own row.
"""

import ipaddress
import logging
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.event_bus import RESPONSE_UPDATED, bus
from app.db.types import utc_now
from app.models.audit_log import AuditOutcome
from app.models.incident import Incident, IncidentStatus
from app.models.response_action import ResponseAction, ResponseActionType, ResponseStatus
from app.models.user import User
from app.services.audit import (
    RESPONSE_APPROVE,
    RESPONSE_EXECUTE,
    RESPONSE_PROPOSE,
    RESPONSE_REJECT,
    record_event,
)

logger = logging.getLogger(__name__)

SIMULATION_NOTICE = "SIMULATED: no real firewall, account or endpoint was changed."


class ResponseWorkflowError(ValueError):
    """Base class for refused response operations."""


class InvalidTargetError(ResponseWorkflowError):
    """The target is malformed or not involved in the incident."""


class DuplicateActionError(ResponseWorkflowError):
    """The same action is already waiting for approval."""


class InvalidStateError(ResponseWorkflowError):
    """The action is not in a state that allows this operation."""


class SelfApprovalError(ResponseWorkflowError):
    """A person tried to approve their own proposal."""


def _simulated_effect(action: ResponseAction) -> dict[str, Any]:
    effects = {
        ResponseActionType.BLOCK_IP: f"{action.target} was added to the simulated firewall blocklist.",
        ResponseActionType.DISABLE_ACCOUNT: f"Account '{action.target}' was marked disabled in the simulation.",
        ResponseActionType.ISOLATE_ENDPOINT: f"Endpoint {action.target} was marked isolated in the simulation.",
    }
    return {"simulated": True, "effect": effects[action.action_type], "notice": SIMULATION_NOTICE}


def _normalized_target(action_type: ResponseActionType, target: str) -> str:
    cleaned = target.strip().lower()
    if not cleaned or len(cleaned) > 255:
        raise InvalidTargetError("A target is required")
    if action_type == ResponseActionType.BLOCK_IP:
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            raise InvalidTargetError("The target must be a valid IP address") from None
    return cleaned


def _involved_targets(incident: Incident, action_type: ResponseActionType) -> set[str]:
    if action_type == ResponseActionType.BLOCK_IP:
        return set(incident.source_ips) | set(incident.destination_ips)
    if action_type == ResponseActionType.DISABLE_ACCOUNT:
        return set(incident.affected_users)
    return set(incident.affected_assets)


def _publish(action: ResponseAction) -> None:
    bus.publish(
        RESPONSE_UPDATED,
        {"id": action.id, "incident_id": action.incident_id, "status": action.status.value},
    )


def get_action(db: Session, action_id: int) -> ResponseAction | None:
    return db.get(ResponseAction, action_id)


def list_actions(
    db: Session,
    *,
    status: ResponseStatus | None,
    incident_id: int | None,
    limit: int,
    offset: int,
) -> tuple[list[ResponseAction], int]:
    conditions = []
    if status is not None:
        conditions.append(ResponseAction.status == status)
    if incident_id is not None:
        conditions.append(ResponseAction.incident_id == incident_id)
    total = db.scalar(select(func.count()).select_from(ResponseAction).where(*conditions)) or 0
    rows = db.scalars(
        select(ResponseAction)
        .where(*conditions)
        .order_by(ResponseAction.proposed_at.desc(), ResponseAction.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows), total


def propose_action(
    db: Session,
    incident: Incident,
    *,
    action_type: ResponseActionType,
    target: str,
    reason: str,
    actor: User,
    ip_address: str | None,
) -> ResponseAction:
    if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
        raise InvalidStateError("Responses can only be proposed for an active incident")

    normalized = _normalized_target(action_type, target)
    if normalized not in _involved_targets(incident, action_type):
        raise InvalidTargetError("The target is not involved in this incident")

    duplicate = db.scalars(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident.id,
            ResponseAction.action_type == action_type,
            ResponseAction.target == normalized,
            ResponseAction.status == ResponseStatus.PENDING_APPROVAL,
        )
    ).first()
    if duplicate is not None:
        raise DuplicateActionError("The same action is already waiting for approval")

    action = ResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        target=normalized,
        reason=reason,
        status=ResponseStatus.PENDING_APPROVAL,
        proposed_by_user_id=actor.id,
        proposed_by_username=actor.username,
    )
    db.add(action)
    db.commit()
    record_event(
        db,
        action=RESPONSE_PROPOSE,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="response_action",
        target_id=str(action.id),
        ip_address=ip_address,
        details={"incident_id": incident.id, "type": action_type.value, "target": normalized},
    )
    _publish(action)
    return action


def _execute_simulated(
    db: Session, action: ResponseAction, *, actor: User, ip_address: str | None
) -> None:
    """Record the simulated outcome. Never touches any real system or any user account."""
    try:
        action.execution_result = _simulated_effect(action)
        action.status = ResponseStatus.EXECUTED
        outcome = AuditOutcome.SUCCESS
    except Exception:  # noqa: BLE001 - a failed simulation must be recorded, not raised
        logger.exception("Simulated execution failed for action %s", action.id)
        action.execution_result = {"simulated": True, "error": "Simulated execution failed."}
        action.status = ResponseStatus.FAILED
        outcome = AuditOutcome.FAILURE
    action.executed_at = utc_now()
    db.commit()
    record_event(
        db,
        action=RESPONSE_EXECUTE,
        outcome=outcome,
        actor=actor,
        target_type="response_action",
        target_id=str(action.id),
        ip_address=ip_address,
        details={"type": action.action_type.value, "status": action.status.value},
    )


def decide(
    db: Session,
    action: ResponseAction,
    *,
    approve: bool,
    comment: str | None,
    actor: User,
    ip_address: str | None,
) -> ResponseAction:
    """Approve (and simulate) or reject a pending action."""
    if action.status != ResponseStatus.PENDING_APPROVAL:
        raise InvalidStateError("Only an action waiting for approval can be decided")

    audit_action = RESPONSE_APPROVE if approve else RESPONSE_REJECT
    if (
        approve
        and not get_settings().response_allow_self_approval
        and action.proposed_by_user_id == actor.id
    ):
        record_event(
            db,
            action=audit_action,
            outcome=AuditOutcome.DENIED,
            actor=actor,
            target_type="response_action",
            target_id=str(action.id),
            ip_address=ip_address,
            details={"reason": "self_approval_not_allowed"},
        )
        raise SelfApprovalError("You cannot approve an action that you proposed")

    action.decided_by_user_id = actor.id
    action.decided_by_username = actor.username
    action.decided_at = utc_now()
    action.decision_comment = comment
    action.status = ResponseStatus.APPROVED if approve else ResponseStatus.REJECTED
    db.commit()
    record_event(
        db,
        action=audit_action,
        outcome=AuditOutcome.SUCCESS,
        actor=actor,
        target_type="response_action",
        target_id=str(action.id),
        ip_address=ip_address,
        details={"type": action.action_type.value, "target": action.target},
    )

    if approve:
        _execute_simulated(db, action, actor=actor, ip_address=ip_address)
    _publish(action)
    return action