from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.dependencies import (
    CurrentUser,
    DbSession,
    Pagination,
    get_client_ip,
    get_current_user,
    require_roles,
)
from app.models.incident import Incident
from app.models.response_action import ResponseStatus
from app.models.user import User, UserRole
from app.response import service as response_service
from app.schemas.common import Page, make_page
from app.schemas.response import DecisionRequest, ResponseActionCreate, ResponseActionRead

# Who may take part in the workflow. Listing the roles here makes the rule explicit
# and easy to change; the backend enforces it on every request.
require_responder = require_roles(UserRole.ADMINISTRATOR, UserRole.ANALYST)

router = APIRouter(
    prefix="/response-actions",
    tags=["response actions (simulated)"],
    dependencies=[Depends(get_current_user)],
)


def _get_or_404(db: DbSession, action_id: int):
    action = response_service.get_action(db, action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="Response action not found")
    return action


def _decide(
    action_id: int,
    approve: bool,
    payload: DecisionRequest,
    request: Request,
    db: DbSession,
    user: User,
):
    action = _get_or_404(db, action_id)
    try:
        return response_service.decide(
            db, action, approve=approve, comment=payload.comment, actor=user,
            ip_address=get_client_ip(request),
        )
    except response_service.SelfApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except response_service.InvalidStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("", response_model=Page[ResponseActionRead])
def list_actions(
    db: DbSession,
    page: Pagination,
    status: ResponseStatus | None = None,
    incident_id: int | None = None,
) -> dict[str, Any]:
    items, total = response_service.list_actions(
        db, status=status, incident_id=incident_id, limit=page.limit, offset=page.offset
    )
    return make_page(items, total, page.limit, page.offset)


@router.post("", response_model=ResponseActionRead, status_code=201)
def propose_action(
    payload: ResponseActionCreate,
    request: Request,
    db: DbSession,
    user: User = Depends(require_responder),
):
    """Propose a response. It waits for approval and is only ever simulated."""
    incident = db.get(Incident, payload.incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    try:
        return response_service.propose_action(
            db, incident, action_type=payload.action_type, target=payload.target,
            reason=payload.reason, actor=user, ip_address=get_client_ip(request),
        )
    except response_service.InvalidTargetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except (response_service.DuplicateActionError, response_service.InvalidStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("/{action_id}", response_model=ResponseActionRead)
def read_action(action_id: int, db: DbSession):
    return _get_or_404(db, action_id)


@router.post("/{action_id}/approve", response_model=ResponseActionRead)
def approve_action(
    action_id: int,
    payload: DecisionRequest,
    request: Request,
    db: DbSession,
    user: User = Depends(require_responder),
):
    """Approve and (simulated) execute. You cannot approve your own proposal."""
    return _decide(action_id, True, payload, request, db, user)


@router.post("/{action_id}/reject", response_model=ResponseActionRead)
def reject_action(
    action_id: int,
    payload: DecisionRequest,
    request: Request,
    db: DbSession,
    user: User = Depends(require_responder),
):
    return _decide(action_id, False, payload, request, db, user)