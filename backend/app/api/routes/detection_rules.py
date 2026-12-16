from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.dependencies import DbSession, get_client_ip, get_current_user, require_admin
from app.models.user import User
from app.schemas.detection import DetectionRuleRead, DetectionRuleUpdate
from app.services import detection_rules as rule_service
from typing import Annotated

router = APIRouter(
    prefix="/detection-rules", tags=["detection rules"], dependencies=[Depends(get_current_user)]
)
AdminUser = Annotated[User, Depends(require_admin)]


@router.get("", response_model=list[DetectionRuleRead])
def list_rules(db: DbSession):
    return rule_service.list_rules(db)


@router.get("/{rule_id}", response_model=DetectionRuleRead)
def read_rule(rule_id: int, db: DbSession):
    rule = rule_service.get_rule(db, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return rule


@router.patch("/{rule_id}", response_model=DetectionRuleRead)
def update_rule(
    rule_id: int,
    payload: DetectionRuleUpdate,
    request: Request,
    db: DbSession,
    admin: AdminUser,
):
    """Change a rule's settings (administrators only). Changes are audited."""
    rule = rule_service.get_rule(db, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return rule_service.update_rule(
        db,
        rule,
        actor=admin,
        ip_address=get_client_ip(request),
        enabled=payload.enabled,
        threshold=payload.threshold,
        window_seconds=payload.window_seconds,
        severity=payload.severity,
        parameters=payload.parameters,
    )