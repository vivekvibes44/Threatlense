from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime

from app.api.dependencies import DbSession, require_admin
from app.models.audit_log import AuditOutcome
from app.schemas.audit import AuditLogRead
from app.schemas.common import Page
from app.services.audit import list_audit_entries

router = APIRouter(prefix="/audit-logs", tags=["audit"], dependencies=[Depends(require_admin)])


@router.get("", response_model=Page[AuditLogRead])
def list_audit_logs(
    db: DbSession,
    action: str | None = None,
    outcome: AuditOutcome | None = None,
    actor_username: str | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Audit entries, newest first. Administrators only."""
    items, total = list_audit_entries(
        db,
        action=action,
        outcome=outcome,
        actor_username=actor_username,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}