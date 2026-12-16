from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AwareDatetime

from app.api.dependencies import (
    DbSession,
    Pagination,
    get_client_ip,
    get_current_user,
    require_admin,
)
from app.models.audit_log import AuditOutcome
from app.models.security_event import (
    EventCategory,
    EventSeverity,
    EventStatus,
    EventType,
)
from app.models.user import User
from app.schemas.common import Page, make_page
from app.schemas.event import (
    EventAlertRef,
    EventDetail,
    EventIngestRequest,
    EventIngestResponse,
    EventRead,
    RejectedEventRead,
)
from app.services.audit import EVENTS_INGEST, record_event
from app.services.events import EventFilters, alerts_for_event, get_event, list_events
from app.services.ingestion import ingest_events
from app.services.pipeline import process_events

router = APIRouter(prefix="/events", tags=["events"], dependencies=[Depends(get_current_user)])
AdminUser = Annotated[User, Depends(require_admin)]


@router.get("", response_model=Page[EventRead])
def list_events_endpoint(
    db: DbSession,
    page: Pagination,
    event_type: EventType | None = None,
    category: EventCategory | None = None,
    severity: EventSeverity | None = None,
    status: EventStatus | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    username: str | None = None,
    asset_id: str | None = None,
    simulation_run_id: int | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    after_id: int | None = None,
    order: Literal["newest", "oldest"] = "newest",
) -> dict[str, Any]:
    """Security events, newest first. `after_id` returns only events stored after that id."""
    filters = EventFilters(
        event_type=event_type, category=category, severity=severity, status=status,
        source_ip=source_ip, destination_ip=destination_ip, username=username,
        asset_id=asset_id, simulation_run_id=simulation_run_id, since=since, until=until,
        after_id=after_id,
    )
    items, total = list_events(
        db, filters, descending=order == "newest", limit=page.limit, offset=page.offset
    )
    return make_page(items, total, page.limit, page.offset)


@router.post("/ingest", response_model=EventIngestResponse)
def ingest_endpoint(
    payload: EventIngestRequest, request: Request, db: DbSession, admin: AdminUser
) -> EventIngestResponse:
    """Submit events from an external source (administrators only). They go through detection."""
    result = ingest_events(db, payload.events)
    outcome = process_events(db, result.accepted)
    record_event(
        db,
        action=EVENTS_INGEST,
        outcome=AuditOutcome.SUCCESS,
        actor=admin,
        ip_address=get_client_ip(request),
        details={"accepted": len(result.accepted), "rejected": len(result.rejected)},
    )
    return EventIngestResponse(
        accepted=len(result.accepted),
        rejected=[RejectedEventRead(index=r.index, errors=r.errors) for r in result.rejected],
        alerts_created=outcome.alerts_created,
        alerts_updated=outcome.alerts_updated,
        incidents_created=outcome.incidents_created,
        incidents_updated=outcome.incidents_updated,
    )


@router.get("/{event_id}", response_model=EventDetail)
def read_event(event_id: int, db: DbSession) -> EventDetail:
    event = get_event(db, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    detail = EventDetail.model_validate(event)
    detail.alerts = [EventAlertRef.model_validate(a) for a in alerts_for_event(db, event.id)]
    return detail