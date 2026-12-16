from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AwareDatetime
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import CurrentUser, DbSession, Pagination, get_client_ip, get_current_user
from app.mitre import service as mitre
from app.models.alert import Alert, AlertSource, AlertStatus
from app.models.enums import AlertSeverity
from app.models.incident import IncidentAlert
from app.schemas.alert import AlertDetail, AlertRead, AlertStatusUpdate, EnrichRequest
from app.schemas.common import Page, make_page
from app.schemas.event import EventRead
from app.services import alerts as alert_service
from app.threat_intel import service as threat_intel

router = APIRouter(prefix="/alerts", tags=["alerts"], dependencies=[Depends(get_current_user)])


def _incident_ids(db: Session, alert_ids: list[int]) -> dict[int, int]:
    if not alert_ids:
        return {}
    rows = db.execute(
        select(IncidentAlert.alert_id, IncidentAlert.incident_id).where(
            IncidentAlert.alert_id.in_(alert_ids)
        )
    )
    return {alert_id: incident_id for alert_id, incident_id in rows}


def _read(alert: Alert, incident_ids: dict[int, int]) -> AlertRead:
    item = AlertRead.model_validate(alert)
    item.incident_id = incident_ids.get(alert.id)
    return item


def _detail(db: Session, alert: Alert) -> AlertDetail:
    detail = AlertDetail.model_validate(alert)
    detail.incident_id = _incident_ids(db, [alert.id]).get(alert.id)
    detail.observed_mitre = mitre.describe(alert.mitre_techniques)
    return detail


def _get_or_404(db: Session, alert_id: int) -> Alert:
    alert = alert_service.get_alert(db, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.get("", response_model=Page[AlertRead])
def list_alerts(
    db: DbSession,
    page: Pagination,
    severity: AlertSeverity | None = None,
    status: AlertStatus | None = None,
    source_type: AlertSource | None = None,
    rule_key: str | None = None,
    source_ip: str | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    sort_by: Literal["created_at", "severity", "last_event_at"] = "created_at",
    order: Literal["desc", "asc"] = "desc",
) -> dict[str, Any]:
    filters = alert_service.AlertFilters(
        severity=severity, status=status, source_type=source_type, rule_key=rule_key,
        source_ip=source_ip, since=since, until=until,
    )
    items, total = alert_service.list_alerts(
        db, filters, sort_by=sort_by, descending=order == "desc",
        limit=page.limit, offset=page.offset,
    )
    incident_ids = _incident_ids(db, [alert.id for alert in items])
    return make_page([_read(alert, incident_ids) for alert in items], total, page.limit, page.offset)


@router.get("/{alert_id}", response_model=AlertDetail)
def read_alert(alert_id: int, db: DbSession) -> AlertDetail:
    return _detail(db, _get_or_404(db, alert_id))


@router.get("/{alert_id}/events", response_model=list[EventRead])
def read_alert_events(alert_id: int, db: DbSession):
    return _get_or_404(db, alert_id).events


@router.patch("/{alert_id}/status", response_model=AlertDetail)
def change_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    request: Request,
    db: DbSession,
    user: CurrentUser,
) -> AlertDetail:
    alert = _get_or_404(db, alert_id)
    try:
        alert_service.change_status(
            db, alert, payload.status, actor=user, ip_address=get_client_ip(request)
        )
    except alert_service.InvalidStatusTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return _detail(db, alert)


@router.post("/{alert_id}/confirm", response_model=AlertDetail)
def confirm_alert(
    alert_id: int, request: Request, db: DbSession, user: CurrentUser
) -> AlertDetail:
    """Record that an analyst confirmed this alert as a real finding."""
    alert = _get_or_404(db, alert_id)
    try:
        alert_service.confirm_alert(db, alert, actor=user, ip_address=get_client_ip(request))
    except alert_service.InvalidStatusTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return _detail(db, alert)


@router.post("/{alert_id}/enrich", response_model=AlertDetail)
def enrich_alert(alert_id: int, payload: EnrichRequest, db: DbSession) -> AlertDetail:
    """Add threat-intelligence context. External providers are asked only when requested."""
    alert = _get_or_404(db, alert_id)
    threat_intel.enrich_alert(db, alert, include_external=payload.include_external)
    return _detail(db, alert)