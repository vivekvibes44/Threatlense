from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AwareDatetime
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import CurrentUser, DbSession, Pagination, get_client_ip, get_current_user
from app.mitre import service as mitre
from app.models.enums import AlertSeverity
from app.models.incident import Incident, IncidentAlert, IncidentStatus
from app.models.investigation import Investigation
from app.schemas.alert import AlertRead
from app.schemas.common import Page, make_page
from app.schemas.incident import IncidentDetail, IncidentRead, IncidentUpdate
from app.services import incidents as incident_service

router = APIRouter(
    prefix="/incidents", tags=["incidents"], dependencies=[Depends(get_current_user)]
)


def _alert_counts(db: Session, incident_ids: list[int]) -> dict[int, int]:
    if not incident_ids:
        return {}
    rows = db.execute(
        select(IncidentAlert.incident_id, func.count())
        .where(IncidentAlert.incident_id.in_(incident_ids))
        .group_by(IncidentAlert.incident_id)
    )
    return {incident_id: count for incident_id, count in rows}


def _get_or_404(db: Session, incident_id: int) -> Incident:
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _detail(db: Session, incident: Incident) -> IncidentDetail:
    alerts = incident_service.alerts_of_incident(db, incident.id)
    detail = IncidentDetail.model_validate(incident)
    detail.alert_count = len(alerts)
    detail.alerts = []
    for alert in alerts:
        item = AlertRead.model_validate(alert)
        item.incident_id = incident.id
        detail.alerts.append(item)
    detail.observed_mitre = mitre.describe(incident.mitre_techniques)
    detail.investigation_id = db.scalar(
        select(Investigation.id).where(Investigation.incident_id == incident.id)
    )
    return detail


@router.get("", response_model=Page[IncidentRead])
def list_incidents(
    db: DbSession,
    page: Pagination,
    severity: AlertSeverity | None = None,
    status: IncidentStatus | None = None,
    assigned_to_user_id: int | None = None,
    source_ip: str | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    sort_by: Literal["created_at", "severity", "last_observed_at"] = "created_at",
    order: Literal["desc", "asc"] = "desc",
) -> dict[str, Any]:
    filters = incident_service.IncidentFilters(
        severity=severity, status=status, assigned_to_user_id=assigned_to_user_id,
        source_ip=source_ip, since=since, until=until,
    )
    items, total = incident_service.list_incidents(
        db, filters, sort_by=sort_by, descending=order == "desc",
        limit=page.limit, offset=page.offset,
    )
    counts = _alert_counts(db, [incident.id for incident in items])
    reads = []
    for incident in items:
        read = IncidentRead.model_validate(incident)
        read.alert_count = counts.get(incident.id, 0)
        reads.append(read)
    return make_page(reads, total, page.limit, page.offset)


@router.get("/{incident_id}", response_model=IncidentDetail)
def read_incident(incident_id: int, db: DbSession) -> IncidentDetail:
    return _detail(db, _get_or_404(db, incident_id))


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    request: Request,
    db: DbSession,
    user: CurrentUser,
) -> IncidentDetail:
    incident = _get_or_404(db, incident_id)
    ip_address = get_client_ip(request)
    if payload.status is not None:
        try:
            incident_service.change_status(
                db, incident, payload.status, actor=user, ip_address=ip_address
            )
        except incident_service.InvalidIncidentChangeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
    if "assigned_to_user_id" in payload.model_fields_set:
        try:
            incident_service.assign(
                db, incident, payload.assigned_to_user_id, actor=user, ip_address=ip_address
            )
        except incident_service.InvalidIncidentChangeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    return _detail(db, incident)