from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.dependencies import CurrentUser, DbSession, Pagination, get_client_ip, get_current_user
from app.investigations import service as investigation_service
from app.models.incident import Incident
from app.models.investigation import Investigation, InvestigationStatus
from app.schemas.common import Page, make_page
from app.schemas.investigation import (
    EvidenceCreate,
    EvidenceRead,
    InvestigationDetail,
    InvestigationOpen,
    InvestigationRead,
    InvestigationUpdate,
    NoteCreate,
    NoteRead,
    TimelineItemRead,
)

router = APIRouter(
    prefix="/investigations", tags=["investigations"], dependencies=[Depends(get_current_user)]
)


def _get_or_404(db: Session, investigation_id: int) -> Investigation:
    investigation = investigation_service.get_investigation(db, investigation_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return investigation


def _detail(db: Session, investigation: Investigation) -> InvestigationDetail:
    detail = InvestigationDetail.model_validate(investigation)
    detail.notes = [
        NoteRead.model_validate(n) for n in investigation_service.list_notes(db, investigation.id)
    ]
    detail.evidence = [
        EvidenceRead.model_validate(e)
        for e in investigation_service.list_evidence(db, investigation.id)
    ]
    detail.mitre = investigation_service.mitre_summary(db, investigation)
    return detail


@router.get("", response_model=Page[InvestigationRead])
def list_investigations(
    db: DbSession,
    page: Pagination,
    status: InvestigationStatus | None = None,
    incident_id: int | None = None,
) -> dict[str, Any]:
    items, total = investigation_service.list_investigations(
        db, status=status, incident_id=incident_id, limit=page.limit, offset=page.offset
    )
    return make_page(items, total, page.limit, page.offset)


@router.post("", response_model=InvestigationDetail, status_code=201)
def open_investigation(
    payload: InvestigationOpen, request: Request, db: DbSession, user: CurrentUser
) -> InvestigationDetail:
    incident = db.get(Incident, payload.incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    try:
        investigation = investigation_service.open_investigation(
            db, incident, actor=user, ip_address=get_client_ip(request), title=payload.title
        )
    except investigation_service.InvestigationExistsError as exc:
        raise HTTPException(
            status_code=409,
            detail=f"This incident already has investigation {exc.investigation_id}",
        ) from None
    except investigation_service.InvalidInvestigationChangeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return _detail(db, investigation)


@router.get("/{investigation_id}", response_model=InvestigationDetail)
def read_investigation(investigation_id: int, db: DbSession) -> InvestigationDetail:
    return _detail(db, _get_or_404(db, investigation_id))


@router.patch("/{investigation_id}", response_model=InvestigationDetail)
def update_investigation(
    investigation_id: int,
    payload: InvestigationUpdate,
    request: Request,
    db: DbSession,
    user: CurrentUser,
) -> InvestigationDetail:
    investigation = _get_or_404(db, investigation_id)
    try:
        investigation_service.update_investigation(
            db, investigation, actor=user, ip_address=get_client_ip(request),
            status=payload.status, findings=payload.findings, conclusion=payload.conclusion,
        )
    except investigation_service.InvalidInvestigationChangeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return _detail(db, investigation)


@router.post("/{investigation_id}/notes", response_model=NoteRead, status_code=201)
def add_note(
    investigation_id: int,
    payload: NoteCreate,
    request: Request,
    db: DbSession,
    user: CurrentUser,
):
    investigation = _get_or_404(db, investigation_id)
    try:
        return investigation_service.add_note(
            db, investigation, content=payload.content, note_type=payload.note_type,
            mitre_technique=payload.mitre_technique, actor=user,
            ip_address=get_client_ip(request),
        )
    except investigation_service.InvalidInvestigationChangeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/{investigation_id}/evidence", response_model=EvidenceRead, status_code=201)
def add_evidence(
    investigation_id: int,
    payload: EvidenceCreate,
    request: Request,
    db: DbSession,
    user: CurrentUser,
):
    investigation = _get_or_404(db, investigation_id)
    try:
        return investigation_service.add_evidence(
            db, investigation, evidence_type=payload.evidence_type,
            description=payload.description, related_record_id=payload.related_record_id,
            actor=user, ip_address=get_client_ip(request),
        )
    except investigation_service.UnknownRecordError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except investigation_service.InvalidInvestigationChangeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("/{investigation_id}/timeline", response_model=list[TimelineItemRead])
def read_timeline(investigation_id: int, db: DbSession):
    return investigation_service.build_timeline(db, _get_or_404(db, investigation_id))


@router.get("/{investigation_id}/mitre")
def read_mitre(investigation_id: int, db: DbSession) -> dict[str, Any]:
    """Observed techniques (from rules) and analyst hypotheses, kept separate."""
    return investigation_service.mitre_summary(db, _get_or_404(db, investigation_id))