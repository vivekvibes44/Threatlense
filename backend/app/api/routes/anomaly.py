from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.dependencies import DbSession, get_client_ip, get_current_user, require_admin
from app.detection.ml import service as ml_service
from app.models.audit_log import AuditOutcome
from app.models.ml_model_metadata import MLModelMetadata
from app.models.user import User
from app.schemas.anomaly import AnomalyStatus, MLModelRead, TrainRequest
from app.services.audit import MODEL_ACTIVATE, MODEL_TRAIN, record_event

router = APIRouter(
    prefix="/anomaly-detection",
    tags=["anomaly detection"],
    dependencies=[Depends(get_current_user)],
)
AdminUser = Annotated[User, Depends(require_admin)]


def _model_or_404(db: DbSession, model_id: int) -> MLModelMetadata:
    metadata = db.get(MLModelMetadata, model_id)
    if metadata is None:
        raise HTTPException(status_code=404, detail="Model not found")
    return metadata


@router.get("/status", response_model=AnomalyStatus)
def anomaly_status(db: DbSession) -> dict[str, Any]:
    active = ml_service.get_active_model(db)
    return {
        "active_model": active[0] if active else None,
        "training_data": ml_service.training_data_summary(db),
    }


@router.get("/models", response_model=list[MLModelRead])
def list_models(db: DbSession):
    return ml_service.list_models(db)


@router.post("/train", response_model=MLModelRead)
def train_model(payload: TrainRequest, request: Request, db: DbSession, admin: AdminUser):
    """Train on normal simulated traffic and evaluate on held-out data (administrators only)."""
    try:
        metadata = ml_service.train(
            db,
            contamination=payload.contamination,
            n_estimators=payload.n_estimators,
            created_by_user_id=admin.id,
        )
    except ml_service.ModelTrainingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    record_event(
        db, action=MODEL_TRAIN, outcome=AuditOutcome.SUCCESS, actor=admin,
        target_type="ml_model", target_id=str(metadata.id), ip_address=get_client_ip(request),
        details={"version": metadata.version, "training_windows": metadata.training_windows},
    )
    return metadata


@router.post("/models/{model_id}/activate", response_model=MLModelRead)
def activate_model(model_id: int, request: Request, db: DbSession, admin: AdminUser):
    metadata = _model_or_404(db, model_id)
    try:
        ml_service.activate(db, metadata)
    except ml_service.ModelTrainingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    record_event(
        db, action=MODEL_ACTIVATE, outcome=AuditOutcome.SUCCESS, actor=admin,
        target_type="ml_model", target_id=str(metadata.id), ip_address=get_client_ip(request),
    )
    return metadata


@router.post("/models/{model_id}/evaluate", response_model=MLModelRead)
def evaluate_model(model_id: int, db: DbSession, admin: AdminUser):
    """Re-run the evaluation with the labelled data that exists now."""
    metadata = _model_or_404(db, model_id)
    try:
        return ml_service.evaluate_again(db, metadata)
    except ml_service.ModelTrainingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None