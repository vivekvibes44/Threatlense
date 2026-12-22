import logging
from datetime import datetime, timedelta

import numpy as np
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.detection.ml import model as ml_model
from app.detection.ml.evaluation import evaluate_predictions, label_windows
from app.detection.ml.features import (
    FEATURE_NAMES,
    WindowFeatures,
    build_windows,
    window_start_for,
)
from app.detection.results import DetectionResult
from app.models.alert import AlertSource
from app.models.enums import AlertSeverity
from app.models.ml_model_metadata import MLModelMetadata
from app.models.security_event import BENIGN_LABEL, SecurityEvent

logger = logging.getLogger(__name__)

ALGORITHM = "isolation_forest"
MAX_TRAINING_EVENTS = 30_000
TRAIN_FRACTION = 0.7  # oldest 70% of normal windows train; the newest 30% is held out

# Loaded models, kept in memory so scoring does not read the disk on every batch.
_model_cache: dict[int, ml_model.TrainedModel] = {}


class ModelTrainingError(ValueError):
    """Training or evaluation cannot proceed (usually: not enough data)."""


def _matrix(windows: list[WindowFeatures]) -> np.ndarray:
    return np.array([window.values for window in windows], dtype=float)


def _labelled_windows(db: Session, window_seconds: int) -> list[tuple[WindowFeatures, str]]:
    """Windows built from simulator-labelled events, with their ground-truth label."""
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.sim_label.is_not(None))
            .order_by(SecurityEvent.id.desc())
            .limit(MAX_TRAINING_EVENTS)
        )
    )
    events.reverse()
    windows = build_windows(events, window_seconds)
    labels = label_windows(windows, {event.id: event.sim_label for event in events})
    return [(window, label) for window, label in zip(windows, labels, strict=True) if label]


def _evaluate(
    trained: ml_model.TrainedModel,
    labelled: list[tuple[WindowFeatures, str]],
    training_cutoff: datetime,
) -> dict:
    """Score held-out normal windows (after the cutoff) and every attack window."""
    held_out = [
        (window, label)
        for window, label in labelled
        if label != BENIGN_LABEL or window.window_start > training_cutoff
    ]
    if not held_out:
        return {"note": "No evaluation data yet: run a scenario simulation and evaluate again."}

    raw_scores = ml_model.score(trained, _matrix([window for window, _ in held_out]))
    flagged = [ml_model.is_anomaly(trained, float(score)) for score in raw_scores]
    return evaluate_predictions(
        [label for _, label in held_out], flagged, [float(score) for score in raw_scores]
    )


def training_data_summary(db: Session) -> dict:
    """How much labelled data exists, so the interface can say whether training is possible."""
    labelled = _labelled_windows(db, get_settings().ml_window_seconds)
    benign = sum(1 for _, label in labelled if label == BENIGN_LABEL)
    return {
        "benign_windows": benign,
        "attack_windows": len(labelled) - benign,
        "minimum_benign_windows": int(ml_model.MIN_TRAINING_WINDOWS / TRAIN_FRACTION) + 1,
    }


def train(
    db: Session,
    *,
    contamination: float,
    n_estimators: int,
    created_by_user_id: int | None,
) -> MLModelMetadata:
    """Train on normal simulated traffic, evaluate on held-out data, and activate the model."""
    settings = get_settings()
    labelled = _labelled_windows(db, settings.ml_window_seconds)
    benign = [window for window, label in labelled if label == BENIGN_LABEL]
    training = benign[: int(len(benign) * TRAIN_FRACTION)]
    if len(training) < ml_model.MIN_TRAINING_WINDOWS:
        raise ModelTrainingError(
            f"Not enough normal traffic: {len(benign)} baseline windows found, "
            f"about {int(ml_model.MIN_TRAINING_WINDOWS / TRAIN_FRACTION) + 1} needed. "
            "Run a random simulation first."
        )

    try:
        trained = ml_model.train_model(
            _matrix(training),
            FEATURE_NAMES,
            contamination=contamination,
            n_estimators=n_estimators,
        )
    except ValueError as exc:
        raise ModelTrainingError(str(exc)) from None

    training_cutoff = training[-1].window_start
    version = (db.scalar(select(func.max(MLModelMetadata.version))) or 0) + 1
    filename = f"{ALGORITHM}_v{version}.joblib"
    ml_model.save_model(trained, settings.ml_model_dir / filename)

    db.execute(update(MLModelMetadata).values(is_active=False))
    metadata = MLModelMetadata(
        name="Isolation Forest baseline",
        algorithm=ALGORITHM,
        version=version,
        training_windows=len(training),
        feature_names=list(FEATURE_NAMES),
        parameters={
            "contamination": contamination,
            "n_estimators": n_estimators,
            "window_seconds": settings.ml_window_seconds,
            "training_cutoff": training_cutoff.isoformat(),
            "random_state": 42,
        },
        baseline_stats={"means": trained.baseline_means, "stds": trained.baseline_stds},
        score_threshold=trained.score_threshold,
        metrics=_evaluate(trained, labelled, training_cutoff),
        artifact_filename=filename,
        is_active=True,
        created_by_user_id=created_by_user_id,
    )
    db.add(metadata)
    db.commit()
    _model_cache[metadata.id] = trained
    return metadata


def _load(metadata: MLModelMetadata) -> ml_model.TrainedModel | None:
    cached = _model_cache.get(metadata.id)
    if cached is not None:
        return cached
    # Only the file name is used, so a stored value can never point outside the model folder.
    path = get_settings().ml_model_dir / metadata.artifact_filename.rsplit("/", 1)[-1]
    try:
        trained = ml_model.load_model(path)
    except (OSError, ValueError):
        logger.warning("Model file for version %s could not be loaded", metadata.version)
        return None
    _model_cache[metadata.id] = trained
    return trained


def get_active_model(db: Session) -> tuple[MLModelMetadata, ml_model.TrainedModel] | None:
    metadata = db.scalars(
        select(MLModelMetadata)
        .where(MLModelMetadata.is_active.is_(True))
        .order_by(MLModelMetadata.id.desc())
        .limit(1)
    ).first()
    if metadata is None:
        return None
    trained = _load(metadata)
    return (metadata, trained) if trained is not None else None


def list_models(db: Session) -> list[MLModelMetadata]:
    return list(db.scalars(select(MLModelMetadata).order_by(MLModelMetadata.id.desc())))


def activate(db: Session, metadata: MLModelMetadata) -> MLModelMetadata:
    if _load(metadata) is None:
        raise ModelTrainingError("The model file is missing or unreadable")
    db.execute(update(MLModelMetadata).values(is_active=False))
    metadata.is_active = True
    db.commit()
    return metadata


def evaluate_again(db: Session, metadata: MLModelMetadata) -> MLModelMetadata:
    """Re-run the evaluation with the data that exists now (for example after new scenarios)."""
    trained = _load(metadata)
    if trained is None:
        raise ModelTrainingError("The model file is missing or unreadable")
    window_seconds = int(metadata.parameters["window_seconds"])
    if metadata.parameters.get("source"):
        raise ModelTrainingError("This model was evaluated on its own dataset. Re-run the training script.")
    cutoff = datetime.fromisoformat(metadata.parameters["training_cutoff"])
    metadata.metrics = _evaluate(trained, _labelled_windows(db, window_seconds), cutoff)
    db.commit()
    return metadata


def detect_anomalies(db: Session, new_events: list[SecurityEvent]) -> list[DetectionResult]:
    """Score the windows touched by new events with the active model.

    Runs independently of the rule engine. An anomaly is "unusual", not
    "malicious", so these findings get low or medium severity at most.
    """
    active = get_active_model(db)
    if active is None or not new_events:
        return []
    metadata, trained = active
    window_seconds = int(metadata.parameters["window_seconds"])

    touched = {
        (event.source_ip, window_start_for(event.timestamp, window_seconds))
        for event in new_events
        if event.source_ip is not None
    }

    results: list[DetectionResult] = []
    for source_ip, start in sorted(touched, key=lambda item: (item[1], item[0])):
        events = list(
            db.scalars(
                select(SecurityEvent)
                .where(
                    SecurityEvent.source_ip == source_ip,
                    SecurityEvent.timestamp >= start,
                    SecurityEvent.timestamp < start + timedelta(seconds=window_seconds),
                )
                .order_by(SecurityEvent.timestamp, SecurityEvent.id)
            )
        )
        windows = build_windows(events, window_seconds)
        if not windows:
            continue
        window = windows[0]

        raw = float(ml_model.score(trained, np.array([window.values]))[0])
        if not ml_model.is_anomaly(trained, raw):
            continue

        explanation = ml_model.explain(trained, window.values)
        margin = trained.score_threshold - raw
        severity = AlertSeverity.MEDIUM if margin >= 0.1 else AlertSeverity.LOW
        reasons = ", ".join(
            f"{item['feature']} {item['value']} (normally about {item['baseline_mean']})"
            for item in explanation
        )
        results.append(
            DetectionResult(
                source_type=AlertSource.ML_ANOMALY,
                rule_key="ml_anomaly",
                title=f"Unusual activity from {source_ip}",
                description=(
                    f"Activity from {source_ip} in a {window_seconds}-second window differs from "
                    f"the learned baseline. Most unusual: {reasons or 'no single dominant feature'}. "
                    "Unusual is not necessarily malicious."
                ),
                severity=severity,
                dedup_key=f"ml_anomaly:{source_ip}",
                first_event_at=events[0].timestamp,
                last_event_at=events[-1].timestamp,
                event_ids=[event.id for event in events],
                score=ml_model.anomaly_score(raw),
                source_ip=source_ip,
                details={
                    "anomaly_score": ml_model.anomaly_score(raw),
                    "threshold": ml_model.anomaly_score(trained.score_threshold),
                    "window_start": window.window_start.isoformat(),
                    "window_seconds": window_seconds,
                    "top_features": explanation,
                    "model_version": metadata.version,
                },
                mitre_techniques=[],  # unusual behaviour alone does not identify a technique
            )
        )
    return results