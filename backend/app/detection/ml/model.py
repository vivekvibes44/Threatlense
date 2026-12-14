from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

MIN_TRAINING_WINDOWS = 30


@dataclass
class TrainedModel:
    estimator: IsolationForest
    feature_names: list[str]
    baseline_means: list[float]
    baseline_stds: list[float]
    # Raw scikit-learn scores: LOWER means MORE anomalous. A window scoring at
    # or below this value is reported as an anomaly.
    score_threshold: float


def train_model(
    matrix: np.ndarray,
    feature_names: list[str],
    *,
    contamination: float,
    n_estimators: int,
    random_state: int = 42,
) -> TrainedModel:
    """Fit an Isolation Forest on normal windows and choose the anomaly threshold."""
    if len(matrix) < MIN_TRAINING_WINDOWS:
        raise ValueError(f"At least {MIN_TRAINING_WINDOWS} training windows are required")
    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be greater than 0 and at most 0.5")

    estimator = IsolationForest(
        n_estimators=n_estimators, contamination=contamination, random_state=random_state
    )
    estimator.fit(matrix)

    # The threshold flags roughly `contamination` of the normal training windows.
    training_scores = estimator.score_samples(matrix)
    threshold = float(np.percentile(training_scores, contamination * 100))
    return TrainedModel(
        estimator=estimator,
        feature_names=list(feature_names),
        baseline_means=matrix.mean(axis=0).tolist(),
        baseline_stds=matrix.std(axis=0).tolist(),
        score_threshold=threshold,
    )


def score(model: TrainedModel, matrix: np.ndarray) -> np.ndarray:
    """Raw scores (lower = more anomalous)."""
    return model.estimator.score_samples(matrix)


def is_anomaly(model: TrainedModel, raw_score: float) -> bool:
    return raw_score <= model.score_threshold


def anomaly_score(raw_score: float) -> float:
    """The familiar 0-1 scale where higher means more anomalous."""
    return round(-raw_score, 4)


def explain(model: TrainedModel, values: list[float], top: int = 3) -> list[dict[str, float | str]]:
    """The features furthest above their normal level, as z-scores."""
    explanations = []
    for name, value, mean, std in zip(
        model.feature_names, values, model.baseline_means, model.baseline_stds, strict=True
    ):
        z_score = (value - mean) / (std if std > 1e-9 else 1.0)
        if z_score > 0:
            explanations.append(
                {
                    "feature": name,
                    "value": round(value, 3),
                    "baseline_mean": round(mean, 3),
                    "z_score": round(z_score, 2),
                }
            )
    explanations.sort(key=lambda item: item["z_score"], reverse=True)
    return explanations[:top]


def save_model(model: TrainedModel, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)


def load_model(path: Path) -> TrainedModel:
    """Load a model file. Only ever load files this application wrote itself:
    model files are pickles, and loading an untrusted pickle can run code."""
    loaded = joblib.load(path)
    if not isinstance(loaded, TrainedModel):
        raise ValueError("File does not contain a model")
    return loaded