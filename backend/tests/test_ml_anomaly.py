import random
from datetime import timedelta

import numpy as np
import pytest

from app.core.config import get_settings
from app.db.types import utc_now
from app.detection.ml import model as ml_model
from app.detection.ml import service as ml_service
from app.detection.ml.evaluation import evaluate_predictions
from app.detection.ml.features import FEATURE_NAMES, build_windows
from app.models.alert import AlertSource
from app.models.enums import AlertSeverity
from app.services.ingestion import ingest_events
from app.services.normalization import normalize_event
from app.simulator.generator import backfill_batches
from app.simulator.scenarios import build_scenario


@pytest.fixture(autouse=True)
def clear_model_cache():
    ml_service._model_cache.clear()
    yield
    ml_service._model_cache.clear()


@pytest.fixture
def baseline(db_session):
    """Two hours of ordinary, labelled traffic."""
    rng = random.Random(3)
    for batch in backfill_batches(rng, utc_now(), minutes=120, per_minute=20):
        ingest_events(
            db_session, [e.raw for e in batch], labels=[e.label for e in batch]
        )
    return db_session


def add_attacks(db, rng):
    now = utc_now()
    for index, key in enumerate(
        ("brute_force_login", "port_scanning", "data_exfiltration", "multiple_account_targeting")
    ):
        events = build_scenario(key, rng, now - timedelta(minutes=10 * (index + 1)))
        ingest_events(db, [e.raw for e in events], labels=[e.label for e in events])


# ---- features


def test_windows_group_events_by_address_and_minute(db_session):
    base = utc_now().replace(second=0, microsecond=0) - timedelta(minutes=10)

    def event(seconds, ip, event_type, port=None, username=None):
        raw = {
            "event_type": event_type, "timestamp": (base + timedelta(seconds=seconds)).isoformat(),
            "source_ip": ip, "destination_port": port, "username": username,
        }
        return {key: value for key, value in raw.items() if value is not None}

    events = ingest_events(
        db_session,
        [
            event(5, "10.0.1.11", "login_failure", 22, "x"),
            event(10, "10.0.1.11", "login_failure", 22, "x"),
            event(20, "10.0.1.11", "login_success", 443, "y"),
            event(30, "10.0.1.12", "network_connection", 80),
            event(70, "10.0.1.11", "network_connection", 80),
        ],
    ).accepted

    windows = build_windows(events, 60)
    first = dict(zip(FEATURE_NAMES, windows[0].values, strict=True))

    assert len(windows) == 3
    assert [w.source_ip for w in windows] == ["10.0.1.11", "10.0.1.12", "10.0.1.11"]
    assert first["event_count"] == 3 and first["login_count"] == 3
    assert first["failed_login_ratio"] == pytest.approx(2 / 3)
    assert first["unique_destination_ports"] == 2 and first["unique_usernames"] == 2


def test_features_never_depend_on_the_simulator_label(raw_event):
    raw = raw_event("login_failure", source_ip="10.0.1.11", username="x")
    labelled = normalize_event(raw)
    labelled.sim_label = "brute_force_login"
    unlabelled = normalize_event(raw)

    assert build_windows([labelled], 60)[0].values == build_windows([unlabelled], 60)[0].values


# ---- training and evaluation


def test_training_needs_enough_normal_traffic(db_session):
    with pytest.raises(ml_service.ModelTrainingError, match="Not enough"):
        ml_service.train(db_session, contamination=0.02, n_estimators=20, created_by_user_id=None)


def test_the_model_trains_evaluates_and_is_activated(baseline, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "ml_model_dir", tmp_path)
    add_attacks(baseline, random.Random(11))

    metadata = ml_service.train(
        baseline, contamination=0.02, n_estimators=50, created_by_user_id=None
    )

    assert metadata.is_active and metadata.version == 1
    assert (tmp_path / metadata.artifact_filename).exists()
    metrics = metadata.metrics
    assert metrics["evaluated_windows"] > 0
    assert metrics["false_positive_rate"] <= 0.25
    assert metrics["roc_auc"] >= 0.85
    for scenario in (
        "brute_force_login", "port_scanning", "multiple_account_targeting",  # exfiltration has too few windows
    ):
        assert metrics["per_scenario"][scenario]["recall"] >= 0.5, scenario


def test_a_newer_model_replaces_the_active_one_and_an_old_one_can_return(
    baseline, tmp_path, monkeypatch
):
    monkeypatch.setattr(get_settings(), "ml_model_dir", tmp_path)
    first = ml_service.train(baseline, contamination=0.02, n_estimators=20, created_by_user_id=None)
    second = ml_service.train(baseline, contamination=0.05, n_estimators=20, created_by_user_id=None)

    assert (first.version, second.version) == (1, 2)
    assert [m.is_active for m in ml_service.list_models(baseline)] == [True, False]

    ml_service.activate(baseline, first)

    assert ml_service.get_active_model(baseline)[0].id == first.id


def test_a_trained_model_flags_a_port_scan(baseline, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "ml_model_dir", tmp_path)
    ml_service.train(baseline, contamination=0.02, n_estimators=50, created_by_user_id=None)
    scan = build_scenario("port_scanning", random.Random(5), utc_now())
    events = ingest_events(baseline, [e.raw for e in scan]).accepted

    results = ml_service.detect_anomalies(baseline, events)

    assert results
    result = results[0]
    assert result.source_type == AlertSource.ML_ANOMALY
    assert result.severity in (AlertSeverity.LOW, AlertSeverity.MEDIUM)  # unusual is not "critical"
    assert result.mitre_techniques == []
    assert result.details["top_features"][0]["z_score"] > 0
    assert "not necessarily malicious" in result.description


def test_nothing_is_scored_without_an_active_model(db_session, raw_event):
    events = ingest_events(db_session, [raw_event("file_access", source_ip="10.0.1.11")]).accepted

    assert ml_service.detect_anomalies(db_session, events) == []


# ---- the pure maths


def test_evaluation_counts_and_ranks_correctly():
    metrics = evaluate_predictions(
        ["benign", "benign", "brute_force_login", "brute_force_login"],
        [False, True, True, False],
        [-0.4, -0.6, -0.7, -0.45],
    )

    assert (metrics["true_positives"], metrics["false_positives"]) == (1, 1)
    assert (metrics["true_negatives"], metrics["false_negatives"]) == (1, 1)
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == 0.5
    assert metrics["false_positive_rate"] == 0.5
    assert metrics["per_scenario"]["brute_force_login"]["recall"] == 0.5
    assert metrics["roc_auc"] == 0.75


def test_explanations_list_features_above_their_normal_level():
    matrix = np.random.default_rng(0).normal(size=(200, 3))
    model = ml_model.train_model(matrix, ["a", "b", "c"], contamination=0.05, n_estimators=20)

    top = ml_model.explain(model, [10.0, 0.0, 0.0])

    assert top[0]["feature"] == "a" and top[0]["z_score"] > 0