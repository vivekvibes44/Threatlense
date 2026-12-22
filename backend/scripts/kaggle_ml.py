"""Train the anomaly model on UNSW-NB15, or replay unseen traffic into the app."""

import argparse
import csv
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import numpy as np
from sqlalchemy import func, select, update

import app.models  # noqa: F401  (registers the database models)
from app.core.config import get_settings
from app.db.database import SessionLocal
from app.detection.ml import model as ml_model
from app.detection.ml.evaluation import evaluate_predictions
from app.detection.ml.features import FEATURE_NAMES, build_windows
from app.models.ml_model_metadata import MLModelMetadata
from app.models.security_event import BENIGN_LABEL, EventType
from app.models.user import User  # noqa: F401
from app.services.ingestion import ingest_events
from app.services.pipeline import process_events


@dataclass(slots=True)
class Flow:
    """One network flow, shaped like an event so the app's feature code accepts it."""

    id: int
    timestamp: datetime
    source_ip: str
    source_port: int | None
    destination_ip: str
    destination_port: int | None
    bytes_sent: int
    attack: str | None

    event_type = EventType.NETWORK_CONNECTION
    username = None

    @property
    def normalized_details(self):
        return {"bytes_sent": self.bytes_sent}


def port(text):
    try:
        value = int(text.strip(), 0)
    except ValueError:
        return None
    return value if 1 <= value <= 65535 else None


def number(text):
    try:
        return int(text.strip())
    except ValueError:
        return None


def read_flows(paths):
    flows = []
    for path in paths:
        print(f"Reading {path} ...")
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as handle:
            for row in csv.reader(handle):
                if len(row) < 49:
                    continue
                timestamp = number(row[28])
                if timestamp is None:
                    continue
                attack = sys.intern(row[47].strip() or "attack") if row[48].strip() == "1" else None
                flows.append(Flow(
                    len(flows) + 1, datetime.fromtimestamp(timestamp, UTC),
                    sys.intern(row[0].strip()), port(row[1]), sys.intern(row[2].strip()),
                    port(row[3]), number(row[7]) or 0, attack,
                ))
    if not flows:
        sys.exit("No rows read. Use the raw UNSW-NB15_1..4.csv files (49 columns).")
    print(f"{len(flows):,} flows, {sum(1 for f in flows if f.attack):,} of them attacks")
    return flows


def train(paths, contamination, trees):
    settings = get_settings()
    flows = read_flows(paths)
    attacks = {f.id: f.attack for f in flows if f.attack}
    windows = build_windows(flows, settings.ml_window_seconds)  # sorted by time
    off_hours = FEATURE_NAMES.index("off_hours_ratio")
    labels = []
    for window in windows:
        window.values[off_hours] = 0.0  # capture hour is not a real signal in this dataset
        found = Counter(attacks[i] for i in window.event_ids if i in attacks)
        labels.append(found.most_common(1)[0][0] if found else BENIGN_LABEL)

    benign = [w for w, label in zip(windows, labels) if label == BENIGN_LABEL]
    training = benign[: int(len(benign) * 0.7)]
    if len(training) < ml_model.MIN_TRAINING_WINDOWS:
        sys.exit("Not enough normal windows to train.")
    trained = ml_model.train_model(
        np.array([w.values for w in training]), FEATURE_NAMES,
        contamination=contamination, n_estimators=trees,
    )

    cutoff = training[-1].window_start
    held_out = [
        (w, label) for w, label in zip(windows, labels)
        if label != BENIGN_LABEL or w.window_start > cutoff
    ]
    scores = [float(s) for s in ml_model.score(trained, np.array([w.values for w, _ in held_out]))]
    flagged = [ml_model.is_anomaly(trained, s) for s in scores]
    metrics = evaluate_predictions([label for _, label in held_out], flagged, scores)

    with SessionLocal() as db:
        version = (db.scalar(select(func.max(MLModelMetadata.version))) or 0) + 1
        filename = f"isolation_forest_v{version}.joblib"
        ml_model.save_model(trained, settings.ml_model_dir / filename)
        db.execute(update(MLModelMetadata).values(is_active=False))
        db.add(MLModelMetadata(
            name="Isolation Forest (UNSW-NB15)", algorithm="isolation_forest", version=version,
            training_windows=len(training), feature_names=list(FEATURE_NAMES),
            parameters={
                "contamination": contamination, "n_estimators": trees,
                "window_seconds": settings.ml_window_seconds,
                "training_cutoff": cutoff.isoformat(), "random_state": 42, "source": "UNSW-NB15",
            },
            baseline_stats={"means": trained.baseline_means, "stds": trained.baseline_stds},
            score_threshold=trained.score_threshold, metrics=metrics,
            artifact_filename=filename, is_active=True, created_by_user_id=None,
        ))
        db.commit()
    print(f"\nSaved and activated version {version}, trained on {len(training):,} windows")
    print(metrics)


def replay(paths, limit):
    flows = sorted(read_flows(paths), key=lambda f: f.timestamp)
    first_attack = next((i for i, f in enumerate(flows) if f.attack), 0)
    chosen = flows[max(0, first_attack - limit // 4):][:limit]
    gap = (datetime.now(UTC) - chosen[-1].timestamp).total_seconds()
    shift = timedelta(seconds=int(gap // 60) * 60)
    raws = [
        {
            "event_type": "network_connection",
            "timestamp": (f.timestamp + shift).isoformat(),
            "source_ip": f.source_ip, "source_port": f.source_port,
            "destination_ip": f.destination_ip, "destination_port": f.destination_port,
            "details": {"bytes_sent": f.bytes_sent},
        }
        for f in chosen
    ]
    with SessionLocal() as db:
        stored = 0
        for start in range(0, len(raws), 1000):
            accepted = ingest_events(db, raws[start:start + 1000]).accepted
            process_events(db, accepted)
            db.commit()
            stored += len(accepted)
            print(f"Replayed {stored:,} events")


def score_unseen(paths):
    """Score the active model on files it was not trained on. Saves nothing."""
    from app.detection.ml import service

    with SessionLocal() as db:
        metadata = db.scalar(select(MLModelMetadata).where(MLModelMetadata.is_active))
        if metadata is None:
            sys.exit("No active trained model found.")
        trained = service._load(metadata)
    if trained is None:
        sys.exit("No active trained model found.")
    flows = read_flows(paths)
    attacks = {f.id: f.attack for f in flows if f.attack}
    windows = build_windows(flows, get_settings().ml_window_seconds)
    off_hours = FEATURE_NAMES.index("off_hours_ratio")
    labels = []
    for window in windows:
        window.values[off_hours] = 0.0
        found = Counter(attacks[i] for i in window.event_ids if i in attacks)
        labels.append(found.most_common(1)[0][0] if found else BENIGN_LABEL)
    scores = [float(s) for s in ml_model.score(trained, np.array([w.values for w in windows]))]
    flagged = [ml_model.is_anomaly(trained, s) for s in scores]
    print(f"\nVersion {metadata.version} on unseen data:")
    print(evaluate_predictions(labels, flagged, scores))

parser = argparse.ArgumentParser()
parser.add_argument("command", choices=["train", "replay", "test"])
parser.add_argument("files", nargs="+")
parser.add_argument("--contamination", type=float, default=0.02)
parser.add_argument("--trees", type=int, default=100)
parser.add_argument("--limit", type=int, default=3000)
args = parser.parse_args()
if args.command == "train":
    train(args.files, args.contamination, args.trees)
else:
    replay(args.files, args.limit) if args.command == "replay" else score_unseen(args.files)