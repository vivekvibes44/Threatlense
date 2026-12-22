"""Write every stored model training run to logs/training_log.txt."""

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

import app.models  # noqa: F401
from app.db.database import SessionLocal
from app.models.ml_model_metadata import MLModelMetadata

IST = timezone(timedelta(hours=5, minutes=30), "IST")


def ist(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")


lines = ["ThreatLens AI - model training log (times in IST)", ""]
with SessionLocal() as db:
    for m in db.scalars(select(MLModelMetadata).order_by(MLModelMetadata.version)):
        metrics = dict(m.metrics or {})
        categories = metrics.pop("per_scenario", {})
        lines += [
            f"=== Version {m.version}: {m.name} {'(ACTIVE)' if m.is_active else ''}",
            f"Trained at       : {ist(m.trained_at)}",
            f"Training windows : {m.training_windows}",
            f"Score threshold  : {m.score_threshold:.4f}",
            f"Model file       : ml_models/{m.artifact_filename}",
            f"Parameters       : {json.dumps({**m.parameters, 'training_cutoff': ist(m.parameters['training_cutoff'])})}",
            "Metrics:",
            *[f"  {name}: {value}" for name, value in metrics.items()],
        ]
        if categories:
            lines.append("Per attack category:")
            lines += [
                f"  {name}: {c['detected']}/{c['windows']} caught (recall {c['recall']})"
                for name, c in categories.items()
            ]
        lines.append("")

path = Path("logs/training_log.txt")
path.parent.mkdir(exist_ok=True)
path.write_text("\n".join(lines), encoding="utf-8")
print(f"Wrote {path.resolve()}")