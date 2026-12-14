from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent
from app.services.normalization import EventValidationError, normalize_event

MAX_BATCH_SIZE = 1000


@dataclass(frozen=True)
class RejectedEvent:
    index: int  # position in the submitted batch
    errors: list[str]


@dataclass(frozen=True)
class IngestResult:
    accepted: list[SecurityEvent]
    rejected: list[RejectedEvent]


def ingest_event(
    db: Session,
    raw: Any,
    *,
    simulation_run_id: int | None = None,
    sim_label: str | None = None,
) -> SecurityEvent:
    """Normalize and store one event. Raises EventValidationError if it is malformed."""
    event = normalize_event(raw)
    event.simulation_run_id = simulation_run_id
    event.sim_label = sim_label
    db.add(event)
    db.commit()
    return event


def ingest_events(
    db: Session,
    raw_events: Sequence[Any],
    *,
    simulation_run_id: int | None = None,
    labels: Sequence[str | None] | None = None,
) -> IngestResult:
    """Normalize and store a batch. Malformed events are reported, not stored.

    All valid events are saved in one transaction, which is much cheaper than
    one transaction per event. `labels` (simulator ground truth) must line up
    with `raw_events` when given.
    """
    if len(raw_events) > MAX_BATCH_SIZE:
        raise ValueError(f"A batch can contain at most {MAX_BATCH_SIZE} events")
    if labels is not None and len(labels) != len(raw_events):
        raise ValueError("labels must have one entry per event")

    accepted: list[SecurityEvent] = []
    rejected: list[RejectedEvent] = []
    for index, raw in enumerate(raw_events):
        try:
            event = normalize_event(raw)
        except EventValidationError as exc:
            rejected.append(RejectedEvent(index=index, errors=exc.errors))
            continue
        event.simulation_run_id = simulation_run_id
        event.sim_label = labels[index] if labels is not None else None
        accepted.append(event)

    db.add_all(accepted)
    db.commit()
    return IngestResult(accepted=accepted, rejected=rejected)


def prune_events(db: Session, max_events: int) -> int:
    """Delete the oldest events beyond the cap. Returns how many were removed."""
    if max_events < 0:
        raise ValueError("max_events cannot be negative")

    cutoff_id = db.scalar(
        select(SecurityEvent.id)
        .order_by(SecurityEvent.id.desc())
        .offset(max_events)
        .limit(1)
    )

    if cutoff_id is None:
        return 0

    result = db.execute(
        delete(SecurityEvent)
        .where(SecurityEvent.id <= cutoff_id)
        .execution_options(synchronize_session=False)
    )

    deleted_count = getattr(result, "rowcount", 0) or 0

    db.commit()

    return deleted_count