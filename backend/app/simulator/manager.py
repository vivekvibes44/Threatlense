import logging
import random
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.event_bus import SIMULATION_UPDATED, bus
from app.db.database import SessionLocal
from app.db.types import utc_now
from app.models.audit_log import AuditOutcome
from app.models.simulation_run import SimulationMode, SimulationRun, SimulationStatus
from app.models.user import User
from app.services.audit import SIMULATION_START, SIMULATION_STOP, record_event
from app.services.ingestion import ingest_events, prune_events
from app.services.pipeline import process_events
from app.simulator.generator import SimEvent, backfill_batches, benign_events
from app.simulator import unsw
from app.simulator.scenarios import SCENARIO_KEYS, build_scenario

logger = logging.getLogger(__name__)

DEFAULT_CONFIG: dict[str, Any] = {
    "interval_seconds": 1.0,
    "events_per_tick": 5,
    "attack_probability": 0.02,  # chance per tick that a random run starts an attack
    "max_events": 2000,
    "max_duration_seconds": 600,
    "backfill_minutes": 0,
    "backfill_events_per_minute": 20,
    "seed": None,
}
# Above this rate ordinary behaviour alone would start to look like an attack.
MAX_BENIGN_RATE_PER_SECOND = 10
SCENARIO_EVENTS_PER_TICK = 4
STOP_JOIN_TIMEOUT_SECONDS = 5.0


class SimulationError(ValueError):
    """The simulation request cannot be carried out."""


class SimulationLimitError(SimulationError):
    """Too many simulations are already running."""


def build_config(requested: Mapping[str, Any], mode: SimulationMode) -> dict[str, Any]:
    """Merge a request with the defaults and clamp every value to the configured limits."""
    settings = get_settings()
    config = dict(DEFAULT_CONFIG)
    if mode == SimulationMode.SCENARIO:
        config["events_per_tick"] = 2  # a trickle of ordinary traffic around the attack
        config["attack_probability"] = 0.0
    for key in DEFAULT_CONFIG:
        if requested.get(key) is not None:
            config[key] = requested[key]

    interval = min(
        max(float(config["interval_seconds"]), settings.simulation_min_interval_seconds), 60.0
    )
    rate_cap = min(
        settings.simulation_max_events_per_tick, max(1, int(MAX_BENIGN_RATE_PER_SECOND * interval))
    )
    max_events = min(max(int(config["max_events"]), 1), settings.simulation_max_events_per_run)
    per_minute = min(max(int(config["backfill_events_per_minute"]), 1), 60)
    minutes = min(max(int(config["backfill_minutes"]), 0), 240, max_events // per_minute)

    config.update(
        interval_seconds=interval,
        events_per_tick=min(max(int(config["events_per_tick"]), 0), rate_cap),
        attack_probability=min(max(float(config["attack_probability"]), 0.0), 0.5),
        max_events=max_events,
        max_duration_seconds=min(max(int(config["max_duration_seconds"]), 10), 3600),
        backfill_minutes=minutes,
        backfill_events_per_minute=per_minute,
        seed=int(config["seed"]) if config["seed"] is not None else None,
    )
    return config


def list_runs(
    db: Session, *, status: SimulationStatus | None, limit: int, offset: int
) -> tuple[list[SimulationRun], int]:
    conditions = [SimulationRun.status == status] if status is not None else []
    total = db.scalar(select(func.count()).select_from(SimulationRun).where(*conditions)) or 0
    rows = db.scalars(
        select(SimulationRun)
        .where(*conditions)
        .order_by(SimulationRun.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows), total


def get_run(db: Session, run_id: int) -> SimulationRun | None:
    return db.get(SimulationRun, run_id)


def mark_orphaned_runs(db: Session) -> int:
    """After a restart, runs still marked running were interrupted. Mark them failed."""
    orphans = list(
        db.scalars(select(SimulationRun).where(SimulationRun.status == SimulationStatus.RUNNING))
    )
    for run in orphans:
        run.status = SimulationStatus.FAILED
        run.ended_at = utc_now()
        run.error_message = "Interrupted by an application restart."
    if orphans:
        db.commit()
    return len(orphans)


class _Handle:
    def __init__(self, thread: threading.Thread, stop_event: threading.Event) -> None:
        self.thread = thread
        self.stop_event = stop_event


class SimulationManager:
    """Starts, stops and supervises simulation threads, within the configured limits."""

    def __init__(self, session_factory: Callable[[], Session] = SessionLocal) -> None:
        self._session_factory = session_factory
        self._lock = threading.Lock()
        self._handles: dict[int, _Handle] = {}

    def active_count(self) -> int:
        with self._lock:
            self._forget_finished()
            return len(self._handles)

    def _forget_finished(self) -> None:
        for run_id in [rid for rid, handle in self._handles.items() if not handle.thread.is_alive()]:
            del self._handles[run_id]

    def start(
        self,
        db: Session,
        *,
        mode: SimulationMode,
        scenario: str | None,
        requested_config: Mapping[str, Any],
        actor: User,
        ip_address: str | None,
    ) -> SimulationRun:
        if mode == SimulationMode.SCENARIO and scenario not in (*SCENARIO_KEYS, *unsw.keys()):
            raise SimulationError("Unknown scenario")
        config = build_config(requested_config, mode)

        with self._lock:
            self._forget_finished()
            if len(self._handles) >= get_settings().simulation_max_concurrent_runs:
                raise SimulationLimitError(
                    "The maximum number of simulations is already running. Stop one first."
                )
            run = SimulationRun(
                mode=mode,
                scenario=scenario if mode == SimulationMode.SCENARIO else None,
                status=SimulationStatus.RUNNING,
                started_by_user_id=actor.id,
                config=config,
            )
            db.add(run)
            db.commit()

            stop_event = threading.Event()
            thread = threading.Thread(
                target=self._run_loop,
                args=(run.id, stop_event),
                name=f"simulation-{run.id}",
                daemon=True,
            )
            self._handles[run.id] = _Handle(thread, stop_event)
            thread.start()

        record_event(
            db,
            action=SIMULATION_START,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            target_type="simulation",
            target_id=str(run.id),
            ip_address=ip_address,
            details={"mode": mode.value, "scenario": run.scenario},
        )
        bus.publish(SIMULATION_UPDATED, {"id": run.id, "status": run.status.value})
        return run

    def stop(
        self, db: Session, run: SimulationRun, *, actor: User, ip_address: str | None
    ) -> SimulationRun:
        if run.status != SimulationStatus.RUNNING:
            raise SimulationError("The simulation is not running")

        with self._lock:
            handle = self._handles.get(run.id)
        if handle is None:  # marked running but nothing is running it
            run.status = SimulationStatus.STOPPED
            run.ended_at = utc_now()
            db.commit()
        else:
            handle.stop_event.set()
            handle.thread.join(timeout=STOP_JOIN_TIMEOUT_SECONDS)
            db.refresh(run)

        record_event(
            db,
            action=SIMULATION_STOP,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            target_type="simulation",
            target_id=str(run.id),
            ip_address=ip_address,
        )
        return run

    def shutdown(self) -> None:
        """Stop every simulation (used when the application shuts down)."""
        with self._lock:
            handles = list(self._handles.values())
        for handle in handles:
            handle.stop_event.set()
        for handle in handles:
            handle.thread.join(timeout=STOP_JOIN_TIMEOUT_SECONDS)

    # ------------------------------------------------------------------ worker

    def _backfill(
        self, db: Session, run: SimulationRun, rng: random.Random, stop_event: threading.Event
    ) -> int:
        """Load ordinary history. It is stored but not run through detection."""
        config = run.config
        if config["backfill_minutes"] <= 0:
            return 0
        total = 0
        for batch in backfill_batches(
            rng, utc_now(), config["backfill_minutes"], config["backfill_events_per_minute"]
        ):
            result = ingest_events(
                db,
                [item.raw for item in batch],
                simulation_run_id=run.id,
                labels=[item.label for item in batch],
            )
            total += len(result.accepted)
            run.events_generated = total
            db.commit()
            if stop_event.is_set():
                break
        return total

    def _run_loop(self, run_id: int, stop_event: threading.Event) -> None:
        settings = get_settings()
        status = SimulationStatus.COMPLETED
        error: str | None = None

        with self._session_factory() as db:
            try:
                run = db.get(SimulationRun, run_id)
                if run is None:
                    return
                config = run.config
                rng = random.Random(config.get("seed"))
                queue: deque[SimEvent] = deque()
                generated = self._backfill(db, run, rng, stop_event)
                alerts_total = 0

                if run.mode == SimulationMode.SCENARIO and run.scenario:
                    queue.extend(build_scenario(run.scenario, rng, utc_now()))
                history_only = (
                    run.mode == SimulationMode.RANDOM
                    and config["events_per_tick"] == 0
                    and config["attack_probability"] == 0
                )

                deadline = time.monotonic() + config["max_duration_seconds"]
                ticks = 0
                while not history_only and not stop_event.is_set():
                    tick_started = time.monotonic()
                    batch = benign_events(rng, utc_now(), config["events_per_tick"])
                    if (
                        run.mode == SimulationMode.RANDOM
                        and not queue
                        and rng.random() < config["attack_probability"]
                    ):
                        queue.extend(build_scenario(rng.choice((*SCENARIO_KEYS, *unsw.keys())), rng, utc_now()))
                    for _ in range(min(unsw.burst(queue, SCENARIO_EVENTS_PER_TICK), len(queue))):
                        batch.append(queue.popleft())
                    batch = batch[: max(0, config["max_events"] - generated)]

                    if batch:
                        result = ingest_events(
                            db,
                            [item.raw for item in batch],
                            simulation_run_id=run_id,
                            labels=[item.label for item in batch],
                        )
                        generated += len(result.accepted)
                        alerts_total += process_events(db, result.accepted).alerts_created

                    run.events_generated = generated
                    run.alerts_generated = alerts_total
                    db.commit()
                    bus.publish(
                        SIMULATION_UPDATED,
                        {"id": run_id, "status": "running", "events_generated": generated},
                    )

                    ticks += 1
                    if ticks % 20 == 0:
                        prune_events(db, settings.max_stored_events)
                    if generated >= config["max_events"]:
                        break
                    if run.mode == SimulationMode.SCENARIO and not queue:
                        break
                    if time.monotonic() >= deadline:
                        break
                    stop_event.wait(max(0.0, config["interval_seconds"] - (time.monotonic() - tick_started)))
                else:
                    # The loop ended because a stop was requested (or it was history-only).
                    if stop_event.is_set():
                        status = SimulationStatus.STOPPED
            except Exception:  # noqa: BLE001 - a crashed run must be recorded, not lost
                logger.exception("Simulation %s failed", run_id)
                db.rollback()
                status = SimulationStatus.FAILED
                error = "The simulation stopped because of an internal error."
            finally:
                self._finish(db, run_id, status, error)

    def _finish(
        self, db: Session, run_id: int, status: SimulationStatus, error: str | None
    ) -> None:
        try:
            run = db.get(SimulationRun, run_id)
            if run is None:
                return
            run.status = status
            run.ended_at = utc_now()
            run.error_message = error
            db.commit()
            bus.publish(
                SIMULATION_UPDATED,
                {"id": run_id, "status": status.value, "events_generated": run.events_generated},
            )
        except Exception:  # noqa: BLE001
            logger.exception("Could not record the end of simulation %s", run_id)


simulation_manager = SimulationManager()