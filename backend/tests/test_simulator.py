import random

import pytest
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.types import utc_now
from app.detection.engine import run_rules
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.security_event import BENIGN_LABEL, SecurityEvent
from app.models.simulation_run import SimulationMode, SimulationRun, SimulationStatus
from app.services.ingestion import ingest_events
from app.services.normalization import normalize_event
from app.simulator.generator import backfill_batches, benign_events
from app.simulator.manager import (
    SimulationError,
    SimulationLimitError,
    build_config,
    mark_orphaned_runs,
)
from app.simulator.scenarios import SCENARIO_INFO, SCENARIO_KEYS, build_scenario


# ---- scenarios and ordinary traffic


@pytest.mark.parametrize("key", SCENARIO_KEYS)
def test_scenario_events_are_valid_past_events_with_honest_labels(key):
    now = utc_now()

    events = build_scenario(key, random.Random(1), now)

    labels = {event.label for event in events}
    assert key in labels and labels <= {key, BENIGN_LABEL}
    for event in events:
        stored = normalize_event(event.raw, now=now)
        assert stored.timestamp <= now


@pytest.mark.parametrize("key", SCENARIO_KEYS)
def test_each_scenario_is_detected_by_its_rule(key, seeded_db):
    events = build_scenario(key, random.Random(1), utc_now())

    stored = ingest_events(
        seeded_db, [e.raw for e in events], labels=[e.label for e in events]
    ).accepted
    fired = {rule.rule_key for rule, _ in run_rules(seeded_db, stored)}

    assert len(stored) == len(events)
    assert set(SCENARIO_INFO[key]["expected_rules"]) <= fired


def test_ordinary_traffic_raises_no_alerts(seeded_db):
    rng = random.Random(2)
    accepted = []
    for batch in backfill_batches(rng, utc_now(), minutes=30, per_minute=20):
        accepted += ingest_events(
            seeded_db, [e.raw for e in batch], labels=[e.label for e in batch]
        ).accepted

    assert len(accepted) == 600
    assert run_rules(seeded_db, accepted) == []


def test_ordinary_events_are_valid_and_labelled_benign():
    now = utc_now()

    events = benign_events(random.Random(4), now, 100)

    assert len(events) == 100
    assert {event.label for event in events} == {BENIGN_LABEL}
    for event in events:
        normalize_event(event.raw, now=now)


# ---- configuration


def test_requested_values_are_clamped_to_the_limits():
    settings = get_settings()

    config = build_config(
        {"events_per_tick": 500, "interval_seconds": 0.001, "max_events": 10**9,
         "backfill_minutes": 9999, "attack_probability": 5},
        SimulationMode.RANDOM,
    )

    assert config["interval_seconds"] == settings.simulation_min_interval_seconds
    assert config["events_per_tick"] <= 10 * config["interval_seconds"]  # at most 10 events/second
    assert config["max_events"] == settings.simulation_max_events_per_run
    assert config["backfill_minutes"] <= 240
    assert config["attack_probability"] == 0.5


def test_scenario_mode_runs_with_a_light_background():
    config = build_config({}, SimulationMode.SCENARIO)

    assert config["events_per_tick"] == 2 and config["attack_probability"] == 0


# ---- running simulations


def run_finished(db, run):
    db.rollback()
    db.refresh(run)
    return run.status != SimulationStatus.RUNNING


def test_a_scenario_run_records_events_alerts_and_an_incident(
    seeded_db, sim_manager, make_user, wait_until
):
    nina = make_user("nina")

    run = sim_manager.start(
        seeded_db, mode=SimulationMode.SCENARIO, scenario="brute_force_login",
        requested_config={"interval_seconds": 0.2, "seed": 7}, actor=nina, ip_address=None,
    )

    assert wait_until(lambda: run_finished(seeded_db, run))
    assert run.status == SimulationStatus.COMPLETED and run.error_message is None
    assert run.events_generated > 12
    assert seeded_db.scalar(select(func.count()).select_from(Alert)) >= 1
    assert seeded_db.scalar(select(func.count()).select_from(Incident)) >= 1
    labelled = seeded_db.scalar(
        select(func.count()).select_from(SecurityEvent)
        .where(SecurityEvent.sim_label == "brute_force_login")
    )
    assert labelled >= 12
    assert seeded_db.scalar(
        select(func.count()).select_from(SecurityEvent)
        .where(SecurityEvent.simulation_run_id != run.id)
    ) == 0


def test_a_random_run_can_be_stopped(seeded_db, sim_manager, make_user, wait_until, audit_entries):
    nina = make_user("nina")
    run = sim_manager.start(
        seeded_db, mode=SimulationMode.RANDOM, scenario=None,
        requested_config={"interval_seconds": 0.2, "events_per_tick": 2, "attack_probability": 0},
        actor=nina, ip_address=None,
    )
    assert wait_until(lambda: (seeded_db.rollback(), seeded_db.refresh(run), run.events_generated > 0)[2])

    stopped = sim_manager.stop(seeded_db, run, actor=nina, ip_address=None)

    assert stopped.status == SimulationStatus.STOPPED and stopped.ended_at is not None
    assert len(audit_entries("simulation.start")) == 1
    assert len(audit_entries("simulation.stop")) == 1


def test_only_the_configured_number_of_runs_may_be_active(seeded_db, sim_manager, make_user):
    nina = make_user("nina")
    config = {"interval_seconds": 0.2, "events_per_tick": 1, "attack_probability": 0}
    first = sim_manager.start(
        seeded_db, mode=SimulationMode.RANDOM, scenario=None,
        requested_config=config, actor=nina, ip_address=None,
    )

    with pytest.raises(SimulationLimitError):
        sim_manager.start(
            seeded_db, mode=SimulationMode.RANDOM, scenario=None,
            requested_config=config, actor=nina, ip_address=None,
        )

    sim_manager.stop(seeded_db, first, actor=nina, ip_address=None)


def test_a_history_run_loads_ordinary_events_without_alerts(
    seeded_db, sim_manager, make_user, wait_until
):
    nina = make_user("nina")

    run = sim_manager.start(
        seeded_db, mode=SimulationMode.RANDOM, scenario=None,
        requested_config={"backfill_minutes": 10, "backfill_events_per_minute": 20,
                          "events_per_tick": 0, "attack_probability": 0, "seed": 1},
        actor=nina, ip_address=None,
    )

    assert wait_until(lambda: run_finished(seeded_db, run))
    assert run.status == SimulationStatus.COMPLETED and run.events_generated == 200
    benign = seeded_db.scalar(
        select(func.count()).select_from(SecurityEvent).where(SecurityEvent.sim_label == BENIGN_LABEL)
    )
    assert benign == 200
    assert seeded_db.scalar(select(func.count()).select_from(Alert)) == 0


def test_an_unknown_scenario_is_refused(seeded_db, sim_manager, make_user):
    with pytest.raises(SimulationError):
        sim_manager.start(
            seeded_db, mode=SimulationMode.SCENARIO, scenario="nonsense",
            requested_config={}, actor=make_user("nina"), ip_address=None,
        )


def test_interrupted_runs_are_marked_failed_after_a_restart(db_session):
    db_session.add(
        SimulationRun(mode=SimulationMode.RANDOM, status=SimulationStatus.RUNNING, config={})
    )
    db_session.commit()

    assert mark_orphaned_runs(db_session) == 1

    run = db_session.scalars(select(SimulationRun)).one()
    assert run.status == SimulationStatus.FAILED and run.ended_at is not None
    assert "restart" in run.error_message