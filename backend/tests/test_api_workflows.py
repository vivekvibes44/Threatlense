import random
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models.alert import AlertSource
from app.models.enums import AlertSeverity
from app.models.user import User
from app.services.ingestion import ingest_events
from app.simulator.generator import backfill_batches
from app.simulator.scenarios import SCENARIO_INFO


def user_id(db, username):
    return db.scalar(select(User.id).where(User.username == username))


# ----------------------------------------------------------------- events

def test_events_can_be_listed_filtered_and_paged(admin_client, db_session, raw_event):
    raws = [
        raw_event("login_failure", seconds_ago=30 - i, source_ip="203.0.113.150", username="admin")
        for i in range(3)
    ]
    raws.append(raw_event("file_access", seconds_ago=1, username="bob"))
    events = ingest_events(db_session, raws).accepted

    everything = admin_client.get("/api/events").json()
    assert (everything["total"], everything["limit"], everything["offset"]) == (4, 50, 0)
    assert "sim_label" not in everything["items"][0]
    assert admin_client.get("/api/events", params={"event_type": "login_failure"}).json()["total"] == 3
    assert admin_client.get("/api/events", params={"username": "BOB"}).json()["total"] == 1
    page = admin_client.get("/api/events", params={"limit": 2, "offset": 1}).json()
    assert (len(page["items"]), page["total"]) == (2, 4)
    assert admin_client.get("/api/events", params={"after_id": events[1].id}).json()["total"] == 2
    oldest = admin_client.get("/api/events", params={"order": "oldest"}).json()["items"][0]
    assert oldest["id"] == events[0].id


def test_an_event_shows_its_payload_and_the_alerts_it_triggered(admin_client, incident_factory):
    _, alert, events = incident_factory()

    detail = admin_client.get(f"/api/events/{events[0].id}").json()

    assert detail["raw_event"]["username"] == "admin"
    assert [a["id"] for a in detail["alerts"]] == [alert.id]
    assert "sim_label" not in detail


def test_an_administrator_can_ingest_events_and_gets_a_report(admin_client, raw_event):
    good = [
        raw_event(
            "login_failure", seconds_ago=10 - i * 0.5, source_ip="203.0.113.150",
            destination_ip="10.0.0.5", username="admin", asset_id="srv-web-01",
        )
        for i in range(5)
    ]

    response = admin_client.post("/api/events/ingest", json={"events": [*good, {"event_type": "bogus"}]})

    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 5
    assert [item["index"] for item in body["rejected"]] == [5]
    assert body["alerts_created"] == 1 and body["incidents_created"] == 1


def test_a_batch_over_the_limit_is_refused(admin_client):
    assert admin_client.post("/api/events/ingest", json={"events": [{}] * 1001}).status_code == 422


# ----------------------------------------------------------------- alerts

def test_alerts_are_listed_with_filters_and_their_incident(admin_client, incident_factory, alert_factory):
    incident, alert, _ = incident_factory(severity=AlertSeverity.CRITICAL)
    alert_factory(severity=AlertSeverity.LOW, source_ip="198.51.100.9", source_type=AlertSource.ML_ANOMALY)

    body = admin_client.get("/api/alerts", params={"sort_by": "severity"}).json()

    assert body["total"] == 2
    assert body["items"][0]["id"] == alert.id and body["items"][0]["incident_id"] == incident.id
    assert body["items"][1]["incident_id"] is None
    assert admin_client.get("/api/alerts", params={"source_type": "ml_anomaly"}).json()["total"] == 1
    assert admin_client.get("/api/alerts", params={"severity": "critical", "status": "new"}).json()["total"] == 1


def test_an_alert_detail_includes_events_and_observed_techniques(admin_client, incident_factory):
    _, alert, _ = incident_factory()

    detail = admin_client.get(f"/api/alerts/{alert.id}").json()

    assert len(detail["events"]) == 3
    assert [t["id"] for t in detail["observed_mitre"]] == ["T1110"]
    assert detail["analyst_confirmed"] is False
    assert len(admin_client.get(f"/api/alerts/{alert.id}/events").json()) == 3


def test_an_analyst_can_acknowledge_and_confirm_an_alert(analyst_client, alert_factory, audit_entries):
    alert = alert_factory()

    ack = analyst_client.patch(f"/api/alerts/{alert.id}/status", json={"status": "acknowledged"})
    assert ack.status_code == 200 and ack.json()["status"] == "acknowledged"

    confirmed = analyst_client.post(f"/api/alerts/{alert.id}/confirm").json()
    assert confirmed["analyst_confirmed"] is True
    assert audit_entries("alert.confirm")[0].actor_username == "nina"


def test_an_invalid_alert_transition_is_a_conflict(analyst_client, alert_factory):
    alert = alert_factory()
    assert analyst_client.patch(f"/api/alerts/{alert.id}/status", json={"status": "resolved"}).status_code == 200

    again = analyst_client.patch(f"/api/alerts/{alert.id}/status", json={"status": "acknowledged"})

    assert again.status_code == 409


def test_alert_actions_on_unknown_alerts_return_404(analyst_client):
    assert analyst_client.patch("/api/alerts/99999/status", json={"status": "resolved"}).status_code == 404
    assert analyst_client.post("/api/alerts/99999/confirm").status_code == 404
    assert analyst_client.post("/api/alerts/99999/enrich", json={}).status_code == 404


def test_enrichment_adds_local_threat_intelligence(admin_client, alert_factory):
    alert = alert_factory(source_ip="203.0.113.7")

    detail = admin_client.post(f"/api/alerts/{alert.id}/enrich", json={"include_external": False}).json()

    assert detail["enrichment"]["indicators"]["203.0.113.7"]["verdict"] == "malicious"
    assert detail["enrichment"]["external_included"] is False


# -------------------------------------------------------------- incidents

def test_incidents_are_listed_and_shown_in_detail(admin_client, incident_factory):
    incident, alert, _ = incident_factory()

    listing = admin_client.get("/api/incidents").json()
    assert listing["total"] == 1 and listing["items"][0]["alert_count"] == 1
    detail = admin_client.get(f"/api/incidents/{incident.id}").json()
    assert [a["id"] for a in detail["alerts"]] == [alert.id]
    assert [t["id"] for t in detail["observed_mitre"]] == ["T1110"]
    assert detail["investigation_id"] is None
    assert admin_client.get("/api/incidents", params={"source_ip": "203.0.113.7"}).json()["total"] == 1
    assert admin_client.get("/api/incidents", params={"status": "closed"}).json()["total"] == 0


def test_incident_status_and_assignment_change_through_the_api(
    analyst_client, incident_factory, db_session, audit_entries
):
    incident, *_ = incident_factory()
    url = f"/api/incidents/{incident.id}"
    nina = user_id(db_session, "nina")

    ok = analyst_client.patch(url, json={"status": "investigating"})
    assert ok.status_code == 200 and ok.json()["status"] == "investigating"
    assert analyst_client.patch(url, json={"status": "open"}).status_code == 409
    assert analyst_client.patch(url, json={"assigned_to_user_id": nina}).json()["assigned_to_user_id"] == nina
    assert analyst_client.patch(url, json={"assigned_to_user_id": 99999}).status_code == 422
    assert analyst_client.patch(url, json={"assigned_to_user_id": None}).json()["assigned_to_user_id"] is None
    assert audit_entries("incident.update")


# --------------------------------------------------------- investigations

def test_an_analyst_runs_an_investigation(analyst_client, incident_factory):
    incident, _, events = incident_factory()
    opened = analyst_client.post("/api/investigations", json={"incident_id": incident.id})
    assert opened.status_code == 201
    base = f"/api/investigations/{opened.json()['id']}"

    assert analyst_client.post("/api/investigations", json={"incident_id": incident.id}).status_code == 409
    note = analyst_client.post(
        f"{base}/notes",
        json={"content": "Maybe stolen credentials", "note_type": "hypothesis", "mitre_technique": "t1078"},
    )
    assert note.status_code == 201 and note.json()["mitre_technique"] == "T1078"
    assert analyst_client.post(f"{base}/notes", json={"content": "x", "mitre_technique": "T99"}).status_code == 422
    assert analyst_client.post(
        f"{base}/evidence",
        json={"evidence_type": "event", "description": "First failure", "related_record_id": events[0].id},
    ).status_code == 201
    assert analyst_client.post(
        f"{base}/evidence",
        json={"evidence_type": "alert", "description": "No such alert", "related_record_id": 99999},
    ).status_code == 422

    mitre = analyst_client.get(f"{base}/mitre").json()
    assert [t["id"] for t in mitre["observed"]] == ["T1110"]
    assert [h["technique"]["id"] for h in mitre["hypotheses"]] == ["T1078"]
    kinds = {item["kind"] for item in analyst_client.get(f"{base}/timeline").json()}
    assert {"incident", "alert", "event", "hypothesis", "evidence"} <= kinds
    detail = analyst_client.get(base).json()
    assert len(detail["notes"]) == 1 and len(detail["evidence"]) == 1

    assert analyst_client.patch(base, json={"status": "closed"}).status_code == 409  # needs a conclusion
    closed = analyst_client.patch(base, json={"status": "closed", "conclusion": "False alarm"})
    assert closed.status_code == 200 and closed.json()["closed_at"] is not None
    assert analyst_client.post(f"{base}/notes", json={"content": "late"}).status_code == 409
    assert analyst_client.get("/api/investigations", params={"incident_id": incident.id}).json()["total"] == 1


def test_opening_an_investigation_for_an_unknown_incident_is_404(analyst_client):
    assert analyst_client.post("/api/investigations", json={"incident_id": 99999}).status_code == 404


# ------------------------------------------------------ response actions

def test_the_response_workflow_enforces_four_eyes_and_simulation(analyst_client, admin_client, incident_factory):
    incident, *_ = incident_factory()
    created = analyst_client.post(
        "/api/response-actions",
        json={"incident_id": incident.id, "action_type": "block_ip",
              "target": "203.0.113.7", "reason": "Source of the attack"},
    )
    assert created.status_code == 201 and created.json()["status"] == "pending_approval"
    action_id = created.json()["id"]

    assert analyst_client.post(f"/api/response-actions/{action_id}/approve", json={}).status_code == 403
    approved = admin_client.post(f"/api/response-actions/{action_id}/approve", json={"comment": "ok"})

    assert approved.status_code == 200
    body = approved.json()
    assert body["status"] == "executed" and body["decided_by_username"] == "boss"
    assert body["execution_result"]["simulated"] is True
    assert admin_client.post(f"/api/response-actions/{action_id}/approve", json={}).status_code == 409


def test_response_proposals_are_validated(analyst_client, incident_factory):
    incident, *_ = incident_factory()
    body = {"incident_id": incident.id, "action_type": "block_ip", "target": "203.0.113.7", "reason": "Block it"}

    assert analyst_client.post("/api/response-actions", json=body).status_code == 201
    assert analyst_client.post("/api/response-actions", json=body).status_code == 409  # duplicate pending
    unrelated = {**body, "target": "198.51.100.200"}
    assert analyst_client.post("/api/response-actions", json=unrelated).status_code == 422
    assert analyst_client.post("/api/response-actions", json={**body, "incident_id": 99999}).status_code == 404
    assert analyst_client.post("/api/response-actions", json={**body, "action_type": "wipe_disk"}).status_code == 422


def test_a_rejected_action_is_not_executed(analyst_client, admin_client, incident_factory):
    incident, *_ = incident_factory()
    action_id = analyst_client.post(
        "/api/response-actions",
        json={"incident_id": incident.id, "action_type": "block_ip", "target": "203.0.113.7", "reason": "Block it"},
    ).json()["id"]

    rejected = admin_client.post(f"/api/response-actions/{action_id}/reject", json={"comment": "Too early"})

    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    assert admin_client.get("/api/response-actions", params={"status": "rejected"}).json()["total"] == 1
    assert admin_client.get("/api/response-actions", params={"status": "executed"}).json()["total"] == 0


# --------------------------------------------------------- detection rules

def test_rules_are_visible_to_all_but_changeable_only_by_administrators(
    analyst_client, admin_client, audit_entries
):
    rules = analyst_client.get("/api/detection-rules").json()
    assert len(rules) == 7
    assert {"brute_force_login", "port_scanning"} <= {r["rule_key"] for r in rules}
    brute = next(r for r in rules if r["rule_key"] == "brute_force_login")
    url = f"/api/detection-rules/{brute['id']}"

    assert analyst_client.patch(url, json={"enabled": False}).status_code == 403
    changed = admin_client.patch(url, json={"threshold": 8, "parameters": {"note": "tuned"}})
    assert changed.status_code == 200
    assert changed.json()["threshold"] == 8 and changed.json()["parameters"]["note"] == "tuned"
    assert admin_client.patch(url, json={"threshold": 0}).status_code == 422
    assert audit_entries("detection_rule.update")[0].actor_username == "boss"


# ----------------------------------------------------------- anomaly (ML)

def test_anomaly_detection_reports_status_and_refuses_training_without_data(admin_client):
    status = admin_client.get("/api/anomaly-detection/status").json()
    assert status["active_model"] is None
    assert admin_client.get("/api/anomaly-detection/models").json() == []

    refused = admin_client.post("/api/anomaly-detection/train", json={})

    assert refused.status_code == 422 and "enough" in refused.json()["detail"].lower()
    assert admin_client.post("/api/anomaly-detection/models/99999/activate").status_code == 404


def test_an_administrator_can_train_and_evaluate_a_model(admin_client, db_session, tmp_path, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "ml_model_dir", tmp_path)
    for batch in backfill_batches(
        minutes=90, rng=random.Random(5), end=datetime.now(timezone.utc), per_minute=10
    ):
        ingest_events(db_session, [e.raw for e in batch], labels=[e.label for e in batch])

    trained = admin_client.post("/api/anomaly-detection/train", json={"n_estimators": 30})

    assert trained.status_code == 200
    model = trained.json()
    assert model["is_active"] is True and model["metrics"] is not None
    models = admin_client.get("/api/anomaly-detection/models").json()
    assert [m["id"] for m in models] == [model["id"]]
    assert admin_client.post(f"/api/anomaly-detection/models/{model['id']}/activate").status_code == 200
    assert admin_client.get("/api/anomaly-detection/status").json()["active_model"]["id"] == model["id"]


# -------------------------------------------------------- threat intel/MITRE

def test_threat_intelligence_status_indicators_and_lookup(admin_client):
    status = admin_client.get("/api/threat-intelligence/status").json()
    assert status["providers"] == ["local"]

    everything = admin_client.get("/api/threat-intelligence/indicators", params={"limit": 100}).json()
    assert everything["total"] == 16
    assert admin_client.get("/api/threat-intelligence/indicators", params={"reputation": "malicious"}).json()["total"] == 10
    assert admin_client.get("/api/threat-intelligence/indicators", params={"reputation": "suspicious"}).json()["total"] == 6
    assert admin_client.get("/api/threat-intelligence/indicators", params={"indicator_type": "ip"}).json()["total"] == 7
    assert admin_client.get("/api/threat-intelligence/indicators", params={"q": "203.0.113"}).json()["total"] == 3

    hit = admin_client.get("/api/threat-intelligence/lookup", params={"value": "203.0.113.7"}).json()
    assert hit["verdict"] == "malicious" and hit["external_skipped_reason"] is None
    assert admin_client.get("/api/threat-intelligence/lookup", params={"value": "not an indicator!"}).status_code == 422
    external = admin_client.get(
        "/api/threat-intelligence/lookup", params={"value": "8.8.8.8", "include_external": True}
    ).json()
    assert external["external_skipped_reason"]


def test_mitre_endpoints_serve_the_bundled_dataset(admin_client):
    overview = admin_client.get("/api/mitre").json()
    assert len(overview["tactics"]) == 7 and len(overview["techniques"]) == 6
    credential = admin_client.get("/api/mitre/techniques", params={"tactic": "TA0006"}).json()
    assert {t["id"] for t in credential} == {"T1110", "T1110.003"}
    assert admin_client.get("/api/mitre/techniques/T1110").json()["name"]
    assert len(admin_client.get("/api/mitre/mappings", params={"kind": "scenario"}).json()) == 6


# --------------------------------------------------------------- dashboard

def test_dashboard_summarises_current_activity(admin_client, incident_factory):
    incident_factory()

    summary = admin_client.get("/api/dashboard/summary").json()
    assert summary["total_events"] == 3 and summary["open_alerts"] == 1 and summary["open_incidents"] == 1

    timeline = admin_client.get("/api/dashboard/events-timeline").json()
    assert len(timeline) == 12 and sum(bucket["count"] for bucket in timeline) == 3
    trends = admin_client.get("/api/dashboard/incident-trends").json()
    assert len(trends) == 14 and trends[-1]["incidents"] == 1
    kinds = {item["kind"] for item in admin_client.get("/api/dashboard/recent-activity").json()}
    assert {"alert", "incident"} <= kinds
    assert admin_client.get("/api/dashboard/incident-trends", params={"days": 0}).status_code == 422


# --------------------------------------------------------------- assistant

@pytest.fixture
def assistant_on(monkeypatch, fake_provider):
    monkeypatch.setattr("app.ai.service.build_provider", lambda *a, **k: (fake_provider, None))
    return fake_provider


def test_the_assistant_is_disabled_by_default(admin_client, alert_factory):
    status = admin_client.get("/api/assistant/status").json()
    assert status["enabled"] is False and len(status["tasks"]) == 8
    alert = alert_factory()

    response = admin_client.post("/api/assistant/tasks", json={"task": "explain_alert", "alert_id": alert.id})

    assert response.status_code == 503


def test_the_assistant_answers_when_a_provider_is_configured(admin_client, alert_factory, assistant_on):
    alert = alert_factory()

    response = admin_client.post("/api/assistant/tasks", json={"task": "explain_alert", "alert_id": alert.id})

    assert response.status_code == 200
    body = response.json()
    assert body["task"] == "explain_alert" and body["answer"] and "disclaimer" in body
    assert admin_client.post("/api/assistant/tasks", json={"task": "explain_alert", "alert_id": 99999}).status_code == 404
    assert admin_client.post("/api/assistant/tasks", json={"task": "explain_alert"}).status_code == 422


def test_assistant_requests_are_rate_limited_and_failures_are_502(admin_client, alert_factory, assistant_on):
    alert = alert_factory()
    body = {"task": "explain_alert", "alert_id": alert.id}

    for _ in range(10):
        assert admin_client.post("/api/assistant/tasks", json=body).status_code == 200
    assert admin_client.post("/api/assistant/tasks", json=body).status_code == 429


def test_a_failing_provider_returns_502(admin_client, alert_factory, assistant_on):
    assistant_on.fail = True
    alert = alert_factory()

    response = admin_client.post("/api/assistant/tasks", json={"task": "explain_alert", "alert_id": alert.id})

    assert response.status_code == 502


# ------------------------------------------------------------- simulations

def start_scenario(client, **config):
    body = {"mode": "scenario", "scenario": "port_scanning", "interval_seconds": 0.2, "seed": 3, **config}
    return client.post("/api/simulations", json=body)


def test_an_analyst_can_run_a_scenario_through_the_api(analyst_client, use_test_manager, await_run):
    scenarios = analyst_client.get("/api/simulations/scenarios").json()
    assert {s["key"] for s in scenarios} == set(SCENARIO_INFO) and all(s["expected_rules"] for s in scenarios)

    started = start_scenario(analyst_client)
    assert started.status_code == 201 and started.json()["status"] == "running"
    run = await_run(analyst_client, started.json()["id"])

    assert run["status"] == "completed" and run["events_generated"] > 18
    assert analyst_client.get("/api/simulations").json()["total"] == 1
    assert analyst_client.get("/api/simulations", params={"status": "running"}).json()["total"] == 0
    assert analyst_client.post(f"/api/simulations/{run['id']}/stop").status_code == 409
    assert analyst_client.get("/api/alerts", params={"rule_key": "port_scanning"}).json()["total"] == 1


@pytest.mark.parametrize(
    "body",
    [
        {"mode": "scenario"},
        {"mode": "random", "scenario": "brute_force_login"},
        {"mode": "scenario", "scenario": "nonsense"},
        {"mode": "random", "max_events": 0},
        {"mode": "bogus"},
    ],
)
def test_invalid_simulation_requests_are_refused(analyst_client, use_test_manager, body):
    assert analyst_client.post("/api/simulations", json=body).status_code == 422


def test_only_one_simulation_runs_at_a_time_and_it_can_be_stopped(analyst_client, use_test_manager):
    config = {"mode": "random", "interval_seconds": 0.2, "attack_probability": 0}
    first = analyst_client.post("/api/simulations", json=config)
    assert first.status_code == 201

    assert analyst_client.post("/api/simulations", json=config).status_code == 409
    stopped = analyst_client.post(f"/api/simulations/{first.json()['id']}/stop")

    assert stopped.status_code == 200 and stopped.json()["status"] == "stopped"