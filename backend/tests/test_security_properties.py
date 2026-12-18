import re
from pathlib import Path

import app
from app.services.ingestion import ingest_events
from app.services.pipeline import process_events

APP_DIR = Path(app.__file__).parent


def source_files(folder):
    return [p for p in (APP_DIR / folder).rglob("*.py")]


def test_simulator_labels_never_appear_in_api_responses(admin_client, db_session, raw_event):
    raws = [
        raw_event(
            "login_failure", seconds_ago=10 - i * 0.5, source_ip="203.0.113.150",
            destination_ip="10.0.0.5", username="admin", asset_id="srv-web-01",
        )
        for i in range(6)
    ]
    events = ingest_events(db_session, raws, labels=["SECRET_GROUND_TRUTH"] * 6).accepted
    process_events(db_session, events)
    first_alert = admin_client.get("/api/alerts").json()["items"][0]
    alert_id, incident_id = first_alert["id"], first_alert["incident_id"]

    paths = [
        "/api/events", f"/api/events/{events[0].id}", "/api/alerts", f"/api/alerts/{alert_id}",
        f"/api/alerts/{alert_id}/events", "/api/incidents", f"/api/incidents/{incident_id}",
        "/api/dashboard/summary", "/api/dashboard/recent-activity",
    ]
    for path in paths:
        text = admin_client.get(path).text
        assert "SECRET_GROUND_TRUTH" not in text and "sim_label" not in text, path


def test_user_endpoints_never_expose_password_hashes(admin_client):
    text = admin_client.get("/api/users").text
    assert "password_hash" not in text and "$argon2" not in text


def test_the_response_module_cannot_reach_the_network_or_the_system():
    text = (APP_DIR / "response" / "service.py").read_text(encoding="utf-8")
    for forbidden in ("urllib", "socket", "subprocess", "http_client", "requests", "os.system", "import os"):
        assert forbidden not in text, forbidden


def test_detection_code_never_reads_the_ground_truth_label():
    allowed = APP_DIR / "detection" / "ml" / "service.py"  # training selects a clean baseline from labels
    for path in source_files("detection"):
        if path != allowed:
            assert not re.search(r"\.sim_label\b", path.read_text(encoding="utf-8")), path


def test_the_assistant_and_api_layers_do_not_know_the_label_exists():
    for folder in ("ai", "schemas", "api"):
        for path in source_files(folder):
            assert "sim_label" not in path.read_text(encoding="utf-8"), path


def test_the_assistant_cannot_trigger_response_actions():
    for path in source_files("ai"):
        text = path.read_text(encoding="utf-8")
        assert "app.response" not in text and "decide(" not in text, path


def test_the_example_environment_file_contains_no_secret():
    example = (APP_DIR.parent / ".env.example").read_text(encoding="utf-8")
    secret_lines = [line for line in example.splitlines() if line.startswith("JWT_SECRET_KEY=")]
    assert secret_lines and all(line.split("=", 1)[1].strip() == "" for line in secret_lines)