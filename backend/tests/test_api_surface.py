import pytest
from sqlalchemy import func, select

from app.models.detection_rule import DetectionRule
from app.models.threat_indicator import ThreatIndicator

PROTECTED_GETS = [
    "/api/events", "/api/events/1", "/api/simulations", "/api/simulations/scenarios",
    "/api/simulations/1", "/api/detection-rules", "/api/detection-rules/1",
    "/api/anomaly-detection/status", "/api/anomaly-detection/models",
    "/api/alerts", "/api/alerts/1", "/api/alerts/1/events",
    "/api/incidents", "/api/incidents/1",
    "/api/threat-intelligence/status", "/api/threat-intelligence/indicators",
    "/api/threat-intelligence/lookup?value=8.8.8.8",
    "/api/mitre", "/api/mitre/tactics", "/api/mitre/techniques", "/api/mitre/mappings",
    "/api/investigations", "/api/investigations/1", "/api/investigations/1/timeline",
    "/api/response-actions", "/api/response-actions/1", "/api/assistant/status",
    "/api/dashboard/summary", "/api/dashboard/events-timeline",
    "/api/dashboard/incident-trends", "/api/dashboard/recent-activity",
    "/api/users", "/api/audit-logs",
]

PROTECTED_WRITES = [
    ("post", "/api/events/ingest", {"events": [{}]}),
    ("post", "/api/simulations", {"mode": "random"}),
    ("post", "/api/simulations/1/stop", None),
    ("patch", "/api/detection-rules/1", {}),
    ("post", "/api/anomaly-detection/train", {}),
    ("post", "/api/anomaly-detection/models/1/activate", None),
    ("post", "/api/alerts/1/confirm", None),
    ("patch", "/api/alerts/1/status", {"status": "resolved"}),
    ("post", "/api/alerts/1/enrich", {}),
    ("patch", "/api/incidents/1", {"status": "investigating"}),
    ("post", "/api/investigations", {"incident_id": 1}),
    ("post", "/api/investigations/1/notes", {"content": "x"}),
    ("post", "/api/response-actions",
     {"incident_id": 1, "action_type": "block_ip", "target": "203.0.113.7", "reason": "test"}),
    ("post", "/api/response-actions/1/approve", {}),
    ("post", "/api/assistant/tasks", {"task": "explain_alert", "alert_id": 1}),
]

ADMIN_ONLY = [
    ("post", "/api/events/ingest", {"events": []}),
    ("patch", "/api/detection-rules/1", {"enabled": False}),
    ("post", "/api/anomaly-detection/train", {}),
    ("post", "/api/anomaly-detection/models/1/activate", None),
    ("post", "/api/anomaly-detection/models/1/evaluate", None),
    ("get", "/api/users", None),
    ("get", "/api/audit-logs", None),
]

UNKNOWN_RECORDS = [
    "/api/events/99999", "/api/alerts/99999", "/api/alerts/99999/events",
    "/api/incidents/99999", "/api/investigations/99999",
    "/api/investigations/99999/timeline", "/api/response-actions/99999",
    "/api/simulations/99999", "/api/detection-rules/99999", "/api/mitre/techniques/T9999",
]


def send(client, method, path, body):
    call = getattr(client, method)
    return call(path, json=body) if body is not None else call(path)


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_every_read_endpoint_requires_a_session(client, path):
    assert client.get(path).status_code == 401


@pytest.mark.parametrize(("method", "path", "body"), PROTECTED_WRITES)
def test_every_write_endpoint_requires_a_session(client, method, path, body):
    assert send(client, method, path, body).status_code == 401


@pytest.mark.parametrize(("method", "path", "body"), ADMIN_ONLY)
def test_administrator_only_endpoints_reject_analysts(analyst_client, method, path, body):
    assert send(analyst_client, method, path, body).status_code == 403


@pytest.mark.parametrize("path", UNKNOWN_RECORDS)
def test_unknown_records_return_404(admin_client, path):
    assert admin_client.get(path).status_code == 404


def test_the_api_documents_every_group(client):
    paths = client.get("/openapi.json").json()["paths"]
    expected = {
        "/api/auth/login", "/api/events", "/api/events/ingest", "/api/simulations/scenarios",
        "/api/detection-rules/{rule_id}", "/api/anomaly-detection/train",
        "/api/alerts/{alert_id}/confirm", "/api/incidents/{incident_id}",
        "/api/threat-intelligence/lookup", "/api/mitre/mappings",
        "/api/investigations/{investigation_id}/timeline",
        "/api/response-actions/{action_id}/approve", "/api/assistant/tasks",
        "/api/dashboard/summary",
    }
    assert expected <= set(paths)
    assert sum(len(methods) for methods in paths.values()) >= 55


def test_start_up_seeds_rules_and_indicators(client, db_session):
    assert db_session.scalar(select(func.count()).select_from(DetectionRule)) == 7
    assert db_session.scalar(select(func.count()).select_from(ThreatIndicator)) == 16


def test_the_origin_check_covers_the_new_routes(admin_client):
    response = admin_client.post(
        "/api/simulations", json={"mode": "random"}, headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403


@pytest.mark.parametrize(
    "query",
    [
        "/api/events?limit=0",
        "/api/events?limit=500",
        "/api/alerts?severity=bogus",
        "/api/alerts?sort_by=nonsense",
        "/api/alerts?since=2026-01-01T00:00:00",  # no timezone
    ],
)
def test_bad_query_parameters_are_rejected(admin_client, query):
    assert admin_client.get(query).status_code == 422