def test_the_whole_workflow_from_simulation_to_approved_response(
    analyst_client, admin_client, use_test_manager, await_run
):
    started = analyst_client.post(
        "/api/simulations",
        json={"mode": "scenario", "scenario": "brute_force_login", "interval_seconds": 0.2, "seed": 7},
    )
    assert started.status_code == 201
    run = await_run(analyst_client, started.json()["id"])
    assert run["status"] == "completed" and run["events_generated"] > 12

    alerts = analyst_client.get("/api/alerts").json()
    brute = next(a for a in alerts["items"] if a["rule_key"] == "brute_force_login")
    incident_id = brute["incident_id"]
    assert incident_id is not None
    incident = analyst_client.get(f"/api/incidents/{incident_id}").json()
    assert "T1110" in [t["id"] for t in incident["observed_mitre"]]

    investigation_id = analyst_client.post("/api/investigations", json={"incident_id": incident_id}).json()["id"]
    base = f"/api/investigations/{investigation_id}"
    assert analyst_client.post(
        f"{base}/notes",
        json={"content": "Possible credential reuse", "note_type": "hypothesis", "mitre_technique": "T1078"},
    ).status_code == 201
    assert analyst_client.post(
        f"{base}/evidence",
        json={"evidence_type": "alert", "description": "The brute-force alert", "related_record_id": brute["id"]},
    ).status_code == 201
    assert analyst_client.post(f"/api/alerts/{brute['id']}/confirm").json()["analyst_confirmed"] is True

    proposed = analyst_client.post(
        "/api/response-actions",
        json={"incident_id": incident_id, "action_type": "block_ip",
              "target": incident["source_ips"][0], "reason": "Source of the brute-force attack"},
    )
    assert proposed.status_code == 201
    action_url = f"/api/response-actions/{proposed.json()['id']}"
    assert analyst_client.post(f"{action_url}/approve", json={}).status_code == 403
    done = admin_client.post(f"{action_url}/approve", json={"comment": "Agreed"}).json()
    assert done["status"] == "executed" and done["execution_result"]["simulated"] is True

    closed = analyst_client.patch(
        base, json={"status": "closed", "conclusion": "External brute force; address blocked (simulated)."}
    )
    assert closed.status_code == 200
    resolved = analyst_client.patch(f"/api/incidents/{incident_id}", json={"status": "resolved"})
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"

    summary = admin_client.get("/api/dashboard/summary").json()
    assert summary["open_incidents"] == 0 and summary["pending_response_actions"] == 0

    audited = {e["action"] for e in admin_client.get("/api/audit-logs", params={"limit": 200}).json()["items"]}
    assert {
        "auth.login", "simulation.start", "alert.confirm", "investigation.open", "investigation.note",
        "investigation.evidence", "investigation.update", "incident.update",
        "response.propose", "response.approve", "response.execute",
    } <= audited


def test_failures_in_the_workflow_are_handled_cleanly(analyst_client, admin_client, incident_factory):
    incident, *_ = incident_factory()

    rejected = admin_client.post("/api/events/ingest", json={"events": [{"event_type": "bogus"}, {}]})
    assert rejected.status_code == 200 and rejected.json()["accepted"] == 0 and len(rejected.json()["rejected"]) == 2

    assert analyst_client.post("/api/events/ingest", json={"events": []}).status_code == 403
    assert analyst_client.post("/api/assistant/tasks", json={"task": "summarize_incident", "incident_id": incident.id}).status_code == 503

    assert analyst_client.patch(f"/api/incidents/{incident.id}", json={"status": "closed"}).status_code == 200
    late = analyst_client.post(
        "/api/response-actions",
        json={"incident_id": incident.id, "action_type": "block_ip", "target": "203.0.113.7", "reason": "Too late"},
    )
    assert late.status_code == 409