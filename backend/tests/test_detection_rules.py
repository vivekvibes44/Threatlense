from datetime import timedelta

import pytest

from app.db.types import utc_now
from app.detection.engine import run_rules
from app.models.alert import AlertSource
from app.models.enums import AlertSeverity
from app.models.user import UserRole
from app.services.detection_rules import list_rules, update_rule
from app.services.ingestion import ingest_events

ATTACKER = "203.0.113.150"  # not on the demo threat list
LISTED_ATTACKER = "203.0.113.7"  # on the demo threat list
HOME = "10.0.1.11"


@pytest.fixture
def detect(seeded_db):
    def run(raws, labels=None):
        return run_rules(seeded_db, ingest_events(seeded_db, raws, labels=labels).accepted)

    return run


def keys(findings):
    return {rule.rule_key for rule, _ in findings}


def failed_logins(raw_event, count, *, usernames=("admin",), source_ip=ATTACKER):
    return [
        raw_event(
            "login_failure", seconds_ago=30 - i * 0.5, source_ip=source_ip,
            destination_ip="10.0.0.5", username=usernames[i % len(usernames)],
            asset_id="srv-web-01",
        )
        for i in range(count)
    ]


def connections(raw_event, ports, source_ip=ATTACKER):
    return [
        raw_event(
            "network_connection", seconds_ago=30 - i * 0.2, source_ip=source_ip,
            destination_ip="10.0.2.10", destination_port=port, asset_id="srv-web-01",
        )
        for i, port in enumerate(ports)
    ]


def at(days_ago, hour):
    return (utc_now() - timedelta(days=days_ago)).replace(
        hour=hour, minute=0, second=0, microsecond=0
    )


def login(when, source_ip, username="alice"):
    return {
        "event_type": "login_success", "timestamp": when.isoformat(), "source_ip": source_ip,
        "destination_ip": "10.0.2.50", "username": username, "asset_id": "srv-vpn-01",
    }


def history(count=3):
    return [login(at(4 - i, 10), HOME) for i in range(count)]


def grant(raw_event, privilege, status="success"):
    return raw_event(
        "privilege_change", username="dave", asset_id="srv-db-01", status=status,
        details={"new_privilege": privilege, "changed_by": "dave"},
    )


def uploads(raw_event, count, megabytes, destination="192.0.2.201"):
    return [
        raw_event(
            "data_transfer", seconds_ago=60 - i * 5, source_ip="10.0.1.14",
            destination_ip=destination, username="dave", asset_id="ws-dave-01",
            details={"bytes_sent": megabytes * 1_000_000},
        )
        for i in range(count)
    ]


# ---- brute force and password spraying


def test_brute_force_fires_at_the_threshold(detect, raw_event):
    findings = detect(failed_logins(raw_event, 5))

    assert keys(findings) == {"brute_force_login"}
    _, result = findings[0]
    assert (result.source_ip, result.username) == (ATTACKER, "admin")
    assert result.details["failed_attempts"] == 5
    assert result.mitre_techniques == ["T1110"]
    assert result.severity == AlertSeverity.HIGH


def test_brute_force_stays_quiet_below_the_threshold(detect, raw_event):
    assert detect(failed_logins(raw_event, 4)) == []


def test_heavy_brute_force_is_one_level_more_severe(detect, raw_event):
    ((_, result),) = detect(failed_logins(raw_event, 15))

    assert result.severity == AlertSeverity.CRITICAL


def test_one_failure_per_account_is_spraying_not_brute_force(detect, raw_event):
    findings = detect(failed_logins(raw_event, 5, usernames=("u1", "u2", "u3", "u4", "u5")))

    assert keys(findings) == {"multiple_account_targeting"}


def test_spraying_needs_enough_accounts(detect, raw_event):
    assert detect(failed_logins(raw_event, 4, usernames=("u1", "u2", "u3", "u4"))) == []


# ---- port scanning


def test_port_scan_fires_on_many_distinct_ports(detect, raw_event):
    findings = detect(connections(raw_event, range(1000, 1015)))

    assert keys(findings) == {"port_scanning"}
    assert findings[0][1].details["distinct_ports"] == 15


def test_port_scan_ignores_repeated_connections_to_one_port(detect, raw_event):
    assert detect(connections(raw_event, [443] * 40)) == []


def test_port_scan_needs_enough_ports(detect, raw_event):
    assert detect(connections(raw_event, range(1000, 1014))) == []


# ---- suspicious login


def test_login_from_a_new_address_at_night_is_suspicious(detect):
    findings = detect([*history(), login(at(1, 3), ATTACKER)])

    assert keys(findings) == {"suspicious_login"}
    assert findings[0][1].details["baseline_logins"] == 3


def test_a_known_address_at_night_is_not_suspicious(detect):
    assert detect([*history(), login(at(1, 3), HOME)]) == []


def test_a_new_address_during_business_hours_is_not_suspicious(detect):
    assert detect([*history(), login(at(1, 14), ATTACKER)]) == []


def test_a_new_address_needs_an_established_baseline(detect):
    assert detect([*history(2), login(at(1, 3), ATTACKER)]) == []


# ---- privilege escalation


def test_granting_administrator_rights_is_flagged(detect, raw_event):
    findings = detect([grant(raw_event, "admin")])

    assert keys(findings) == {"privilege_escalation"}
    assert findings[0][1].details["granted_privileges"] == ["admin"]


def test_ordinary_privilege_changes_are_ignored(detect, raw_event):
    assert detect([grant(raw_event, "reader")]) == []


def test_a_failed_privilege_change_is_ignored(detect, raw_event):
    assert detect([grant(raw_event, "admin", status="failure")]) == []


# ---- data transfer


def test_large_outbound_transfers_are_flagged(detect, raw_event):
    findings = detect(uploads(raw_event, 6, 20))

    assert keys(findings) == {"unusual_data_transfer"}
    assert findings[0][1].details["total_megabytes"] == 120.0


def test_transfers_to_internal_addresses_are_ignored(detect, raw_event):
    assert detect(uploads(raw_event, 6, 20, destination="10.0.2.30")) == []


def test_small_transfers_are_ignored(detect, raw_event):
    assert detect(uploads(raw_event, 6, 5)) == []


# ---- threat intelligence


def test_traffic_with_a_listed_address_is_a_threat_intel_match(detect, raw_event):
    findings = detect(
        [raw_event("network_connection", source_ip=LISTED_ATTACKER,
                   destination_ip="10.0.2.10", destination_port=443)]
    )

    assert keys(findings) == {"threat_intel_match"}
    result = findings[0][1]
    assert result.source_type == AlertSource.THREAT_INTEL
    assert result.details["demo_data"] is True
    assert result.mitre_techniques == []  # no technique is claimed for a bare match


def test_a_suspicious_indicator_is_medium_severity(detect, raw_event):
    ((_, result),) = detect(
        [raw_event("network_connection", source_ip="203.0.113.99",
                   destination_ip="10.0.2.10", destination_port=443)]
    )

    assert result.severity == AlertSeverity.MEDIUM


def test_unlisted_addresses_do_not_match(detect, raw_event):
    assert detect(
        [raw_event("network_connection", source_ip=ATTACKER,
                   destination_ip="10.0.2.10", destination_port=443)]
    ) == []


# ---- configuration and independence


def test_a_disabled_rule_is_skipped(seeded_db, detect, raw_event, make_user):
    admin = make_user("boss", UserRole.ADMINISTRATOR)
    rule = next(r for r in list_rules(seeded_db) if r.rule_key == "brute_force_login")

    update_rule(seeded_db, rule, actor=admin, ip_address=None, enabled=False)

    assert detect(failed_logins(raw_event, 8)) == []


def test_changing_the_threshold_changes_detection_and_is_audited(
    seeded_db, detect, raw_event, make_user, audit_entries
):
    admin = make_user("boss", UserRole.ADMINISTRATOR)
    rule = next(r for r in list_rules(seeded_db) if r.rule_key == "brute_force_login")

    update_rule(seeded_db, rule, actor=admin, ip_address=None, threshold=10)

    assert detect(failed_logins(raw_event, 8)) == []
    (entry,) = audit_entries("detection_rule.update")
    assert entry.details["changes"]["threshold"] == {"from": 5, "to": 10}


def test_detection_does_not_depend_on_simulator_labels(detect, raw_event):
    findings = detect(failed_logins(raw_event, 6), labels=["SOMETHING"] * 6)

    assert keys(findings) == {"brute_force_login"}