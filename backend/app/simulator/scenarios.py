import random
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from app.models.security_event import BENIGN_LABEL
from app.simulator import unsw
from app.simulator.generator import SimEvent, ephemeral_port
from app.simulator.profiles import (
    ATTACKER_POOLS,
    COMMON_SCAN_PORTS,
    GUESSED_USERNAMES,
    SERVER_BY_ASSET,
    SERVERS,
    USERS,
)


def _event(label: str, when: datetime, event_type: str, **fields: Any) -> SimEvent:
    return SimEvent({"event_type": event_type, "timestamp": when.isoformat(), **fields}, label)


def brute_force_login(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "brute_force_login"
    attacker = rng.choice(ATTACKER_POOLS[label])
    account = rng.choice(("admin", "svc-backup", rng.choice(USERS).username))
    bastion = SERVER_BY_ASSET["srv-bastion-01"]
    count = rng.randint(12, 25)
    start = now - timedelta(seconds=count * 0.8 + 1)

    def login(when: datetime, event_type: str) -> SimEvent:
        return _event(
            label, when, event_type,
            source_ip=attacker, source_port=ephemeral_port(rng),
            destination_ip=bastion.ip, destination_port=22,
            username=account, asset_id=bastion.asset_id,
            action="ssh_login", details={"auth_method": "password"},
        )

    events = [login(start + timedelta(seconds=i * 0.8), "login_failure") for i in range(count)]
    if rng.random() < 0.35:  # sometimes the guessing succeeds
        events.append(login(now, "login_success"))
    return events


def port_scanning(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "port_scanning"
    attacker = rng.choice(ATTACKER_POOLS[label])
    server = rng.choice(SERVERS)
    ports = list(
        dict.fromkeys(
            [
                *rng.sample(COMMON_SCAN_PORTS, k=rng.randint(18, len(COMMON_SCAN_PORTS))),
                *rng.sample(range(1024, 9000), k=rng.randint(5, 12)),
            ]
        )
    )
    start = now - timedelta(seconds=len(ports) * 0.25 + 1)
    return [
        _event(
            label, start + timedelta(seconds=i * 0.25), "network_connection",
            source_ip=attacker, source_port=ephemeral_port(rng),
            destination_ip=server.ip, destination_port=port,
            asset_id=server.asset_id, action="connect",
            status="success" if port in server.ports else "failure",
            details={"protocol": "tcp"},
        )
        for i, port in enumerate(ports)
    ]


def multiple_account_targeting(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "multiple_account_targeting"
    attacker = rng.choice(ATTACKER_POOLS[label])
    web = SERVER_BY_ASSET["srv-web-01"]
    usernames = list(
        dict.fromkeys(
            [
                *rng.sample(GUESSED_USERNAMES, k=6),
                *(user.username for user in rng.sample(USERS, k=3)),
            ]
        )
    )
    attempts = [name for name in usernames for _ in range(rng.randint(1, 2))]
    start = now - timedelta(seconds=len(attempts) * 1.2 + 1)
    return [
        _event(
            label, start + timedelta(seconds=i * 1.2), "login_failure",
            source_ip=attacker, source_port=ephemeral_port(rng),
            destination_ip=web.ip, destination_port=443,
            username=name, asset_id=web.asset_id, action="login",
            details={"auth_method": "password"},
        )
        for i, name in enumerate(attempts)
    ]


def suspicious_login(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "suspicious_login"
    user = rng.choice(USERS)
    vpn = SERVER_BY_ASSET["srv-vpn-01"]

    # The attack login happens at about 03:00 UTC, the most recent such time in the past.
    attack_time = now.replace(
        hour=3, minute=rng.randint(0, 59), second=rng.randint(0, 59), microsecond=0
    )
    if attack_time > now:
        attack_time -= timedelta(days=1)

    def login(when: datetime, source_ip: str, event_label: str) -> SimEvent:
        return _event(
            event_label, when, "login_success",
            source_ip=source_ip, source_port=ephemeral_port(rng),
            destination_ip=vpn.ip, destination_port=443,
            username=user.username, asset_id=vpn.asset_id,
            action="login", details={"auth_method": "sso"},
        )

    # Ordinary history first, so the user has a baseline of normal logins.
    events = [
        login(
            attack_time.replace(hour=rng.randint(8, 17), minute=rng.randint(0, 59))
            - timedelta(days=days_ago),
            user.home_ip,
            BENIGN_LABEL,
        )
        for days_ago in range(5, 0, -1)
    ]
    events.append(login(attack_time, rng.choice(ATTACKER_POOLS[label]), label))
    return events


def privilege_escalation(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "privilege_escalation"
    user = rng.choice(USERS)
    db_server = SERVER_BY_ASSET["srv-db-01"]
    return [
        _event(
            label, now - timedelta(seconds=8), "login_success",
            source_ip=user.home_ip, source_port=ephemeral_port(rng),
            destination_ip=db_server.ip, destination_port=5432,
            username=user.username, asset_id=db_server.asset_id,
            action="login", details={"auth_method": "password"},
        ),
        _event(
            label, now - timedelta(seconds=5), "endpoint_activity",
            source_ip=user.home_ip, username=user.username, asset_id=db_server.asset_id,
            action="process_start", status="success",
            details={"process": "net.exe", "command_summary": "add user to administrators group"},
        ),
        _event(
            label, now - timedelta(seconds=3), "privilege_change",
            source_ip=user.home_ip, username=user.username, asset_id=db_server.asset_id,
            action="role_grant", status="success",
            details={
                "new_privilege": rng.choice(("admin", "root")),
                "changed_by": user.username,
            },
        ),
    ]


def data_exfiltration(rng: random.Random, now: datetime) -> list[SimEvent]:
    label = "data_exfiltration"
    user = rng.choice(USERS)
    destination = rng.choice(ATTACKER_POOLS[label])
    transfers = rng.randint(6, 10)
    start = now - timedelta(seconds=transfers * 8 + 1)
    return [
        _event(
            label, start + timedelta(seconds=i * 8), "data_transfer",
            source_ip=user.home_ip, source_port=ephemeral_port(rng),
            destination_ip=destination, destination_port=443,
            username=user.username, asset_id=user.workstation,
            action="upload", status="success",
            details={"bytes_sent": rng.randint(18_000_000, 40_000_000), "protocol": "https"},
        )
        for i in range(transfers)
    ]


SCENARIOS: dict[str, Callable[[random.Random, datetime], list[SimEvent]]] = {
    "brute_force_login": brute_force_login,
    "port_scanning": port_scanning,
    "multiple_account_targeting": multiple_account_targeting,
    "suspicious_login": suspicious_login,
    "privilege_escalation": privilege_escalation,
    "data_exfiltration": data_exfiltration,
}
SCENARIO_KEYS = tuple(SCENARIOS)

# What the interface shows. "techniques" repeats the observed ATT&CK mapping in
# data/mitre_attack.json.
SCENARIO_INFO: dict[str, dict[str, Any]] = {
    "brute_force_login": {
        "name": "Brute-force login",
        "description": "One address guesses passwords against a single account on the bastion host.",
        "expected_rules": ["brute_force_login"],
        "techniques": ["T1110"],
    },
    "port_scanning": {
        "name": "Port scanning",
        "description": "One address probes many ports on a server to find open services.",
        "expected_rules": ["port_scanning"],
        "techniques": ["T1046"],
    },
    "multiple_account_targeting": {
        "name": "Multiple-account targeting",
        "description": "One address tries a few passwords against many different accounts (password spraying).",
        "expected_rules": ["multiple_account_targeting"],
        "techniques": ["T1110.003"],
    },
    "suspicious_login": {
        "name": "Suspicious login",
        "description": "After a week of normal logins, an account is used from a new address at about 03:00 UTC.",
        "expected_rules": ["suspicious_login"],
        "techniques": ["T1078"],
    },
    "privilege_escalation": {
        "name": "Privilege escalation",
        "description": "A user logs in to the database server and grants their own account administrator rights.",
        "expected_rules": ["privilege_escalation"],
        "techniques": ["T1098"],
    },
    "data_exfiltration": {
        "name": "Unusual data exfiltration",
        "description": "A workstation sends over 100 MB to an external address in a few minutes.",
        "expected_rules": ["unusual_data_transfer"],
        "techniques": ["T1048"],
    },
}


def build_scenario(key: str, rng: random.Random, now: datetime) -> list[SimEvent]:
    """The events of one attack, oldest first. Their timestamps are all in the past."""
    if key in unsw.keys():
        return unsw.build(key, rng, now)
    if key not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {key}")
    return SCENARIOS[key](rng, now)