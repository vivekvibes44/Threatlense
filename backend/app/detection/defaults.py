from typing import Any

from app.models.enums import AlertSeverity
from app.models.security_event import EventType

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_key": "brute_force_login",
        "name": "Brute-force login",
        "description": (
            "Fires when one source address produces many failed logins against the same account "
            "within the window. Limitation: a slow attacker staying below the threshold is not caught."
        ),
        "detection_type": "threshold",
        "threshold": 5,
        "window_seconds": 60,
        "severity": AlertSeverity.HIGH,
        "event_types": [EventType.LOGIN_FAILURE.value],
        "mitre_techniques": ["T1110"],
        "parameters": {},
    },
    {
        "rule_key": "multiple_account_targeting",
        "name": "Multiple-account targeting",
        "description": (
            "Fires when one source address fails to log in to many different accounts within the "
            "window (password spraying). Limitation: spraying slower than the window is missed."
        ),
        "detection_type": "distinct_count",
        "threshold": 5,
        "window_seconds": 120,
        "severity": AlertSeverity.HIGH,
        "event_types": [EventType.LOGIN_FAILURE.value],
        "mitre_techniques": ["T1110.003"],
        "parameters": {},
    },
    {
        "rule_key": "port_scanning",
        "name": "Port scanning",
        "description": (
            "Fires when one source connects to many distinct ports on the same target within the "
            "window. Limitation: a scan spread over hours looks like ordinary traffic."
        ),
        "detection_type": "distinct_count",
        "threshold": 15,
        "window_seconds": 60,
        "severity": AlertSeverity.MEDIUM,
        "event_types": [EventType.NETWORK_CONNECTION.value],
        "mitre_techniques": ["T1046"],
        "parameters": {},
    },
    {
        "rule_key": "suspicious_login",
        "name": "Suspicious login",
        "description": (
            "Fires on a successful login from an address the user has never used, outside business "
            "hours. 'threshold' is the number of earlier logins needed for a baseline and "
            "'window_seconds' is how far back history goes. Limitation: needs history first; travel "
            "and night shifts cause false positives."
        ),
        "detection_type": "behavioral",
        "threshold": 3,
        "window_seconds": 604_800,
        "severity": AlertSeverity.MEDIUM,
        "event_types": [EventType.LOGIN_SUCCESS.value],
        "mitre_techniques": ["T1078"],
        "parameters": {"business_hours_start": 6, "business_hours_end": 20},
    },
    {
        "rule_key": "privilege_escalation",
        "name": "Privilege escalation",
        "description": (
            "Fires when an account is granted administrator-level privileges. Limitation: it cannot "
            "tell an authorized administrative change from an attack without further context."
        ),
        "detection_type": "threshold",
        "threshold": 1,
        "window_seconds": 300,
        "severity": AlertSeverity.HIGH,
        "event_types": [EventType.PRIVILEGE_CHANGE.value],
        "mitre_techniques": ["T1098"],
        "parameters": {
            "elevated_privileges": ["admin", "administrator", "root", "domain_admin", "sudo"]
        },
    },
    {
        "rule_key": "unusual_data_transfer",
        "name": "Unusual data transfer",
        "description": (
            "Fires when a host sends a large volume of data to external addresses within the "
            "window. 'threshold' is in megabytes. Limitation: a fixed size ignores what is normal "
            "for each host."
        ),
        "detection_type": "volume",
        "threshold": 100,
        "window_seconds": 300,
        "severity": AlertSeverity.HIGH,
        "event_types": [EventType.DATA_TRANSFER.value],
        "mitre_techniques": ["T1048"],
        "parameters": {"external_only": True},
    },
    {
        "rule_key": "threat_intel_match",
        "name": "Threat intelligence match",
        "description": (
            "Fires when an event involves an address on the local indicator list. The seeded "
            "indicators are demonstration data. Limitation: only as good as the list."
        ),
        "detection_type": "indicator_match",
        "threshold": 1,
        "window_seconds": 60,
        "severity": AlertSeverity.HIGH,
        "event_types": [event_type.value for event_type in EventType],
        "mitre_techniques": [],
        "parameters": {},
    },
]