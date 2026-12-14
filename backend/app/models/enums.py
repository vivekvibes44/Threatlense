import enum
from collections.abc import Iterable


class AlertSeverity(enum.StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[AlertSeverity, int] = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


def highest_severity(severities: Iterable[AlertSeverity]) -> AlertSeverity:
    """The most severe value in a non-empty collection."""
    return max(severities, key=SEVERITY_RANK.__getitem__)