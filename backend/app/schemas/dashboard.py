from datetime import datetime

from pydantic import BaseModel


class DashboardSummary(BaseModel):
    total_events: int
    events_by_category: dict[str, int]
    total_alerts: int
    open_alerts: int
    open_alerts_by_severity: dict[str, int]
    critical_alerts: int
    high_alerts: int
    open_incidents: int
    active_simulations: int
    threat_intel_matches: int
    ml_anomalies: int
    pending_response_actions: int


class TimelineBucket(BaseModel):
    start: datetime
    count: int


class TrendPoint(BaseModel):
    date: str
    incidents: int
    alerts: int


class ActivityItem(BaseModel):
    kind: str
    id: int
    title: str
    severity: str
    timestamp: datetime