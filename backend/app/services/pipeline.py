import logging
from collections.abc import Sequence
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.core.event_bus import (
    ALERT_CREATED,
    ALERT_UPDATED,
    EVENTS_INGESTED,
    INCIDENT_CREATED,
    INCIDENT_UPDATED,
    bus,
)
from app.correlation.service import correlate_alert
from app.db.types import utc_now
from app.detection.engine import run_rules
from app.detection.ml import service as ml_service
from app.detection.results import DetectionResult
from app.models.detection_rule import DetectionRule
from app.models.security_event import SecurityEvent
from app.services.alerts import upsert_alert
from app.threat_intel.service import enrich_alert

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PipelineResult:
    alerts_created: int = 0
    alerts_updated: int = 0
    incidents_created: int = 0
    incidents_updated: int = 0
    alert_ids: list[int] = field(default_factory=list)


def process_events(db: Session, events: Sequence[SecurityEvent]) -> PipelineResult:
    """Run stored events through detection, alerting, enrichment and correlation.

    Each stage is isolated: a failure is logged and the rest of the batch continues.
    """
    if not events:
        return PipelineResult()

    bus.publish(
        EVENTS_INGESTED,
        {
            "count": len(events),
            "first_id": min(event.id for event in events),
            "latest_id": max(event.id for event in events),
        },
    )

    # Two independent detectors. Neither knows about the other.
    findings: list[tuple[DetectionRule | None, DetectionResult]] = []
    try:
        findings.extend(run_rules(db, events))
    except Exception:  # noqa: BLE001
        logger.exception("Rule evaluation failed")
        db.rollback()
    try:
        findings.extend((None, result) for result in ml_service.detect_anomalies(db, list(events)))
    except Exception:  # noqa: BLE001
        logger.exception("Anomaly scoring failed")
        db.rollback()

    created = updated = incidents_created = incidents_updated = 0
    alert_ids: list[int] = []
    for rule, result in findings:
        try:
            started = utc_now()
            alert, was_created = upsert_alert(db, result, rule)
            if was_created:
                enrich_alert(db, alert, include_external=False)  # local list only, no network
            outcome = correlate_alert(db, alert)
        except Exception:  # noqa: BLE001
            logger.exception("Could not process finding %s", result.dedup_key)
            db.rollback()
            continue

        incident = outcome.incident
        payload = {
            "id": alert.id,
            "title": alert.title,
            "severity": alert.severity.value,
            "source_type": alert.source_type.value,
            "incident_id": incident.id if incident else None,
        }
        if was_created:
            created += 1
            alert_ids.append(alert.id)
            bus.publish(ALERT_CREATED, payload)
        elif alert.updated_at >= started:
            updated += 1
            alert_ids.append(alert.id)
            bus.publish(ALERT_UPDATED, payload)

        if incident is not None and (outcome.created or outcome.changed):
            incident_payload = {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity.value,
                "status": incident.status.value,
            }
            if outcome.created:
                incidents_created += 1
                bus.publish(INCIDENT_CREATED, incident_payload)
            else:
                incidents_updated += 1
                bus.publish(INCIDENT_UPDATED, incident_payload)

    return PipelineResult(created, updated, incidents_created, incidents_updated, alert_ids)