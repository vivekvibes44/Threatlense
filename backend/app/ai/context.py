import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.safety import clean_text, neutralize_markers
from app.investigations.service import list_evidence, list_notes
from app.mitre import service as mitre
from app.models.alert import Alert
from app.models.detection_rule import DetectionRule
from app.models.incident import Incident
from app.models.investigation import Investigation
from app.models.response_action import ResponseAction
from app.models.security_event import SecurityEvent
from app.services.incidents import alerts_of_incident

MAX_CONTEXT_CHARS = 24_000
# If the context is too big, these lists are halved, in this order, until it fits.
SHRINK_ORDER = ("sample_events", "alerts", "notes", "evidence", "response_actions", "correlation_reasons")


class ContextTooLargeError(ValueError):
    """The context cannot be made small enough to send."""


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def clean_value(value: Any, depth: int = 0) -> Any:
    """Make any value safe to include: short strings, no control characters, bounded size."""
    if isinstance(value, str):
        return clean_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= 3:
        return "[nested data omitted]"
    if isinstance(value, dict):
        return {
            clean_text(key, 60): clean_value(item, depth + 1) for key, item in list(value.items())[:30]
        }
    if isinstance(value, (list, tuple)):
        return [clean_value(item, depth + 1) for item in list(value)[:20]]
    return clean_text(value)


def _techniques(technique_ids: list[str], *, full: bool) -> list[dict[str, Any]]:
    result = []
    for technique in mitre.describe(technique_ids):
        entry: dict[str, Any] = {
            "id": technique["id"],
            "name": technique["name"],
            "mapping_type": "observed",
        }
        if full:
            entry["tactics"] = [tactic["name"] for tactic in technique["tactics"]]
            entry["description"] = technique["description"]
        result.append(entry)
    return result


def _enrichment_summary(enrichment: dict[str, Any] | None) -> dict[str, Any]:
    """What threat intelligence said, and which providers were actually asked."""
    if not enrichment:
        return {"checked": False}
    indicators: dict[str, Any] = {}
    for address, info in (enrichment.get("indicators") or {}).items():
        results = info.get("results", [])
        indicators[address] = {
            "overall_verdict": info.get("verdict"),
            "providers_checked": sorted({r.get("provider") for r in results if r.get("provider")}),
            "findings": [
                {
                    "provider": r.get("provider"),
                    "reputation": r.get("reputation"),
                    "confidence": r.get("confidence"),
                    "summary": clean_text(r.get("summary", ""), 200),
                    "demonstration_data": bool(r.get("is_demo", False)),
                }
                for r in results
                if r.get("reputation") != "unknown"
            ],
            "external_skipped_reason": info.get("external_skipped_reason"),
        }
    return {
        "checked": True,
        "checked_at": enrichment.get("enriched_at"),
        "external_providers_included": bool(enrichment.get("external_included")),
        "indicators": indicators,
    }


def event_context(event: SecurityEvent) -> dict[str, Any]:
    """An event, without its raw payload and without any simulator label."""
    return {
        "id": event.id,
        "timestamp": _iso(event.timestamp),
        "event_type": event.event_type.value,
        "status": event.status.value,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "destination_port": event.destination_port,
        "username": clean_text(event.username) if event.username else None,
        "asset_id": clean_text(event.asset_id) if event.asset_id else None,
        "action": clean_text(event.action) if event.action else None,
        "details": clean_value(event.normalized_details or {}),
    }


def alert_summary(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "title": clean_text(alert.title),
        "severity": alert.severity.value,
        "detection_source": alert.source_type.value,  # rule, ml_anomaly or threat_intel
        "rule_key": alert.rule_key,
        "status": alert.status.value,
        "analyst_confirmed": alert.analyst_confirmed_at is not None,
        "score": alert.score,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "username": clean_text(alert.username) if alert.username else None,
        "asset_id": clean_text(alert.asset_id) if alert.asset_id else None,
        "first_event_at": _iso(alert.first_event_at),
        "last_event_at": _iso(alert.last_event_at),
        "event_count": alert.event_count,
        "details": clean_value(alert.details),
        "observed_mitre": _techniques(alert.mitre_techniques, full=False),
        "threat_intelligence": _enrichment_summary(alert.enrichment),
    }


def alert_context(db: Session, alert: Alert, *, max_events: int = 10) -> dict[str, Any]:
    context = alert_summary(alert)
    context["description"] = clean_text(alert.description, 600)
    context["observed_mitre"] = _techniques(alert.mitre_techniques, full=True)
    rule = db.get(DetectionRule, alert.rule_id) if alert.rule_id is not None else None
    context["rule"] = (
        {
            "key": rule.rule_key,
            "name": rule.name,
            "description": clean_text(rule.description, 400),
            "threshold": rule.threshold,
            "window_seconds": rule.window_seconds,
            "detection_type": rule.detection_type,
        }
        if rule is not None
        else None
    )
    events = alert.events[-max_events:]
    context["sample_events"] = [event_context(event) for event in events]
    context["events_note"] = f"Showing {len(events)} of {alert.event_count} events"
    return context


def incident_context(db: Session, incident: Incident, *, max_alerts: int = 10) -> dict[str, Any]:
    alerts = alerts_of_incident(db, incident.id)
    investigation = db.scalars(
        select(Investigation).where(Investigation.incident_id == incident.id)
    ).first()
    actions = list(
        db.scalars(
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident.id)
            .order_by(ResponseAction.proposed_at)
        )
    )

    context: dict[str, Any] = {
        "id": incident.id,
        "title": clean_text(incident.title),
        "description": clean_text(incident.description, 600),
        "severity": incident.severity.value,
        "status": incident.status.value,
        "first_observed_at": _iso(incident.first_observed_at),
        "last_observed_at": _iso(incident.last_observed_at),
        "source_ips": incident.source_ips[:20],
        "destination_ips": incident.destination_ips[:20],
        "affected_users": [clean_text(user) for user in incident.affected_users[:20]],
        "affected_assets": [clean_text(asset) for asset in incident.affected_assets[:20]],
        "observed_mitre": _techniques(incident.mitre_techniques, full=True),
        "correlation_reasons": [clean_text(reason, 300) for reason in incident.correlation_reasons[:10]],
        "alert_count": len(alerts),
        "analyst_confirmed_alerts": sum(1 for alert in alerts if alert.analyst_confirmed_at),
        "alerts": [alert_summary(alert) for alert in alerts[:max_alerts]],
        "response_actions": [
            {
                "id": action.id,
                "type": action.action_type.value,
                "target": clean_text(action.target),
                "status": action.status.value,
                "reason": clean_text(action.reason, 200),
                "proposed_by": action.proposed_by_username,
                "decided_by": action.decided_by_username,
                "simulated": True,
            }
            for action in actions[:10]
        ],
        "investigation": None,
        "notes": [],
        "evidence": [],
    }

    if investigation is not None:
        context["investigation"] = {
            "id": investigation.id,
            "status": investigation.status.value,
            "findings": clean_text(investigation.findings, 800) if investigation.findings else None,
            "conclusion": clean_text(investigation.conclusion, 800) if investigation.conclusion else None,
        }
        context["notes"] = [
            {
                "id": note.id,
                "type": note.note_type.value,  # "hypothesis" notes are analyst guesses
                "mitre_technique": note.mitre_technique,
                "author": note.author_username,
                "text": clean_text(note.content, 500),
            }
            for note in list_notes(db, investigation.id)[:10]
        ]
        context["evidence"] = [
            {
                "id": item.id,
                "type": item.evidence_type.value,
                "record": f"{item.related_record_type}#{item.related_record_id}"
                if item.related_record_type
                else None,
                "description": clean_text(item.description, 300),
            }
            for item in list_evidence(db, investigation.id)[:10]
        ]
    return context


def technique_context(technique_id: str, incident: Incident | None = None) -> dict[str, Any] | None:
    technique = mitre.get_technique(technique_id)
    if technique is None:
        return None
    context: dict[str, Any] = {"technique": technique, "source": mitre.source_info()}
    if incident is not None:
        context["incident"] = {
            "id": incident.id,
            "title": clean_text(incident.title),
            "technique_observed_in_this_incident": technique["id"] in incident.mitre_techniques,
            "observed_technique_ids": list(incident.mitre_techniques),
        }
    return clean_value(context)


def _common(alerts: list[Alert], attribute: str) -> list[str]:
    return sorted(set.intersection(*[{getattr(alert, attribute)} - {None} for alert in alerts]))


def comparison_context(db: Session, alerts: list[Alert]) -> dict[str, Any]:
    """Several alerts side by side, with the overlap computed here, not guessed by the model."""
    technique_sets = [set(alert.mitre_techniques) for alert in alerts]
    return {
        "alerts": [alert_context(db, alert, max_events=3) for alert in alerts],
        "computed_comparison": {
            "shared_source_ips": _common(alerts, "source_ip"),
            "shared_destination_ips": _common(alerts, "destination_ip"),
            "shared_usernames": _common(alerts, "username"),
            "shared_assets": _common(alerts, "asset_id"),
            "shared_techniques": sorted(set.intersection(*technique_sets)),
            "time_ranges_overlap": max(a.first_event_at for a in alerts)
            <= min(a.last_event_at for a in alerts),
            "earliest_event": _iso(min(a.first_event_at for a in alerts)),
            "latest_event": _iso(max(a.last_event_at for a in alerts)),
        },
    }


def count_sample_events(context: dict[str, Any]) -> int:
    total = len(context.get("sample_events", []))
    return total + sum(len(alert.get("sample_events", [])) for alert in context.get("alerts", []))


def _dump(context: dict[str, Any]) -> str:
    return neutralize_markers(
        json.dumps(context, ensure_ascii=False, default=str, separators=(",", ":"))
    )


def render_context(context: dict[str, Any]) -> str:
    """The context as JSON text, shrunk (by halving long lists) until it fits."""
    text = _dump(context)
    for key in SHRINK_ORDER:
        items = context.get(key)
        while len(text) > MAX_CONTEXT_CHARS and isinstance(items, list) and len(items) > 1:
            items = items[: len(items) // 2]
            context[key] = items
            text = _dump(context)
    if len(text) > MAX_CONTEXT_CHARS:
        raise ContextTooLargeError("There is too much data to send to the assistant")
    return text