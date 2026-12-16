import enum
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai import context as ctx
from app.ai.prompts import SYSTEM_PROMPT, TASK_INSTRUCTIONS, build_user_message
from app.ai.provider import LLMProvider, LLMRequest, build_provider
from app.ai.safety import clean_text, contains_injection, guard_answer
from app.core.config import get_settings
from app.core.http_client import ExternalServiceError
from app.db.types import utc_now
from app.mitre import service as mitre
from app.models.alert import Alert
from app.models.audit_log import AuditLog, AuditOutcome
from app.models.incident import Incident
from app.models.user import User
from app.services.audit import ASSISTANT_QUERY, record_event

logger = logging.getLogger(__name__)

MAX_REQUESTS_PER_MINUTE = 10
MAX_FOCUS_CHARS = 500
DISCLAIMER = (
    "AI-generated. Verify it against the evidence. Suggestions are recommendations for an "
    "analyst to review, not actions."
)


class AssistantTask(enum.StrEnum):
    EXPLAIN_ALERT = "explain_alert"
    SUMMARIZE_INCIDENT = "summarize_incident"
    EXPLAIN_BEHAVIOR = "explain_behavior"
    EXPLAIN_MITRE = "explain_mitre"
    IDENTIFY_EVIDENCE = "identify_evidence"
    SUGGEST_STEPS = "suggest_steps"
    COMPARE_ALERTS = "compare_alerts"
    GENERATE_REPORT = "generate_report"


TASK_INFO: dict[str, dict[str, Any]] = {
    "explain_alert": {"label": "Explain an alert", "requires": ["alert_id"],
                      "description": "Why this alert was generated and how likely it is a false positive."},
    "summarize_incident": {"label": "Summarize an incident", "requires": ["incident_id"],
                           "description": "What happened, who and what is involved, and what is still unknown."},
    "explain_behavior": {"label": "Explain the behaviour", "requires": ["alert_id"],
                         "description": "What the activity means, in plain terms."},
    "explain_mitre": {"label": "Explain an ATT&CK technique", "requires": ["technique_id"],
                      "description": "What the technique is, and how it relates to an incident (optional)."},
    "identify_evidence": {"label": "Identify key evidence", "requires": ["incident_id"],
                          "description": "Which alerts and events matter most, and what is missing."},
    "suggest_steps": {"label": "Suggest investigation steps", "requires": ["incident_id"],
                      "description": "A prioritised list of recommended next checks."},
    "compare_alerts": {"label": "Compare alerts", "requires": ["alert_ids"],
                       "description": "What 2 to 4 alerts share and how they differ."},
    "generate_report": {"label": "Generate an incident report", "requires": ["incident_id"],
                        "description": "A structured report draft for an analyst to edit."},
}


class AssistantError(Exception):
    """Base class for assistant failures."""


class AssistantUnavailableError(AssistantError):
    """No provider is configured."""


class AssistantRateLimitError(AssistantError):
    """The user asked too often."""


class AssistantFailedError(AssistantError):
    """The provider could not answer."""


class AssistantRequestError(ValueError):
    """The request is incomplete or invalid."""


class RecordNotFoundError(AssistantRequestError):
    """A referenced alert, incident or technique does not exist."""


@dataclass(frozen=True)
class AssistantAnswer:
    task: str
    answer: str
    provider: str
    model: str
    warnings: list[str]
    context_summary: dict[str, Any]
    generated_at: datetime
    disclaimer: str = DISCLAIMER


def assistant_status() -> dict[str, Any]:
    provider, reason = build_provider()
    return {
        "enabled": provider is not None,
        "provider": provider.name if provider else None,
        "model": provider.model if provider else None,
        "reason": reason,
        "tasks": [{"task": key, **info} for key, info in TASK_INFO.items()],
        "data_notice": (
            "When enabled, details of the selected alert or incident (addresses, accounts, host "
            "names, event summaries) are sent to the configured provider."
        ),
    }


def _check_rate_limit(db: Session, actor: User) -> None:
    recent = (
        db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.action == ASSISTANT_QUERY,
                AuditLog.actor_user_id == actor.id,
                AuditLog.occurred_at >= utc_now() - timedelta(minutes=1),
            )
        )
        or 0
    )
    if recent >= MAX_REQUESTS_PER_MINUTE:
        raise AssistantRateLimitError("Too many assistant requests. Wait a minute and try again.")


def _alert(db: Session, alert_id: int | None) -> Alert:
    if alert_id is None:
        raise AssistantRequestError("An alert id is required for this task")
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise RecordNotFoundError(f"Alert {alert_id} was not found")
    return alert


def _incident(db: Session, incident_id: int | None) -> Incident:
    if incident_id is None:
        raise AssistantRequestError("An incident id is required for this task")
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise RecordNotFoundError(f"Incident {incident_id} was not found")
    return incident


def _build_context(
    db: Session,
    task: AssistantTask,
    *,
    alert_id: int | None,
    alert_ids: list[int] | None,
    incident_id: int | None,
    technique_id: str | None,
) -> tuple[dict[str, Any], bool, dict[str, Any]]:
    """Returns (context, whether an analyst confirmed anything, identifiers used)."""
    if task in (AssistantTask.EXPLAIN_ALERT, AssistantTask.EXPLAIN_BEHAVIOR):
        alert = _alert(db, alert_id)
        return (
            ctx.alert_context(db, alert),
            alert.analyst_confirmed_at is not None,
            {"alert_ids": [alert.id]},
        )

    if task == AssistantTask.COMPARE_ALERTS:
        ids = list(dict.fromkeys(alert_ids or []))
        if not 2 <= len(ids) <= 4:
            raise AssistantRequestError("Choose between 2 and 4 different alerts to compare")
        alerts = [_alert(db, alert_id_) for alert_id_ in ids]
        return (
            ctx.comparison_context(db, alerts),
            any(alert.analyst_confirmed_at is not None for alert in alerts),
            {"alert_ids": ids},
        )

    if task == AssistantTask.EXPLAIN_MITRE:
        if not technique_id or mitre.get_technique(technique_id) is None:
            raise RecordNotFoundError("That ATT&CK technique is not in the local reference data")
        incident = _incident(db, incident_id) if incident_id is not None else None
        context = ctx.technique_context(technique_id, incident)
        assert context is not None
        return context, False, {"technique_id": technique_id.upper(), "incident_id": incident_id}

    incident = _incident(db, incident_id)
    context = ctx.incident_context(db, incident)
    return context, context["analyst_confirmed_alerts"] > 0, {"incident_id": incident.id}


def run_task(
    db: Session,
    *,
    task: AssistantTask,
    alert_id: int | None = None,
    alert_ids: list[int] | None = None,
    incident_id: int | None = None,
    technique_id: str | None = None,
    focus: str | None = None,
    actor: User,
    ip_address: str | None,
    provider: LLMProvider | None = None,
) -> AssistantAnswer:
    """Answer one assistant task. The assistant only produces text; it can never act."""
    if provider is None:
        provider, reason = build_provider()
        if provider is None:
            raise AssistantUnavailableError(reason or "The assistant is not configured.")

    _check_rate_limit(db, actor)
    context, analyst_confirmed, identifiers = _build_context(
        db, task, alert_id=alert_id, alert_ids=alert_ids,
        incident_id=incident_id, technique_id=technique_id,
    )
    try:
        context_text = ctx.render_context(context)
    except ctx.ContextTooLargeError as exc:
        raise AssistantRequestError(str(exc)) from None

    injection = contains_injection(context_text)
    focus_text = clean_text(focus, MAX_FOCUS_CHARS) if focus else None
    request = LLMRequest(
        system=SYSTEM_PROMPT,
        user=build_user_message(TASK_INSTRUCTIONS[task.value], focus_text, context_text),
        max_tokens=get_settings().llm_max_output_tokens,
    )

    def audit(outcome: AuditOutcome, warnings: int = 0) -> None:
        record_event(
            db,
            action=ASSISTANT_QUERY,
            outcome=outcome,
            actor=actor,
            target_type="assistant",
            target_id=task.value,
            ip_address=ip_address,
            # Only metadata is logged, never the question or the answer.
            details={"task": task.value, "provider": provider.name, "model": provider.model,
                     "warnings": warnings, **identifiers},
        )

    try:
        response = provider.complete(request)
    except ExternalServiceError as exc:
        logger.warning("Assistant provider call failed: %s", exc)
        audit(AuditOutcome.FAILURE)
        raise AssistantFailedError("The assistant provider could not answer. Try again later.") from None

    text, warnings = guard_answer(
        response.text, analyst_confirmed=analyst_confirmed, injection_detected=injection
    )
    audit(AuditOutcome.SUCCESS, len(warnings))
    return AssistantAnswer(
        task=task.value,
        answer=text,
        provider=response.provider,
        model=response.model,
        warnings=warnings,
        context_summary={
            **identifiers,
            "events_included": ctx.count_sample_events(context),
            "context_characters": len(context_text),
        },
        generated_at=utc_now(),
    )