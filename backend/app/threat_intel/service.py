import ipaddress
import json
import logging
import re
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.http_client import ExternalServiceError, RateLimitedError
from app.core.network import is_internal_ip, is_public_ip
from app.db.types import utc_now
from app.models.alert import Alert
from app.models.threat_indicator import (
    IndicatorType,
    Reputation,
    ThreatIndicator,
    ThreatIntelCache,
)
from app.threat_intel.providers.abuseipdb import AbuseIPDBProvider
from app.threat_intel.providers.base import ProviderResult, ThreatIntelProvider
from app.threat_intel.providers.local import LocalProvider
from app.threat_intel.providers.otx import OTXProvider
from app.threat_intel.providers.virustotal import VirusTotalProvider

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "threat_indicators.json"

_HASH_PATTERN = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$"
)
_REPUTATION_RANK = {Reputation.UNKNOWN: 0, Reputation.SUSPICIOUS: 1, Reputation.MALICIOUS: 2}

# Minimum gap between calls to each provider (VirusTotal's free tier is the strictest).
_MIN_INTERVAL_SECONDS = {"virustotal": 15.0, "abuseipdb": 1.0, "otx": 1.0}
_state_lock = threading.Lock()
_next_allowed_at: dict[str, float] = {}


@dataclass(frozen=True)
class LookupResponse:
    indicator_type: IndicatorType
    value: str
    verdict: Reputation  # the most serious reputation among all answers
    results: list[ProviderResult]
    errors: list[dict[str, str]]
    external_skipped_reason: str | None


def classify_indicator(raw: str) -> tuple[IndicatorType, str]:
    """Work out what kind of indicator a string is, and normalize it."""
    value = raw.strip().lower()
    if value and len(value) <= 255:
        try:
            return IndicatorType.IP, str(ipaddress.ip_address(value))
        except ValueError:
            pass
        if _HASH_PATTERN.fullmatch(value):
            return IndicatorType.FILE_HASH, value
        if _DOMAIN_PATTERN.fullmatch(value):
            return IndicatorType.DOMAIN, value
    raise ValueError("Enter an IP address, a domain name or a file hash (MD5, SHA-1 or SHA-256).")


def seed_threat_indicators(db: Session) -> int:
    """Load the demonstration indicators that are not in the database yet."""
    entries = json.loads(DATA_FILE.read_text(encoding="utf-8"))["indicators"]
    existing = {(kind, value) for kind, value in db.execute(
        select(ThreatIndicator.indicator_type, ThreatIndicator.value)
    )}

    created = 0
    for entry in entries:
        indicator_type = IndicatorType(entry["indicator_type"])
        if (indicator_type, entry["value"]) in existing:
            continue
        db.add(
            ThreatIndicator(
                value=entry["value"],
                indicator_type=indicator_type,
                threat_category=entry["threat_category"],
                confidence=entry["confidence"],
                reputation=Reputation(entry["reputation"]),
                source=entry["source"],
                is_demo=True,
                first_observed=datetime.fromisoformat(entry["first_observed"]),
                last_observed=datetime.fromisoformat(entry["last_observed"]),
                description=entry["description"],
            )
        )
        created += 1
    if created:
        db.commit()
    return created


def list_indicators(
    db: Session,
    *,
    indicator_type: IndicatorType | None,
    reputation: Reputation | None,
    query: str | None,
    limit: int,
    offset: int,
) -> tuple[list[ThreatIndicator], int]:
    conditions = []
    if indicator_type is not None:
        conditions.append(ThreatIndicator.indicator_type == indicator_type)
    if reputation is not None:
        conditions.append(ThreatIndicator.reputation == reputation)
    if query:
        conditions.append(ThreatIndicator.value.contains(query.strip().lower(), autoescape=True))

    total = db.scalar(select(func.count()).select_from(ThreatIndicator).where(*conditions)) or 0
    rows = db.scalars(
        select(ThreatIndicator)
        .where(*conditions)
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.id)
        .limit(limit)
        .offset(offset)
    )
    return list(rows), total


def _secret(value: Any) -> str | None:
    return value.get_secret_value() if value is not None else None


def external_providers() -> list[ThreatIntelProvider]:
    """The external providers that have an API key configured."""
    settings = get_settings()
    timeout = settings.threat_intel_timeout_seconds
    candidates: list[ThreatIntelProvider] = [
        VirusTotalProvider(_secret(settings.virustotal_api_key), timeout),
        AbuseIPDBProvider(_secret(settings.abuseipdb_api_key), timeout),
        OTXProvider(_secret(settings.otx_api_key), timeout),
    ]
    return [provider for provider in candidates if provider.is_configured()]


def configured_provider_names() -> list[str]:
    return ["local", *(provider.name for provider in external_providers())]


def _reserve_slot(provider_name: str) -> float | None:
    """None if a call is allowed now (the slot is reserved), else seconds to wait."""
    now = time.monotonic()
    with _state_lock:
        allowed_at = _next_allowed_at.get(provider_name, 0.0)
        if now < allowed_at:
            return allowed_at - now
        _next_allowed_at[provider_name] = now + _MIN_INTERVAL_SECONDS.get(provider_name, 1.0)
        return None


def _cool_down(provider_name: str, seconds: float) -> None:
    with _state_lock:
        _next_allowed_at[provider_name] = max(
            _next_allowed_at.get(provider_name, 0.0), time.monotonic() + seconds
        )


def _query_provider(
    db: Session,
    provider: ThreatIntelProvider,
    indicator_type: IndicatorType,
    value: str,
    results: list[ProviderResult],
    errors: list[dict[str, str]],
) -> None:
    """Ask one external provider, using the cache and respecting rate limits."""
    cache_hours = get_settings().threat_intel_cache_hours
    cached = db.scalars(
        select(ThreatIntelCache).where(
            ThreatIntelCache.provider == provider.name,
            ThreatIntelCache.indicator_type == indicator_type,
            ThreatIntelCache.value == value,
        )
    ).first()
    if cached is not None and cached.fetched_at >= utc_now() - timedelta(hours=cache_hours):
        results.append(ProviderResult.from_dict(cached.result))
        return

    def fall_back(message: str) -> None:
        errors.append({"provider": provider.name, "message": message})
        if cached is not None:  # an older answer is better than none
            stale = ProviderResult.from_dict(cached.result)
            results.append(replace(stale, summary=f"{stale.summary} (older cached answer)"))

    wait = _reserve_slot(provider.name)
    if wait is not None:
        fall_back(f"Skipped to respect the provider's rate limit (try again in {wait:.0f} s).")
        return

    try:
        result = provider.lookup(indicator_type, value)
    except RateLimitedError as exc:
        _cool_down(provider.name, exc.retry_after_seconds or 60)
        fall_back("The provider reported that its rate limit was reached.")
        return
    except ExternalServiceError as exc:
        fall_back(str(exc))
        return

    if cached is None:
        db.add(
            ThreatIntelCache(
                provider=provider.name,
                indicator_type=indicator_type,
                value=value,
                result=result.to_dict(),
                fetched_at=utc_now(),
            )
        )
    else:
        cached.result = result.to_dict()
        cached.fetched_at = utc_now()
    db.commit()
    results.append(result)


def lookup(db: Session, raw_value: str, *, include_external: bool) -> LookupResponse:
    """Look an indicator up locally and, when asked, with the configured external providers."""
    indicator_type, value = classify_indicator(raw_value)
    results = [LocalProvider(db).lookup(indicator_type, value)]
    errors: list[dict[str, str]] = []
    skipped: str | None = None

    if include_external:
        providers = [p for p in external_providers() if indicator_type in p.supported_types]
        if not providers:
            skipped = "No external provider is configured for this kind of indicator."
        elif indicator_type == IndicatorType.IP and not is_public_ip(value):
            skipped = "Not a public internet address, so external providers are not asked."
            providers = []
        for provider in providers:
            _query_provider(db, provider, indicator_type, value, results, errors)

    verdict = max((r.reputation for r in results), key=_REPUTATION_RANK.__getitem__)
    return LookupResponse(indicator_type, value, verdict, results, errors, skipped)


def enrich_alert(db: Session, alert: Alert, *, include_external: bool) -> dict[str, Any]:
    """Attach reputation information about the alert's external addresses to the alert.

    Internal addresses are skipped. The automatic pipeline uses the local list
    only; an analyst can ask for external providers explicitly.
    """
    indicators: dict[str, Any] = {}

    for address in sorted(
        address
        for address in (alert.source_ip, alert.destination_ip)
        if address is not None
    ):
        if is_internal_ip(address):
            continue

        try:
            response = lookup(db, address, include_external=include_external)
        except ValueError:
            continue

        indicators[address] = {
            "verdict": response.verdict.value,
            "results": [result.to_dict() for result in response.results],
            "errors": response.errors,
            "external_skipped_reason": response.external_skipped_reason,
        }

    alert.enrichment = {
        "enriched_at": utc_now().isoformat(),
        "external_included": include_external,
        "indicators": indicators,
    }

    db.commit()
    return alert.enrichment or {}