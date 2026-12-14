from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.threat_indicator import IndicatorType, ThreatIndicator
from app.threat_intel.providers.base import (
    ProviderResult,
    ThreatIntelProvider,
    unknown_result,
)


class LocalProvider(ThreatIntelProvider):
    """The built-in indicator list stored in our own database."""

    name = "local"
    supported_types = frozenset(IndicatorType)

    def __init__(self, db: Session) -> None:
        self._db = db

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator_type: IndicatorType, value: str) -> ProviderResult:
        indicator = self._db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == indicator_type,
                ThreatIndicator.value == value,
            )
        ).first()
        if indicator is None:
            return unknown_result(self.name, indicator_type, value, "Not on the local indicator list.")

        note = " (demonstration data, not a verified real-world threat)" if indicator.is_demo else ""
        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            value=value,
            reputation=indicator.reputation,
            confidence=indicator.confidence,
            summary=f"{indicator.threat_category}: {indicator.description}{note}",
            details={
                "threat_category": indicator.threat_category,
                "source": indicator.source,
                "first_observed": indicator.first_observed.isoformat(),
                "last_observed": indicator.last_observed.isoformat(),
            },
            is_demo=indicator.is_demo,
        )