from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar, Self

from app.models.threat_indicator import IndicatorType, Reputation


@dataclass(frozen=True)
class ProviderResult:
    """One provider's answer about one indicator."""

    provider: str
    indicator_type: IndicatorType
    value: str
    reputation: Reputation
    confidence: int | None
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    is_demo: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "indicator_type": self.indicator_type.value,
            "value": self.value,
            "reputation": self.reputation.value,
            "confidence": self.confidence,
            "summary": self.summary,
            "details": self.details,
            "is_demo": self.is_demo,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        return cls(
            provider=data["provider"],
            indicator_type=IndicatorType(data["indicator_type"]),
            value=data["value"],
            reputation=Reputation(data["reputation"]),
            confidence=data.get("confidence"),
            summary=data["summary"],
            details=data.get("details", {}),
            is_demo=bool(data.get("is_demo", False)),
        )


def unknown_result(
    provider: str, indicator_type: IndicatorType, value: str, summary: str
) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        indicator_type=indicator_type,
        value=value,
        reputation=Reputation.UNKNOWN,
        confidence=None,
        summary=summary,
    )


class ThreatIntelProvider(ABC):
    """A source of reputation data. Every provider answers the same way."""

    name: ClassVar[str]
    supported_types: ClassVar[frozenset[IndicatorType]]

    @abstractmethod
    def is_configured(self) -> bool:
        """True when the provider can be used (for external ones: an API key is set)."""

    @abstractmethod
    def lookup(self, indicator_type: IndicatorType, value: str) -> ProviderResult:
        """Ask the provider. Raises ExternalServiceError on any failure."""