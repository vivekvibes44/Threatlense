from urllib.parse import quote

from app.core.http_client import ExternalServiceError, request_json
from app.models.threat_indicator import IndicatorType, Reputation
from app.threat_intel.providers.base import (
    ProviderResult,
    ThreatIntelProvider,
    unknown_result,
)


class OTXProvider(ThreatIntelProvider):
    """AlienVault Open Threat Exchange. Reputation comes from how many threat reports mention it."""

    name = "otx"
    supported_types = frozenset(IndicatorType)

    def __init__(self, api_key: str | None, timeout: float) -> None:
        self._api_key = api_key
        self._timeout = timeout

    def is_configured(self) -> bool:
        return bool(self._api_key)

    @staticmethod
    def _section(indicator_type: IndicatorType, value: str) -> str:
        if indicator_type == IndicatorType.IP:
            return "IPv6" if ":" in value else "IPv4"
        return "domain" if indicator_type == IndicatorType.DOMAIN else "file"

    def lookup(self, indicator_type: IndicatorType, value: str) -> ProviderResult:
        section = self._section(indicator_type, value)
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general"
        try:
            body = request_json(
                "GET", url, headers={"X-OTX-API-KEY": self._api_key or ""}, timeout=self._timeout
            )
        except ExternalServiceError as exc:
            if exc.status_code == 404:
                return unknown_result(
                    self.name, indicator_type, value, "OTX has no record of this indicator."
                )
            raise

        pulses = int(body.get("pulse_info", {}).get("count", 0))

        # Our interpretation: many reports mentioning it is a stronger signal.
        if pulses >= 10:
            reputation = Reputation.MALICIOUS
        elif pulses >= 1:
            reputation = Reputation.SUSPICIOUS
        else:
            reputation = Reputation.UNKNOWN

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            value=value,
            reputation=reputation,
            confidence=None,
            summary=f"Mentioned in {pulses} OTX threat report(s).",
            details={"pulse_count": pulses},
        )