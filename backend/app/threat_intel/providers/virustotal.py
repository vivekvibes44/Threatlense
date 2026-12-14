from urllib.parse import quote

from app.core.http_client import ExternalServiceError, request_json
from app.models.threat_indicator import IndicatorType, Reputation
from app.threat_intel.providers.base import (
    ProviderResult,
    ThreatIntelProvider,
    unknown_result,
)

_PATHS = {
    IndicatorType.IP: "ip_addresses",
    IndicatorType.DOMAIN: "domains",
    IndicatorType.FILE_HASH: "files",
}


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
    supported_types = frozenset(IndicatorType)

    def __init__(self, api_key: str | None, timeout: float) -> None:
        self._api_key = api_key
        self._timeout = timeout

    def is_configured(self) -> bool:
        return bool(self._api_key)

    def lookup(self, indicator_type: IndicatorType, value: str) -> ProviderResult:
        url = f"https://www.virustotal.com/api/v3/{_PATHS[indicator_type]}/{quote(value, safe='')}"
        try:
            body = request_json(
                "GET", url, headers={"x-apikey": self._api_key or ""}, timeout=self._timeout
            )
        except ExternalServiceError as exc:
            if exc.status_code == 404:
                return unknown_result(
                    self.name, indicator_type, value, "VirusTotal has no record of this indicator."
                )
            raise

        attributes = body.get("data", {}).get("attributes", {})
        raw_stats = attributes.get("last_analysis_stats", {})
        stats = {key: count for key, count in raw_stats.items() if isinstance(count, int)}
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())

        # Our interpretation of the counts (not VirusTotal's own verdict).
        if malicious >= 3:
            reputation = Reputation.MALICIOUS
        elif malicious >= 1 or suspicious >= 1:
            reputation = Reputation.SUSPICIOUS
        else:
            reputation = Reputation.UNKNOWN

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            value=value,
            reputation=reputation,
            confidence=round(100 * malicious / total) if total else None,
            summary=f"{malicious} of {total} security engines flagged it as malicious ({suspicious} suspicious).",
            details={"last_analysis_stats": stats},
        )