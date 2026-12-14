from urllib.parse import urlencode

from app.core.http_client import request_json
from app.models.threat_indicator import IndicatorType, Reputation
from app.threat_intel.providers.base import ProviderResult, ThreatIntelProvider


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"
    supported_types = frozenset({IndicatorType.IP})

    def __init__(self, api_key: str | None, timeout: float) -> None:
        self._api_key = api_key
        self._timeout = timeout

    def is_configured(self) -> bool:
        return bool(self._api_key)

    def lookup(self, indicator_type: IndicatorType, value: str) -> ProviderResult:
        query = urlencode({"ipAddress": value, "maxAgeInDays": 90})
        body = request_json(
            "GET",
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Key": self._api_key or ""},
            timeout=self._timeout,
        )
        data = body.get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))

        # Our interpretation of AbuseIPDB's 0-100 confidence score.
        if score >= 75:
            reputation = Reputation.MALICIOUS
        elif score >= 25:
            reputation = Reputation.SUSPICIOUS
        else:
            reputation = Reputation.UNKNOWN

        return ProviderResult(
            provider=self.name,
            indicator_type=indicator_type,
            value=value,
            reputation=reputation,
            confidence=score,
            summary=f"Abuse confidence {score}/100 from {reports} report(s) in the last 90 days.",
            details={
                "abuse_confidence_score": score,
                "total_reports": reports,
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
            },
        )