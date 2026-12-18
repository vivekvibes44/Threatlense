import pytest

from app.core.http_client import ExternalServiceError, RateLimitedError, request_json
from app.models.threat_indicator import IndicatorType, Reputation
from app.threat_intel import service as intel
from app.threat_intel.providers.abuseipdb import AbuseIPDBProvider
from app.threat_intel.providers.base import ProviderResult, ThreatIntelProvider
from app.threat_intel.providers.otx import OTXProvider
from app.threat_intel.providers.virustotal import VirusTotalProvider


class FakeProvider(ThreatIntelProvider):
    name = "fake"
    supported_types = frozenset(IndicatorType)

    def __init__(self, error=None):
        self.error = error
        self.calls = 0

    def is_configured(self):
        return True

    def lookup(self, indicator_type, value):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return ProviderResult(
            provider="fake", indicator_type=indicator_type, value=value,
            reputation=Reputation.MALICIOUS, confidence=80, summary="Flagged by the fake provider",
        )


@pytest.fixture
def install(monkeypatch):
    intel._next_allowed_at.clear()

    def _install(provider):
        monkeypatch.setattr(intel, "external_providers", lambda: [provider])
        return provider

    yield _install
    intel._next_allowed_at.clear()


# ---- the local list


def test_seeding_is_repeatable(db_session):
    assert intel.seed_threat_indicators(db_session) == 16
    assert intel.seed_threat_indicators(db_session) == 0


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_value"),
    [
        ("203.0.113.7", IndicatorType.IP, "203.0.113.7"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", IndicatorType.IP, "2001:db8::1"),
        ("Example.COM", IndicatorType.DOMAIN, "example.com"),
        ("DEADBEEF" * 8, IndicatorType.FILE_HASH, "deadbeef" * 8),
        ("deadbeef" * 4, IndicatorType.FILE_HASH, "deadbeef" * 4),
    ],
)
def test_indicators_are_classified_and_normalized(raw, expected_type, expected_value):
    assert intel.classify_indicator(raw) == (expected_type, expected_value)


@pytest.mark.parametrize("raw", ["", "not an indicator!", "x" * 300, "999.1.1.1.1"])
def test_garbage_is_not_an_indicator(raw):
    with pytest.raises(ValueError):
        intel.classify_indicator(raw)


def test_a_listed_address_is_malicious_and_marked_as_demonstration_data(seeded_db):
    response = intel.lookup(seeded_db, "203.0.113.7", include_external=False)

    assert response.verdict == Reputation.MALICIOUS
    assert response.results[0].is_demo is True
    assert "demonstration data" in response.results[0].summary


def test_an_unlisted_address_is_unknown(seeded_db):
    assert intel.lookup(seeded_db, "203.0.113.150", include_external=False).verdict == Reputation.UNKNOWN


# ---- external providers


def test_external_lookup_is_skipped_when_nothing_is_configured(seeded_db, monkeypatch):
    monkeypatch.setattr(intel, "external_providers", lambda: [])

    response = intel.lookup(seeded_db, "8.8.8.8", include_external=True)

    assert "No external provider" in response.external_skipped_reason


def test_non_public_addresses_are_never_sent_to_a_provider(seeded_db, install):
    provider = install(FakeProvider())

    response = intel.lookup(seeded_db, "203.0.113.7", include_external=True)

    assert provider.calls == 0
    assert "public internet" in response.external_skipped_reason


def test_a_public_address_uses_the_provider_and_is_cached(seeded_db, install):
    provider = install(FakeProvider())

    first = intel.lookup(seeded_db, "8.8.8.8", include_external=True)
    second = intel.lookup(seeded_db, "8.8.8.8", include_external=True)

    assert provider.calls == 1  # the second answer came from the cache
    assert first.verdict == second.verdict == Reputation.MALICIOUS


def test_a_provider_failure_is_reported_not_raised(seeded_db, install):
    install(FakeProvider(error=ExternalServiceError("service returned HTTP 500")))

    response = intel.lookup(seeded_db, "8.8.8.8", include_external=True)

    assert response.errors == [{"provider": "fake", "message": "service returned HTTP 500"}]
    assert [r.provider for r in response.results] == ["local"]


def test_a_rate_limit_puts_the_provider_on_cooldown(seeded_db, install):
    provider = install(FakeProvider(error=RateLimitedError(5)))

    intel.lookup(seeded_db, "8.8.8.8", include_external=True)
    second = intel.lookup(seeded_db, "1.1.1.1", include_external=True)

    assert provider.calls == 1
    assert "rate limit" in second.errors[0]["message"]


def test_enrichment_skips_internal_addresses(seeded_db, alert_factory):
    alert = alert_factory(source_ip="203.0.113.7", destination_ip="10.0.0.5")

    enrichment = intel.enrich_alert(seeded_db, alert, include_external=False)

    assert list(enrichment["indicators"]) == ["203.0.113.7"]
    assert enrichment["indicators"]["203.0.113.7"]["verdict"] == "malicious"
    assert enrichment["external_included"] is False


# ---- how each provider turns answers into reputations


def recorder(captured, response):
    def _request(method, url, **kwargs):
        captured.update(method=method, url=url, **kwargs)
        if isinstance(response, Exception):
            raise response
        return response

    return _request


@pytest.mark.parametrize(
    ("malicious", "expected"), [(5, Reputation.MALICIOUS), (1, Reputation.SUSPICIOUS), (0, Reputation.UNKNOWN)]
)
def test_virustotal_counts_become_a_reputation(monkeypatch, malicious, expected):
    captured = {}
    stats = {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 10}
    monkeypatch.setattr(
        "app.threat_intel.providers.virustotal.request_json",
        recorder(captured, {"data": {"attributes": {"last_analysis_stats": stats}}}),
    )

    result = VirusTotalProvider("key", 5).lookup(IndicatorType.IP, "203.0.113.7")

    assert result.reputation == expected
    assert captured["url"].endswith("/ip_addresses/203.0.113.7")
    assert captured["headers"] == {"x-apikey": "key"}


def test_virustotal_not_found_is_unknown_not_an_error(monkeypatch):
    monkeypatch.setattr(
        "app.threat_intel.providers.virustotal.request_json",
        recorder({}, ExternalServiceError("not found", status_code=404)),
    )

    result = VirusTotalProvider("key", 5).lookup(IndicatorType.DOMAIN, "a.example")

    assert result.reputation == Reputation.UNKNOWN


@pytest.mark.parametrize(
    ("score", "expected"), [(90, Reputation.MALICIOUS), (30, Reputation.SUSPICIOUS), (5, Reputation.UNKNOWN)]
)
def test_abuseipdb_score_becomes_a_reputation(monkeypatch, score, expected):
    captured = {}
    monkeypatch.setattr(
        "app.threat_intel.providers.abuseipdb.request_json",
        recorder(captured, {"data": {"abuseConfidenceScore": score, "totalReports": 3}}),
    )

    result = AbuseIPDBProvider("key", 5).lookup(IndicatorType.IP, "8.8.8.8")

    assert result.reputation == expected and result.confidence == score
    assert "ipAddress=8.8.8.8" in captured["url"]
    assert captured["headers"] == {"Key": "key"}


@pytest.mark.parametrize(
    ("pulses", "expected"), [(12, Reputation.MALICIOUS), (2, Reputation.SUSPICIOUS), (0, Reputation.UNKNOWN)]
)
def test_otx_report_count_becomes_a_reputation(monkeypatch, pulses, expected):
    captured = {}
    monkeypatch.setattr(
        "app.threat_intel.providers.otx.request_json",
        recorder(captured, {"pulse_info": {"count": pulses}}),
    )

    result = OTXProvider("key", 5).lookup(IndicatorType.IP, "2001:db8::1")

    assert result.reputation == expected
    assert "/indicators/IPv6/" in captured["url"]
    assert captured["headers"] == {"X-OTX-API-KEY": "key"}


def test_the_http_helper_refuses_unusual_urls():
    with pytest.raises(ExternalServiceError):
        request_json("GET", "ftp://example.com/file")