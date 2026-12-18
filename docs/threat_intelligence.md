# Threat intelligence

## Sources
- **Local (always on):** 16 fictional indicators (documentation address ranges and `.example` domains), each
  flagged `is_demo`. They exist so the platform works offline and tests are deterministic.
- **External (optional):** VirusTotal, AbuseIPDB and AlienVault OTX, enabled by putting an API key in
  `backend/.env`. Keys are never logged or returned by the API.

## Rules for external lookups
- Only **public** IP addresses are sent. Internal addresses and documentation ranges never leave the system.
- Results are cached for 24 hours; each provider has a minimum interval between calls.
- A 429 from a provider starts a cool-down for that provider.
- Lookups are explicit (`include_external=true` or the enrich action); nothing is sent in the background.
- A provider failure degrades to local data and is reported, not hidden.

## Verdicts
`malicious`, `suspicious`, `unknown`, `clean`. A verdict is context for the analyst, not proof: a clean
result means "not known", not "safe".

## MITRE ATT&CK
A small bundled dataset (seven tactics, six techniques) maps rules and scenarios to techniques. Observed
techniques come from rules that fired; analyst hypotheses are stored separately and labelled as such.

## Limitations
Local data is fictional. External free tiers are rate limited. Indicators age quickly; there is no feed
refresh.