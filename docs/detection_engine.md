# Detection engine

Events pass through `services/pipeline.process_events`: rules and the ML detector run, results are merged into
alerts, local threat intelligence is added, correlation groups alerts into incidents, and the event bus
notifies the live dashboard.

## Rules
Each rule is a pure function of recent events and its configuration, and returns `DetectionResult`s. A failing
rule is isolated, so one bug cannot stop the others.

| Rule | ATT&CK | Fires when | Default |
|---|---|---|---|
| brute_force_login | T1110 | many failed logins from one address in a window | 5 in 5 min |
| multiple_accounts | T1110.003 | one address fails against many usernames | by distinct usernames |
| port_scanning | T1046 | one address touches many distinct ports | by distinct ports |
| suspicious_login | T1078 | successful login outside business hours (06-20 UTC) | per login |
| privilege_escalation | T1098 | privilege change event | per event |
| data_transfer | T1048 | large transfer to an external address | threshold in MB |
| threat_intel_match | - | event involves an indicator marked malicious | per match |

Thresholds, windows and severities are editable by administrators (audited).

## Alerts
- Same rule and entity within 15 minutes merge into one alert (`dedup_key`); occurrences and last event update.
- Severity rises one level when activity is at least three times the threshold.
- Status transitions are restricted (a resolved alert cannot be silently reopened).

## Adding a rule
1. Add a module under `detection/rules/` with a function returning `DetectionResult`s.
2. Register it in `detection/defaults.py` with default threshold, window and severity.
3. Add its ATT&CK mapping to `app/data/mitre_attack.json`.
4. Write tests for a positive case, a negative case and the boundary.

## Limitations
- Rules are thresholds: patient attackers (slow and low) stay under them.
- Business hours are fixed UTC, not per user.
- Internal and documentation-range addresses are treated as internal, so external reputation lookups are skipped.
- Rules cannot see anything the events do not contain.