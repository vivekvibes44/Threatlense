# Database design

SQLite (WAL mode, foreign keys on) through SQLAlchemy 2.x. Schema changes only through Alembic migrations
(batch mode, because SQLite cannot alter most constraints in place).

## Conventions
- All timestamps are stored as UTC through the `UTCDateTime` type, which refuses naive datetimes.
- Enumerations are stored as text with a CHECK constraint, so the database rejects invalid values.
- Constraint and index names follow one naming convention, so migrations are predictable.
- Free-form structured data (rule parameters, alert details, enrichment) is JSON text.
- Audit rows keep `actor_username` as text, so history survives if a user is later deleted.

## Tables (17)
| Table | Purpose |
|---|---|
| users | Accounts: username, Argon2 hash, role (administrator/analyst), active flag |
| audit_logs | Who did what, with outcome; also feeds login throttling and assistant rate limiting |
| security_events | Normalised events; `raw_event` keeps the original payload; `sim_label` is simulator ground truth |
| simulation_runs | One row per simulator run: mode, scenario, status, counters |
| detection_rules | Rule configuration: enabled, threshold, window, severity, parameters |
| alerts | A detection result; merged by `dedup_key` within 15 minutes |
| alert_events | Links an alert to the events that caused it |
| incidents | A group of related alerts with severity, status, assignee |
| incident_alerts | Links alerts to an incident (one incident per alert) |
| threat_indicators | Local demo indicators (fictional, documentation ranges) |
| threat_intel_cache | Cached external lookups (24 h) |
| investigations | One per incident: status, conclusion |
| investigation_notes | Notes and hypotheses, optionally tagged with an ATT&CK technique |
| evidence | Items attached to an investigation (must belong to the same incident) |
| response_actions | Proposed, approved, rejected and simulated actions |
| ml_model_metadata | Trained model versions, parameters, metrics, active flag |
| alembic_version | Migration state |

## Relationships
users 1-n audit_logs (SET NULL on delete) | simulation_runs 1-n security_events | alerts n-n security_events
(alert_events) | incidents 1-n alerts (incident_alerts) | incidents 1-1 investigations | investigations 1-n notes
and evidence | incidents 1-n response_actions.

## Key indexes
`security_events(timestamp)`, `(event_type, source_ip, timestamp)`, `(username, timestamp)` serve the detection
windows and the dashboard. Alerts are indexed on status, severity and dedup key.

## Retention
Simulated events are pruned during simulation runs so the database stays small. Audit logs are kept.

## Limitations
SQLite allows one writer at a time, so this design suits a single-instance demo, not a high-volume SIEM.
There is no table for ATT&CK data; it is a bundled JSON file, which keeps it read-only and easy to review.