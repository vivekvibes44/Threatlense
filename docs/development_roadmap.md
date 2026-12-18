# Development roadmap

Work proceeds in small milestones, each verified before the next begins.

## Status

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation: repository, backend and frontend skeletons, configuration, database, migrations | Done |
| 2 | Authentication, audit log and application shell | Done |
| 3 | Event simulation and ingestion | Planned |
| 4 | Rule-based detection and alerts | Planned |
| 5 | Machine-learning anomaly detection | Planned |
| 6 | Correlation and incident management | Planned |
| 7 | Threat intelligence and MITRE ATT&CK | Planned |
| 8 | Investigation management | Planned |
| 9 | Simulated incident response | Planned |
| 10 | AI investigation assistant | Planned |
| 11 | Real-time monitoring | Planned |
| 12 | Integration, documentation and release checks | Planned |

## Completed milestones

- 1.1 Repository, FastAPI skeleton, health endpoint, first test.
- 1.2 React + TypeScript + Vite + Tailwind frontend, dev proxy, API status component.
- 1.3 Environment configuration, SQLite/SQLAlchemy layer, Alembic baseline, pinned backend dependencies.
- 2.1 User model and migration, Argon2 hashing, `create-admin` command.
- 2.2 Login API with JWT cookie, role checks, origin check, administrator user endpoints.
- 2.3 Login page, protected routes, application layout, frontend test setup.
- 2.4 Documentation checkpoint.
- 2.5 Audit log and login throttling.

## Planned milestones

- **Phase 3:** event schema and model, normalization service; random event generator and
  simulation runs; predefined attack scenarios; events API and Live Events page.
- **Phase 4:** rule model and engine, the six initial rules, alerts service and API, alerts page.
- **Phase 5:** feature extraction, baseline data, Isolation Forest training and evaluation
  using labelled simulation scenarios, scoring and alert integration.
- **Phase 6:** correlation strategies, incident model and lifecycle, incident views.
- **Phase 7:** local indicator data and lookup, MITRE mapping data, optional external providers.
- **Phase 8:** investigations, notes, evidence, timelines.
- **Phase 9:** response actions, approval workflow, simulated execution, audit history.
- **Phase 10:** provider interface, context building, safety controls, assistant interface.
- **Phase 11:** background processing, WebSocket connections, live frontend updates.
- **Phase 12:** end-to-end workflow tests, authorization tests, performance pass, final documentation.

## Key decisions

| Decision | Reason |
|---|---|
| Modular monolith, no extra infrastructure | Suits a small local machine; fewer moving parts to learn and debug. |
| Synchronous SQLAlchemy | Simpler to learn and debug; FastAPI runs synchronous endpoints in a thread pool. |
| SQLite first, PostgreSQL-ready design | No setup needed locally; avoids database-specific types. |
| JWT in an `httpOnly` cookie | The token is unreadable by page scripts, and the cookie is sent automatically on WebSocket connections later. |
| Two fixed roles in one column | A roles table adds complexity with no benefit for two fixed roles. |
| Token lifetime of 8 hours, role loaded from the database per request | Matches a working shift; changes to a user take effect immediately. |
| Login throttling counted from the audit log | No extra infrastructure; counters survive restarts; the data throttled on is the data logged. |
| Documentation written phase by phase | Documents describe what exists, not what is hoped for. |

## Documents still to be written

`database_design.md`, `api_documentation.md`, `detection_engine.md`,
`ml_anomaly_detection.md`, `threat_intelligence.md` and `ai_assistant.md` are written in the
phase that builds the feature they describe.

## Status update

Backend complete (simulator, ingestion, detection, ML, threat intelligence, correlation, investigations,
simulated response, AI assistant, WebSocket, audit, tests, documentation).
Frontend complete for the planned pages; frontend tests added. Remaining: deployment hardening
(HTTPS, security headers, trusted proxy handling), dependency pinning of indirect packages, optional features
listed under Limitations in the README.