# Architecture

ThreatLens AI is a learning and portfolio project that imitates a SIEM (Security
Information and Event Management) system. This document describes what is
**implemented today**. Planned parts are in their own clearly marked section.

## System overview (implemented)

```
Browser (React) --> Vite dev server :5173 --(/api proxied)--> FastAPI :8000 --> SQLAlchemy --> SQLite
```

In development the browser only talks to the Vite dev server. Requests whose path
starts with `/api` are forwarded to the backend, so the frontend and the API are
the same origin from the browser's point of view.

## Backend

A single FastAPI application organised into modules (a modular monolith).

| Package | Responsibility |
|---|---|
| `app/api/routes/` | HTTP endpoints. Thin: validate input, call a service, return a schema. |
| `app/api/dependencies.py` | Reusable request checks: database session, current user, role requirements. |
| `app/api/middleware.py` | Origin check for state-changing requests (CSRF defence in depth). |
| `app/core/` | Settings (`config.py`) and security helpers (`security.py`: password hashing, JWT). |
| `app/db/` | Engine and session setup, declarative `Base`, UTC datetime column type. |
| `app/models/` | SQLAlchemy models (database tables): `User`, `AuditLog`. |
| `app/schemas/` | Pydantic models for API input and output, kept separate from database models. Includes the shared `Page` shape for paginated lists. |
| `app/services/` | Business logic: users, authentication, audit logging, login throttling. |
| `app/cli.py` | Operator commands, e.g. `create-admin`. |

Request path for a protected endpoint:
route -> dependency (`get_current_user`: read cookie, verify token, load user from the
database) -> role check (`require_roles`) -> service -> database -> response schema.

## Authentication and authorization (implemented)

- Passwords are hashed with Argon2id (`pwdlib`). Plain passwords are never stored or logged.
- Login sets a signed JWT (HS256, 8 hours) in an `httpOnly`, `SameSite=Strict` cookie
  with path `/api`. The `Secure` flag is enabled when `ENVIRONMENT=production`.
- The token contains only the user id and timestamps. The user's role and active
  status are loaded from the database on every request, so disabling an account or
  changing a role takes effect immediately.
- Two fixed roles: Administrator and Security Analyst, stored in a single `role` column
  restricted by a database CHECK constraint.
- Failed logins return one generic message, and unknown usernames cost the same time as
  known ones, to avoid revealing which usernames exist.
- State-changing requests carrying an `Origin` header from an untrusted site are rejected.
  CORS is deliberately not enabled.
- The application refuses to start without a `JWT_SECRET_KEY` of at least 32 characters.
- 401 means "not signed in"; 403 means "signed in but not allowed".

## Audit log and login throttling (implemented)

- Logins (success, failure, blocked), logouts, user creation and denied access are recorded in
  the append-only `audit_logs` table: when, which action, outcome, who (id and username), the
  caller's IP address, and optional non-secret details.
- Attempted usernames that do not look like valid usernames are stored as `(invalid)`, so a
  password typed into the username box never reaches the log.
- Login throttling counts recent failures from the audit log: 5 per username and IP, and 20 per IP
  (across usernames), within 15 minutes. A blocked attempt gets HTTP 429 with `Retry-After`. A
  successful login resets the per-username count. All limits are settings.
- Administrators read the log through `GET /api/audit-logs` (filters: action, outcome, actor
  username, time range; pagination: `limit`, `offset`).

## Security events (model and normalization implemented)

- `security_events` stores one normalized record per event: type, category, `timestamp` (when it
  happened) and `ingested_at` (when it was received), source and destination address and port,
  username, asset, action, status, severity, the original payload (`raw_event`) and extra cleaned
  fields (`normalized_details`).
- Normalization (`app/services/normalization.py`) is a pure function with no database access. It
  maps field-name aliases, converts timestamps to UTC, validates addresses and ports, removes
  control characters, caps lengths, and derives the category from the event type. Every adjustment
  is recorded in `normalization_notes`.
- Events are untrusted input. Malformed events are rejected with a list of reasons and never
  stored; events over 8 KB are rejected; timestamps more than five minutes in the future are rejected.
- Ingestion (`app/services/ingestion.py`) stores batches of up to 1000 events in one transaction.
- Nothing produces events yet (the simulator is Milestone 3.2) and there is no events API yet (3.4).


## Data layer (implemented)

- SQLite with write-ahead logging, foreign keys enforced, applied to every connection.
- All timestamps are timezone-aware UTC (custom column type), because SQLite cannot
  store timezone information itself.
- Schema changes are made with Alembic migrations. Batch mode is enabled for SQLite, and
  constraints follow a naming convention so batch operations can reference them.
- Migrations use a plain engine without the foreign-key pragma, because rebuilding tables
  with foreign keys enforced can fail.
- `audit_logs.actor_user_id` references `users.id` with `ON DELETE SET NULL`, and the username is
  also stored as text, so history survives if a user is ever deleted.

## Frontend (implemented)

React 19 + TypeScript + Vite + Tailwind CSS.

- `types` -> `services` (Axios) -> `hooks` (TanStack Query) -> `components` / `pages`.
- Server state lives in TanStack Query. The signed-in user comes from `GET /api/auth/me`,
  because the session cookie is not readable by JavaScript.
- `RequireAuth` redirects anonymous visitors to `/login`. This is a usability feature only;
  the backend enforces access.
- A central handler marks the session as ended whenever any request returns 401.

## Security limitations (known)

- Logout removes the cookie, but tokens are not revoked server-side before they expire.
- No Content-Security-Policy or other security headers yet.
- The `Secure` cookie flag requires HTTPS, which is only expected in production.
- Admin provisioning through the command line trusts anyone with shell access to the machine.
- The IP address is the direct peer's. Behind a reverse proxy it is the proxy's address; trusted
  proxy handling is needed before deployment. In local development every request comes from 127.0.0.1.
- An audit entry is written right after the action, in a separate transaction, so a crash between
  the two could lose an entry. Nothing in the application edits or deletes entries, but a person
  with database access could.
- A lockout can be used to annoy a known user from the attacker's own address.
- A password made only of username-style characters, typed into the username box, would still be logged.

## Planned (not implemented yet)

The following are planned in later phases (see `development_roadmap.md`):

- Event simulation, ingestion and normalization.
- Rule-based detection and machine-learning anomaly detection. Both will be independent
  modules, and results will keep four categories distinct: rule detections, ML anomalies,
  threat-intelligence matches and analyst-confirmed findings.
- Alerts, correlation into incidents, investigations and evidence.
- Local and optional external threat intelligence; MITRE ATT&CK mapping.
- Simulated, analyst-approved incident response (never real actions).
- Provider-independent LLM investigation assistant.
- Real-time updates over WebSockets (authenticated by the same cookie, with an Origin check).
- An in-process event bus to connect modules without external infrastructure.

## Frontend (implemented)

- React 19 + TypeScript + Vite, routes lazy-loaded; all pages sit inside one auth-guarded layout.
- Server state lives in TanStack Query. A single WebSocket (`/api/ws`, httpOnly cookie, same origin) delivers
  small notifications; the client maps each message type to the query keys it makes stale and refetches
  (debounced 400 ms). Zustand holds only connection state and the bounded live feed (30 messages).
- Pages: Dashboard, Live events, Simulator, Alerts (+detail), Incidents (+detail with investigation, response and
  assistant panels), Threat intel and ATT&CK, Detection & ML, Users (admin), Audit log (admin).
- 401 responses anywhere reset the session (central handler); route guards are a usability feature, the backend
  enforces all permissions.
- Limitations: no pagination controls on some small lists, no saved filters, desktop-first layout, no i18n.