# ThreatLens AI

AI-driven cybersecurity intelligence and threat monitoring platform: a SIEM-style
learning and portfolio project. It is **not** a production security product.

**Status:** Phases 1 and 2 (foundation and authentication) are done. Event simulation,
detection and the other features are planned but **not implemented yet**.

## What works today

- Login with username and password (Argon2 hashing; JWT in an `httpOnly` cookie)
- Two roles (Administrator, Security Analyst) enforced by the backend
- Administrator-only user management API (`/api/users`)
- React app with login page, protected routes and a shared layout

## Prerequisites

- Python 3.12
- Node.js 22.22 or newer (and npm)
- Git

## Backend setup (PowerShell)

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Generate a secret and paste it into `.env` as the value of `JWT_SECRET_KEY`
(never commit `.env`):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Create the database, the first administrator (the password is prompted, never stored
in code), and start the API:

```powershell
alembic upgrade head
python -m app.cli create-admin <username>
uvicorn app.main:app --reload --reload-dir app
```

- Health check: http://127.0.0.1:8000/api/health
- Interactive API docs: http://127.0.0.1:8000/docs

Run backend commands from the `backend/` folder.

## Frontend setup

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 (the port is fixed) and sign in. The dev server proxies
`/api` requests to the backend, so start the backend first.

## Tests

```powershell
cd backend
pytest

cd ..\frontend
npm test
```

## Current limitations

- Logout removes the cookie, but tokens are not revoked server-side before they expire.
- Only the dashboard placeholder page exists.
- The IP address is the direct peer's. Behind a reverse proxy it is the proxy's address; trusted
  proxy handling is needed before deployment. In local development every request comes from 127.0.0.1.
- An audit entry is written right after the action, in a separate transaction, so a crash between
  the two could lose an entry. Nothing in the application edits or deletes entries, but a person
  with database access could.
- A lockout can be used to annoy a known user from the attacker's own address.
- A password made only of username-style characters, typed into the username box, would still be logged.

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