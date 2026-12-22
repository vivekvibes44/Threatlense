# ThreatLens AI

A SIEM-style security monitoring platform built for learning and as a portfolio project.
It is **not** a production security product: all traffic is simulated, response actions are
simulated, and the demo threat-intelligence list is fictional.

## What it does

- **Event simulator**: random traffic plus six attack scenarios (brute force, port scan, password
  spraying, suspicious login, privilege escalation, data exfiltration), bounded to stay light on a small machine.
- **Ingestion**: events are validated and normalized (aliases, UTC, control characters removed, original kept).
- **Detection**: seven configurable rules plus an Isolation Forest anomaly detector with held-out evaluation.
- **Alerts and incidents**: repeated detections merge into one alert; related alerts are grouped into an
  incident with a plain-language reason for every link.
- **Threat intelligence and MITRE ATT&CK**: a local demo list, optional VirusTotal / AbuseIPDB / OTX lookups
  (cached, rate-limit aware, public addresses only). Observed techniques and analyst hypotheses are kept apart.
- **Investigations**: notes, evidence, hypotheses and a merged timeline per incident.
- **Simulated response with four-eyes approval**: the person who proposes an action cannot approve it, and
  nothing real is ever changed.
- **Optional AI assistant** (off by default): writes explanations only; it has no tools and cannot act.
- **Live dashboard** over WebSocket, an audit log, login throttling and two roles (Administrator, Security Analyst).

## Stack

FastAPI, SQLAlchemy 2, Alembic, SQLite, Pydantic, PyJWT, Argon2, scikit-learn, WebSockets.
React 19, TypeScript, Vite, Tailwind, TanStack Query, Zustand, Recharts. Tests: Pytest, Vitest, Testing Library.

## Setup (Windows PowerShell)

Prerequisites: Python 3.12, Node.js 22.22 or newer, Git.

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"   # paste the result as JWT_SECRET_KEY in .env
alembic upgrade head
python -m app.cli create-admin <username>                       # the password is prompted
uvicorn app.main:app --reload --reload-dir app
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 (the port is fixed) and sign in. Rules and demo indicators are loaded at start-up.
API documentation: http://127.0.0.1:8000/docs

Optional features are configured in `backend/.env`: `LLM_PROVIDER`, `LLM_MODEL`, `LLM_API_KEY` for the assistant;
`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY` for external lookups.

## Trying it

1. Users: create an analyst account.
2. Simulator: run an attack scenario.
3. Dashboard and Live events update as events arrive.
4. Alerts, then Incidents: read why alerts were grouped, open an investigation, propose a response.
5. Sign in as the second user and approve it. Self-approval is refused by the backend.
6. Detection & ML: review the UNSW-NB15 model. To train and replay it, put the raw CSV files in backend/data and run `python -m scripts.kaggle_ml train|replay <files>`.
7. Audit log: every step above is recorded.

## Tests

```powershell
cd backend ; pytest
cd ..\frontend ; npm test
```

## Documentation

See `docs/`: architecture, database design, API, detection engine, ML anomaly detection,
threat intelligence, AI assistant and the development roadmap.

## Security notes

Session in an httpOnly SameSite=Strict cookie, Origin checks on state-changing requests and on WebSockets,
Argon2 password hashing, roles enforced by the backend, login throttling, secret redaction in logs,
untrusted event and AI data handled as data. Route guards in the browser are for usability only.

## Limitations

- Simulated data only; ML metrics describe the pipeline, not performance on real traffic.
- SQLite and an in-process event bus: a single-instance design.
- No token revocation before expiry, no HTTPS or proxy handling, API docs are public in development.
- No password reset, MFA, or user disable/edit screen; no report export.
- Rules use fixed thresholds and UTC business hours.