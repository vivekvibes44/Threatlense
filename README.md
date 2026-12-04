# ThreatLens AI

AI-driven cybersecurity intelligence and threat monitoring platform: a SIEM-style
learning and portfolio project. It is **not** a production security product.

**Status:** Phase 1 (project foundation) complete. Authentication, event simulation,
detection and the other features are planned but **not implemented yet**.

## Prerequisites

- Python 3.12
- Node.js 20.19+ or 22.12+ (and npm)
- Git

## Backend setup (PowerShell)

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
alembic upgrade head
uvicorn app.main:app --reload --reload-dir app
```

- Health check: http://127.0.0.1:8000/api/health
- Interactive API docs: http://127.0.0.1:8000/docs

Run all backend commands from the `backend/` folder.

## Frontend setup

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. The dev server proxies `/api` requests to the backend,
so start the backend first.

## Tests

```powershell
cd backend
pytest
```

## Current limitations

- No authentication or user management yet.
- No frontend tests yet.
- Only the health endpoint and a baseline database migration exist.