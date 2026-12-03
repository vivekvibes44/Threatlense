from fastapi import FastAPI

from app.api.routes import health

app = FastAPI(
    title="ThreatLens AI API",
    description="Backend API for the ThreatLens AI security monitoring platform.",
    version="0.1.0",
)

app.include_router(health.router, prefix="/api")