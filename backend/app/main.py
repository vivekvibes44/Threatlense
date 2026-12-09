from fastapi import FastAPI

from app.api.middleware import OriginCheckMiddleware
from app.api.routes import auth, audit, health, users
from app.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=f"{settings.app_name} API",
    description="Backend API for the ThreatLens AI security monitoring platform.",
    version="0.1.0",
)

app.add_middleware(OriginCheckMiddleware, allowed_origins=settings.allowed_origins)

app.include_router(health.router, prefix="/api")
app.include_router(auth.router, prefix="/api")
app.include_router(users.router, prefix="/api")
app.include_router(audit.router, prefix="/api")