import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.exc import OperationalError

from app.api.middleware import OriginCheckMiddleware
from app.api.routes import (
    alerts,
    anomaly,
    assistant,
    audit,
    auth,
    dashboard,
    detection_rules,
    events,
    health,
    incidents,
    investigations,
    mitre,
    response_actions,
    simulations,
    threat_intelligence,
    users,
    websocket,
)
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.database import SessionLocal
from app.services.detection_rules import seed_default_rules
from app.simulator.manager import mark_orphaned_runs, simulation_manager
from app.threat_intel.service import seed_threat_indicators
from app.websocket.manager import (
    manager as connection_manager,
    register_bus_handlers,
    unregister_bus_handlers,
)

settings = get_settings()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Start-up and shut-down work for the whole application."""
    configure_logging(settings.log_level)

    try:
        with application.state.session_factory() as db:
            rules = seed_default_rules(db)
            indicators = seed_threat_indicators(db)
            interrupted = mark_orphaned_runs(db)
    except OperationalError as exc:
        raise RuntimeError(
            "The database is missing tables. Run 'alembic upgrade head' in the backend folder."
        ) from exc
    logger.info(
        "Started: %s rules, %s indicators added, %s interrupted simulations marked failed",
        rules, indicators, interrupted,
    )

    connection_manager.bind_loop(asyncio.get_running_loop())
    register_bus_handlers()
    try:
        yield
    finally:
        unregister_bus_handlers()
        await asyncio.to_thread(simulation_manager.shutdown)
        await connection_manager.close_all()


app = FastAPI(
    title=f"{settings.app_name} API",
    description="Backend API for the ThreatLens AI security monitoring platform.",
    version="0.1.0",
    lifespan=lifespan,
)
# Tests replace this with a factory for a temporary database.
app.state.session_factory = SessionLocal

app.add_middleware(OriginCheckMiddleware, allowed_origins=settings.allowed_origins)

for router in (
    health.router,
    auth.router,
    users.router,
    audit.router,
    events.router,
    simulations.router,
    detection_rules.router,
    anomaly.router,
    alerts.router,
    incidents.router,
    threat_intelligence.router,
    mitre.router,
    investigations.router,
    response_actions.router,
    assistant.router,
    dashboard.router,
    websocket.router,
):
    app.include_router(router, prefix="/api")