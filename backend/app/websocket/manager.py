import asyncio
import logging
import time
from typing import Any

from fastapi import WebSocket

from app.core.event_bus import (
    ALERT_CREATED,
    ALERT_UPDATED,
    EVENTS_INGESTED,
    INCIDENT_CREATED,
    INCIDENT_UPDATED,
    RESPONSE_UPDATED,
    SIMULATION_UPDATED,
    bus,
)
from app.db.types import utc_now

logger = logging.getLogger(__name__)

TOPICS = (
    EVENTS_INGESTED,
    ALERT_CREATED,
    ALERT_UPDATED,
    INCIDENT_CREATED,
    INCIDENT_UPDATED,
    SIMULATION_UPDATED,
    RESPONSE_UPDATED,
)
SEND_TIMEOUT_SECONDS = 2.0
MIN_EVENTS_MESSAGE_INTERVAL_SECONDS = 0.5  # "new events" is the chattiest topic


class ConnectionManager:
    """Tracks open WebSocket connections and broadcasts bus messages to them.

    The bus is called from simulation threads, so delivery to the web server's
    event loop goes through run_coroutine_threadsafe.
    """

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._last_events_message = 0.0

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def connection_count(self) -> int:
        return len(self._connections)

    async def connect(self, websocket: WebSocket, *, max_connections: int) -> bool:
        """Accept an already-authenticated connection, unless the limit is reached."""
        if len(self._connections) >= max_connections:
            await websocket.close(code=1013)  # "try again later"
            return False
        await websocket.accept()
        self._connections.add(websocket)
        return True

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        for websocket in list(self._connections):
            try:
                await asyncio.wait_for(websocket.send_json(message), timeout=SEND_TIMEOUT_SECONDS)
            except Exception:  # noqa: BLE001 - a slow or broken client is simply dropped
                self._connections.discard(websocket)
                logger.info("Dropped a WebSocket client that could not receive")

    def handle_bus_event(self, topic: str, payload: dict[str, Any]) -> None:
        """Event-bus handler. Runs in the publishing thread."""
        if topic == EVENTS_INGESTED:
            now = time.monotonic()
            if now - self._last_events_message < MIN_EVENTS_MESSAGE_INTERVAL_SECONDS:
                return
            self._last_events_message = now

        loop = self._loop
        if loop is None or loop.is_closed() or not self._connections:
            return
        message = {"type": topic, "data": payload, "sent_at": utc_now().isoformat()}
        asyncio.run_coroutine_threadsafe(self.broadcast(message), loop)

    async def close_all(self) -> None:
        for websocket in list(self._connections):
            try:
                await websocket.close(code=1001)  # "going away"
            except Exception:  # noqa: BLE001
                pass
        self._connections.clear()


manager = ConnectionManager()


def register_bus_handlers() -> None:
    for topic in TOPICS:
        bus.subscribe(topic, manager.handle_bus_event)


def unregister_bus_handlers() -> None:
    for topic in TOPICS:
        bus.unsubscribe(topic, manager.handle_bus_event)