import logging
from collections import defaultdict
from collections.abc import Callable
from threading import RLock
from typing import Any

logger = logging.getLogger(__name__)

Handler = Callable[[str, dict[str, Any]], None]

# Topic names used across the application.
EVENTS_INGESTED = "events.ingested"
ALERT_CREATED = "alert.created"
ALERT_UPDATED = "alert.updated"
INCIDENT_CREATED = "incident.created"
INCIDENT_UPDATED = "incident.updated"
SIMULATION_UPDATED = "simulation.updated"
RESPONSE_UPDATED = "response.updated"


class EventBus:
    """A tiny in-process publish/subscribe helper (no external infrastructure).

    Handlers run in the publishing thread, and a failing handler is logged but
    never stops the publisher or the other handlers.
    """

    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)
        self._lock = RLock()

    def subscribe(self, topic: str, handler: Handler) -> None:
        with self._lock:
            if handler not in self._handlers[topic]:
                self._handlers[topic].append(handler)

    def unsubscribe(self, topic: str, handler: Handler) -> None:
        with self._lock:
            if handler in self._handlers[topic]:
                self._handlers[topic].remove(handler)

    def publish(self, topic: str, payload: dict[str, Any]) -> None:
        with self._lock:
            handlers = list(self._handlers[topic])
        for handler in handlers:
            try:
                handler(topic, payload)
            except Exception:  # noqa: BLE001 - a subscriber must not break the pipeline
                logger.exception("Event bus handler failed for topic %s", topic)


bus = EventBus()