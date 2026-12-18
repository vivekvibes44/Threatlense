import asyncio
from typing import cast

import pytest
from sqlalchemy import select
from starlette.websockets import WebSocket, WebSocketDisconnect

from app.core.config import get_settings
from app.core.event_bus import ALERT_CREATED, EVENTS_INGESTED
from app.models.user import User
from app.websocket.manager import ConnectionManager

ORIGIN = {"origin": "http://localhost:5173"}


@pytest.fixture
def ws_ready(monkeypatch, session_factory):
    """Point the WebSocket route's authentication at the test database."""
    monkeypatch.setattr("app.api.routes.websocket.session_factory", session_factory)


def headers_for(client):
    name = get_settings().auth_cookie_name
    return {**ORIGIN, "cookie": f"{name}={client.cookies.get(name)}"}


def test_a_signed_out_visitor_is_refused(client, ws_ready):
    with pytest.raises(WebSocketDisconnect) as refused:
        with client.websocket_connect("/api/ws", headers=ORIGIN):
            pass
    assert refused.value.code == 1008


def test_a_foreign_origin_is_refused(admin_client, ws_ready):
    headers = {**headers_for(admin_client), "origin": "https://evil.example"}
    with pytest.raises(WebSocketDisconnect) as refused:
        with admin_client.websocket_connect("/api/ws", headers=headers):
            pass
    assert refused.value.code == 1008


def test_a_signed_in_user_gets_a_greeting_and_a_pong(admin_client, ws_ready):
    with admin_client.websocket_connect("/api/ws", headers=headers_for(admin_client)) as ws:
        assert ws.receive_json() == {"type": "connected"}
        ws.send_text("ping")
        assert ws.receive_json() == {"type": "pong"}


def test_a_disabled_account_loses_live_updates_at_the_next_ping(admin_client, ws_ready, db_session):
    with admin_client.websocket_connect("/api/ws", headers=headers_for(admin_client)) as ws:
        assert ws.receive_json() == {"type": "connected"}
        boss = db_session.scalar(select(User).where(User.username == "boss"))
        boss.is_active = False
        db_session.commit()

        ws.send_text("ping")

        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 1008


def test_the_connection_limit_is_enforced(admin_client, ws_ready, monkeypatch):
    monkeypatch.setattr(get_settings(), "websocket_max_connections", 1)
    headers = headers_for(admin_client)
    with admin_client.websocket_connect("/api/ws", headers=headers) as first:
        assert first.receive_json() == {"type": "connected"}
        with pytest.raises(WebSocketDisconnect) as refused:
            with admin_client.websocket_connect("/api/ws", headers=headers):
                pass
        assert refused.value.code == 1013


# ------------------------------------------------- the connection manager alone

class FakeSocket:
    def __init__(self, fail=False):
        self.fail, self.sent, self.accepted, self.closed_with = fail, [], False, None

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000):
        self.closed_with = code

    async def send_json(self, message):
        if self.fail:
            raise RuntimeError("broken connection")
        self.sent.append(message)


def test_bus_events_reach_every_connected_client():
    async def scenario():
        manager, first, second = ConnectionManager(), FakeSocket(), FakeSocket()
        manager.bind_loop(asyncio.get_running_loop())
        assert await manager.connect(cast(WebSocket, first), max_connections=5) and await manager.connect(
            cast(WebSocket, second), max_connections=5
        )

        manager.handle_bus_event(ALERT_CREATED, {"id": 1})
        await asyncio.sleep(0.05)

        for socket in (first, second):
            assert socket.accepted
            assert socket.sent[0]["type"] == ALERT_CREATED and socket.sent[0]["data"] == {"id": 1}
            assert "sent_at" in socket.sent[0]

    asyncio.run(scenario())


def test_the_event_stream_is_throttled_but_alerts_are_not():
    async def scenario():
        manager, socket = ConnectionManager(), FakeSocket()
        manager.bind_loop(asyncio.get_running_loop())
        await manager.connect(cast(WebSocket, socket), max_connections=5)

        manager.handle_bus_event(EVENTS_INGESTED, {"count": 1})
        manager.handle_bus_event(EVENTS_INGESTED, {"count": 1})
        manager.handle_bus_event(ALERT_CREATED, {"id": 1})
        manager.handle_bus_event(ALERT_CREATED, {"id": 2})
        await asyncio.sleep(0.05)

        types = [message["type"] for message in socket.sent]
        assert types.count(EVENTS_INGESTED) == 1 and types.count(ALERT_CREATED) == 2

    asyncio.run(scenario())


def test_a_broken_client_is_dropped_without_affecting_others():
    async def scenario():
        manager, good, bad = ConnectionManager(), FakeSocket(), FakeSocket(fail=True)
        manager.bind_loop(asyncio.get_running_loop())
        await manager.connect(cast(WebSocket, good), max_connections=5)
        await manager.connect(cast(WebSocket, bad), max_connections=5)

        manager.handle_bus_event(ALERT_CREATED, {"id": 1})
        await asyncio.sleep(0.05)

        assert len(good.sent) == 1 and manager.connection_count == 1

    asyncio.run(scenario())


def test_the_manager_refuses_connections_over_the_limit():
    async def scenario():
        manager, first, second = ConnectionManager(), FakeSocket(), FakeSocket()
        assert await manager.connect(cast(WebSocket, first), max_connections=1) is True
        assert await manager.connect(cast(WebSocket, second), max_connections=1) is False
        assert second.closed_with == 1013 and not second.accepted

    asyncio.run(scenario())


def test_publishing_before_the_loop_is_bound_does_nothing():
    ConnectionManager().handle_bus_event(ALERT_CREATED, {"id": 1})