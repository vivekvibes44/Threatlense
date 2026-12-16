import jwt
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.database import SessionLocal
from app.models.user import User
from app.websocket.manager import manager as connection_manager

router = APIRouter(tags=["live updates"])

# A module-level name so tests can point it at a test database.
session_factory = SessionLocal


def _is_authenticated(token: str | None) -> bool:
    """A valid token for a user who exists and is still active."""
    if not token:
        return False
    settings = get_settings()
    try:
        user_id = decode_access_token(token, settings.jwt_secret_key.get_secret_value())
    except jwt.InvalidTokenError:
        return False
    with session_factory() as db:
        user = db.get(User, user_id)
        return user is not None and user.is_active


@router.websocket("/ws")
async def live_updates(websocket: WebSocket) -> None:
    """Live notifications: small summaries that tell the client what to refresh."""
    settings = get_settings()

    # Cross-site WebSocket hijacking defence: browsers always send Origin.
    origin = websocket.headers.get("origin")
    host = websocket.headers.get("host", "")
    if (
        origin is not None
        and origin not in settings.allowed_origins
        and origin not in {f"http://{host}", f"https://{host}"}
    ):
        await websocket.close(code=1008)
        return

    token = websocket.cookies.get(settings.auth_cookie_name)
    if not await run_in_threadpool(_is_authenticated, token):
        await websocket.close(code=1008)
        return

    if not await connection_manager.connect(
        websocket, max_connections=settings.websocket_max_connections
    ):
        return

    try:
        await websocket.send_json({"type": "connected"})
        while True:
            await websocket.receive_text()  # the client pings about every 25 seconds
            # Check again, so a disabled account loses its live updates promptly.
            if not await run_in_threadpool(_is_authenticated, token):
                await websocket.close(code=1008)
                break
            await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        connection_manager.disconnect(websocket)