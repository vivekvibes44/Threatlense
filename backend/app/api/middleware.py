from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class OriginCheckMiddleware:
    """Reject state-changing browser requests that come from an untrusted origin.

    Requests without an Origin header (curl, tests, other non-browser clients)
    pass: CSRF needs a browser, and browsers always send Origin on cross-site
    POSTs. The API's own docs page is same-origin and is allowed.
    """

    def __init__(self, app: ASGIApp, allowed_origins: list[str]) -> None:
        self.app = app
        self.allowed_origins = set(allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in SAFE_METHODS:
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            same_origin = f"{scope['scheme']}://{headers.get('host', '')}"
            if (
                origin is not None
                and origin not in self.allowed_origins
                and origin != same_origin
            ):
                response = JSONResponse(
                    status_code=403, content={"detail": "Origin not allowed"}
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)