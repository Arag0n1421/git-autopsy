#!/usr/bin/env python3
"""Standalone deterministic reproduction suite for encode/starlette HEAD bugs.

Imports and exercises live HEAD source directly from:
  $GIT_AUTOPSY_TARGETS_DIR/encode__starlette
"""

from __future__ import annotations

import asyncio
import functools
import os
import sys
import tempfile
import types
from pathlib import Path

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "encode__starlette" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "encode__starlette") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "encode__starlette").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "encode__starlette")))
sys.path.insert(0, str(REPO_ROOT))

# Starlette derives `starlette._version` at wheel-build time via hatch-vcs (commit c150aac3).
# Provide an in-memory stub when importing directly from a clean git checkout so the
# repository working tree remains 100% unmodified.
try:
    import starlette._version  # type: ignore[import-not-found]  # noqa: F401
except ModuleNotFoundError:
    _ver_mod = types.ModuleType("starlette._version")
    _ver_mod.__version__ = "0.0.0+git"  # type: ignore[attr-defined]
    sys.modules["starlette._version"] = _ver_mod

from starlette.applications import Starlette  # noqa: E402
from starlette.datastructures import URL, URLPath  # noqa: E402
from starlette.middleware import Middleware  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.middleware.body_limit import (  # noqa: E402
    MAX_BODY_SIZE_SCOPE_KEY,
    RequestBodyLimitMiddleware,
)
from starlette.middleware.gzip import GZipMiddleware  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse, PlainTextResponse, Response  # noqa: E402
from starlette.routing import Mount, NoMatchFound, Route, Router, WebSocketRoute  # noqa: E402
from starlette.types import ASGIApp, Message, Receive, Scope, Send  # noqa: E402
from starlette.websockets import WebSocket  # noqa: E402


def repro_bug_1_urlpath_and_url_delimiter_leak() -> str:
    """BUG-1: URLPath and URL(**components) omit '?'/'#' escaping and hostless '//' guard from 3214cd06."""
    async def item_detail(request: Request) -> Response:
        return PlainTextResponse("ok")

    router = Router([Route("/items/{item_id:path}", endpoint=item_detail, name="item_detail")])

    # Compare URL(scope=...) (patched in 3214cd06) vs URLPath / url_path_for / make_absolute_url:
    raw_param = "doc?admin=true#frag"
    scope_url = URL(
        scope={
            "type": "http",
            "scheme": "https",
            "path": f"/items/{raw_param}",
            "query_string": b"",
            "headers": [(b"host", b"example.org")],
        }
    )
    assert scope_url.path == "/items/doc%3Fadmin=true%23frag"
    assert scope_url.query == ""
    assert scope_url.fragment == ""

    url_path = router.url_path_for("item_detail", item_id=raw_param)
    abs_url = url_path.make_absolute_url("https://example.org")

    # On live HEAD, URLPath leaves '?' and '#' unescaped, so make_absolute_url()
    # truncates .path to '/items/doc' and injects query='admin=true', fragment='frag'.
    assert str(url_path) == "/items/doc?admin=true#frag", f"Unexpected url_path: {url_path!r}"
    assert abs_url.path == "/items/doc", f"Unexpected abs_url.path: {abs_url.path!r}"
    assert abs_url.query == "admin=true", f"Unexpected abs_url.query: {abs_url.query!r}"
    assert abs_url.fragment == "frag", f"Unexpected abs_url.fragment: {abs_url.fragment!r}"

    # Also verify Request.url_for() (which delegates to url_path_for().make_absolute_url()):
    req = Request(
        {
            "type": "http",
            "scheme": "https",
            "path": "/",
            "query_string": b"",
            "headers": [(b"host", b"example.org")],
            "router": router,
        }
    )
    for_url = req.url_for("item_detail", item_id=raw_param)
    assert for_url.path == "/items/doc"
    assert for_url.query == "admin=true"
    assert for_url.fragment == "frag"

    return (
        f"[REPRODUCED] BUG-1: url_path_for('item_detail', item_id={raw_param!r}) -> {str(url_path)!r}; "
        f"Request.url_for() / make_absolute_url() truncated path={for_url.path!r} and injected "
        f"query={for_url.query!r}, fragment={for_url.fragment!r} (whereas URL(scope=...) escaped to {scope_url.path!r})"
    )


async def _repro_bug_2_async() -> str:
    """BUG-2: GZipMiddleware and BaseHTTPMiddleware crash when http.response.start headers is a tuple."""
    async def tuple_headers_asgi_app(scope: Scope, receive: Receive, send: Send) -> None:
        # Per ASGI HTTP spec (and Headers(scope=...) comment from commit 9aa0db4b),
        # `headers` may be a tuple or any iterable of (bytes, bytes) pairs, not only a list.
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": ((b"content-type", b"text/plain; charset=utf-8"),),
            }
        )
        await send({"type": "http.response.body", "body": b"A" * 64, "more_body": False})

    async def empty_receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    sent_messages: list[Message] = []

    async def collect_send(message: Message) -> None:
        sent_messages.append(message)

    gzip_app = GZipMiddleware(tuple_headers_asgi_app, minimum_size=10)
    gzip_scope: Scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [(b"accept-encoding", b"gzip")],
    }
    gzip_err: str | None = None
    try:
        await gzip_app(gzip_scope, empty_receive, collect_send)
    except AttributeError as exc:
        gzip_err = f"{type(exc).__name__}: {exc}"

    assert gzip_err is not None and "'tuple' object has no attribute 'append'" in gzip_err, (
        f"Expected AttributeError in GZipMiddleware, got: {gzip_err!r}"
    )

    async def add_header_dispatch(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["x-custom"] = "1"
        return response

    base_app = BaseHTTPMiddleware(tuple_headers_asgi_app, dispatch=add_header_dispatch)
    base_scope: Scope = {"type": "http", "method": "GET", "path": "/", "headers": []}
    base_err: str | None = None
    try:
        await base_app(base_scope, empty_receive, collect_send)
    except AttributeError as exc:
        base_err = f"{type(exc).__name__}: {exc}"

    assert base_err is not None and "'tuple' object has no attribute 'append'" in base_err, (
        f"Expected AttributeError in BaseHTTPMiddleware, got: {base_err!r}"
    )

    return (
        f"[REPRODUCED] BUG-2: GZipMiddleware crashed with ({gzip_err}) and "
        f"BaseHTTPMiddleware crashed with ({base_err}) on ASGI tuple response headers"
    )


def repro_bug_3_partial_endpoint_route_name_collision() -> str:
    """BUG-3: get_name() fails to unwrap functools.partial, naming all partial routes 'partial'."""
    async def fetch_users(role: str, request: Request) -> Response:
        return JSONResponse({"role": role})

    async def fetch_orders(region: str, request: Request) -> Response:
        return JSONResponse({"region": region})

    async def ws_notifications(channel: str, websocket: WebSocket) -> None:
        await websocket.close()

    r_users = Route("/users", functools.partial(fetch_users, "admin"))
    r_orders = Route("/orders", functools.partial(fetch_orders, "eu"))
    r_ws = WebSocketRoute("/ws", functools.partial(ws_notifications, "alerts"))
    router = Router(routes=[r_users, r_orders, r_ws])

    assert r_users.name == "partial", f"Expected 'partial', got {r_users.name!r}"
    assert r_orders.name == "partial", f"Expected 'partial', got {r_orders.name!r}"
    assert r_ws.name == "partial", f"Expected 'partial', got {r_ws.name!r}"

    lookup_failed = False
    try:
        router.url_path_for("fetch_users")
    except NoMatchFound:
        lookup_failed = True
    assert lookup_failed, "Expected NoMatchFound for url_path_for('fetch_users')"

    # Both HTTP routes + WebSocketRoute collide under name='partial'; second route is unreachable by name.
    shadowed = str(router.url_path_for("partial"))
    assert shadowed == "/users"

    return (
        f"[REPRODUCED] BUG-3: Route(partial(fetch_users)).name={r_users.name!r}, "
        f"Route(partial(fetch_orders)).name={r_orders.name!r}, "
        f"WebSocketRoute(partial(ws_notifications)).name={r_ws.name!r}; "
        f"url_path_for('fetch_users') raised NoMatchFound and 'partial' shadowed '/orders' -> {shadowed!r}"
    )


async def _repro_bug_4_async() -> str:
    """BUG-4: Nested RequestBodyLimitResponder mutates scope & active_responder without try/finally restoration."""
    observed_after_mount: dict[str, object] = {}

    class OuterInspectorMiddleware:
        def __init__(self, app: ASGIApp) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            observed_after_mount["before"] = scope.get(MAX_BODY_SIZE_SCOPE_KEY)
            await self.app(scope, receive, send)
            observed_after_mount["after"] = scope.get(MAX_BODY_SIZE_SCOPE_KEY)

    async def handle_404_reading_body(request: Request, exc: Exception) -> Response:
        observed_after_mount["in_404_scope_limit"] = request.scope.get(MAX_BODY_SIZE_SCOPE_KEY)
        # Outer app configured max_body_size=5, so a 404 outside any matched upload endpoint
        # should NOT allow reading an 80-byte body!
        body = await request.body()
        observed_after_mount["in_404_body_len"] = len(body)
        return PlainTextResponse(f"404-read-{len(body)}", status_code=404)

    async def upload_ok(request: Request) -> Response:
        return PlainTextResponse("uploaded")

    app = Starlette(
        max_body_size=5,
        middleware=[Middleware(OuterInspectorMiddleware)],
        exception_handlers={404: handle_404_reading_body},
        routes=[
            Mount(
                "/upload",
                max_body_size=100,
                routes=[Route("/files", upload_ok, methods=["POST"])],
            )
        ],
    )

    payload = b"X" * 80
    messages = iter([{"type": "http.request", "body": payload, "more_body": False}])

    async def receive() -> Message:
        return next(messages, {"type": "http.request", "body": b"", "more_body": False})

    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    scope_404: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/upload/missing",
        "query_string": b"",
        "headers": [(b"content-length", str(len(payload)).encode("ascii"))],
    }
    await app(scope_404, receive, send)

    # Because Mount('/upload', max_body_size=100) overwrote active_responder.max_body_size=100
    # and scope['starlette.max_body_size']=100 without a try/finally restore when /upload/missing
    # raised 404, the outer 404 handler and outer middleware observed limit=100 and read 80 bytes
    # despite app max_body_size=5!
    assert observed_after_mount["before"] == 5
    assert observed_after_mount["in_404_scope_limit"] == 100
    assert observed_after_mount["in_404_body_len"] == 80
    assert observed_after_mount["after"] == 100

    # Also verify direct nested RequestBodyLimitMiddleware leaks scope[MAX_BODY_SIZE_SCOPE_KEY]
    inner_seen: list[int] = []

    async def leaf(scope: Scope, receive: Receive, send: Send) -> None:
        inner_seen.append(scope[MAX_BODY_SIZE_SCOPE_KEY])

    nested = RequestBodyLimitMiddleware(RequestBodyLimitMiddleware(leaf, max_body_size=50), max_body_size=5)
    direct_scope: Scope = {"type": "http", "method": "POST", "path": "/", "headers": []}

    async def check_outer_after_inner(scope: Scope, receive: Receive, send: Send) -> None:
        await RequestBodyLimitMiddleware(leaf, max_body_size=50)(scope, receive, send)
        observed_after_mount["nested_restored_to_outer"] = scope[MAX_BODY_SIZE_SCOPE_KEY]

    await RequestBodyLimitMiddleware(check_outer_after_inner, max_body_size=5)(direct_scope, receive, send)
    assert observed_after_mount["nested_restored_to_outer"] == 50  # Leaked 50 instead of restoring 5!

    return (
        f"[REPRODUCED] BUG-4: Nested RequestBodyLimitResponder leaked max_body_size=100 after "
        f"Mount 404 unwind (before={observed_after_mount['before']}, "
        f"in_404_limit={observed_after_mount['in_404_scope_limit']}, "
        f"in_404_read_bytes={observed_after_mount['in_404_body_len']}, "
        f"after_mount={observed_after_mount['after']}, "
        f"nested_scope_after_exit={observed_after_mount['nested_restored_to_outer']})"
    )


def main() -> int:
    results = [
        repro_bug_1_urlpath_and_url_delimiter_leak(),
        asyncio.run(_repro_bug_2_async()),
        repro_bug_3_partial_endpoint_route_name_collision(),
        asyncio.run(_repro_bug_4_async()),
    ]
    for line in results:
        print(line)
    print(f"ALL {len(results)} STARLETTE HEAD BUGS DETERMINISTICALLY REPRODUCED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
