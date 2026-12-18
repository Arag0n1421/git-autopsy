r"""Standalone deterministic HEAD reproduction script for modelcontextprotocol/python-sdk (mcp__python-sdk).

Imports and executes live HEAD modules from `$GIT_AUTOPSY_TARGETS_DIR/mcp__python-sdk`
to verify 5 unpatched cross-history bugs on HEAD (85cb512091ffe53ecb10b383b30a72b23f847aef):

- BUG-1: `TransportSecurityMiddleware` wildcard-port `_is_allowed()` accepts arbitrary external domains via
         RFC 3986 userinfo (`http://127.0.0.1:80@evil.example`) or subdomain suffixes (`http://localhost:8080.evil.example`)
         because `value.startswith(entry.removesuffix("*"))` fails to verify numeric port digits
         (origin commit 91f8ed5c303e6c0d2867642b0fea1d65442c7e37).
- BUG-2: Aliased tool callables fail across `accepted_keywords()` and `func_metadata()`: `accepted_keywords()`
         includes already-bound `self` on bound methods / callable instances and bound positional args on
         `functools.partial`, causing `Tool._to_keywords()` to skip alias translation and crash `call_tool()`
         with `UnexpectedToolError`, while `func_metadata()` clobbers user `Field(alias=...)` on `BaseModel`-shadowing
         parameter names (`schema`) and crashes on `functools.partial` without `__name__`
         (origin commit b5414b10d91f9da3186df61c6a9395be5b9ad719).
- BUG-3: `FuncMetadata.pre_parse_json()` and `_takes_text()` fail to recognize `NewType(..., str)`, `StrEnum`,
         and string `Literal[...]` parameters as text, silently corrupting `"null"` into `None` on optional
         text types and failing validation on JSON-shaped strings (`"[1, 2]"`, `'{"id": 42}'`)
         (origin commit cd57da6dfb8489b71f35f860557bc15e03cd58f0).
- BUG-4: `ClientAuthenticator` uses case-sensitive `"Basic "` prefix matching at `/token` and `/revoke`,
         rejecting RFC 9110 case-insensitive `Authorization: basic <b64>` headers while `basic_challenge_headers()`
         recognizes them case-insensitively and replies with `WWW-Authenticate: Basic realm="mcp"`
         (origin commit 89e3cbb81fe8f2001c37aa6f821fe0a6b1ef7e34).
- BUG-5: `OAuthClientProvider._auth_flow()` overwrites `self.context.client_metadata.scope` in-place via
         `select_scopes` *before* checking `_step_up_declined()`, permanently wiping scopes like `offline_access`
         (not echoed in `tokens.scope`) from SEP-2350 step-up state when a 403 `insufficient_scope` step-up is declined
         (origin commit 13311316502a1aab549f7226ffcab3fc3da7ef45 + ec85113888fa75418b57677b96bed3843c4efa6b).
"""

from __future__ import annotations

import base64
import functools
import os
import sys
import tempfile
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, NewType

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "mcp__python-sdk" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "mcp__python-sdk") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "mcp__python-sdk").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "mcp__python-sdk")))
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "src" / "mcp-types"))

import anyio  # noqa: E402
import httpx2  # noqa: E402
import mcp  # noqa: E402
from mcp.client.auth.oauth2 import OAuthClientProvider, TokenStorage  # noqa: E402
from mcp.server.auth._challenge import basic_challenge_headers  # noqa: E402
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import UnexpectedToolError  # noqa: E402
from mcp.server.mcpserver.tools.base import Tool  # noqa: E402
from mcp.server.transport_security import (  # noqa: E402
    TransportSecurityMiddleware,
    TransportSecuritySettings,
    _is_allowed,
)
from mcp.shared._callable_inspection import accepted_keywords  # noqa: E402
from mcp.shared.auth import (  # noqa: E402
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthMetadata,
    OAuthToken,
    ProtectedResourceMetadata,
)
from pydantic import Field, ValidationError  # noqa: E402
from starlette.requests import Request  # noqa: E402


def _make_starlette_request(
    *,
    method: str = "POST",
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]],
    body: bytes = b"{}",
) -> Request:
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
    }
    sent = False

    async def receive() -> dict[str, object]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    return Request(scope, receive)


async def repro_bug_1() -> None:
    print("=== BUG-1: TransportSecurityMiddleware wildcard-port prefix bypass (server/transport_security.py) ===")
    settings = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
    )
    middleware = TransportSecurityMiddleware(settings)

    spoofed_origin = "http://127.0.0.1:80@evil.example"
    spoofed_subdomain_origin = "http://localhost:8080.evil.example"
    spoofed_host = "127.0.0.1:80@evil.example"

    assert _is_allowed(spoofed_origin, settings.allowed_origins) is True
    assert _is_allowed(spoofed_subdomain_origin, settings.allowed_origins) is True
    assert _is_allowed(spoofed_host, settings.allowed_hosts) is True

    req = _make_starlette_request(
        headers=[
            (b"content-type", b"application/json"),
            (b"host", spoofed_host.encode("ascii")),
            (b"origin", spoofed_origin.encode("ascii")),
        ]
    )
    rejection = await middleware.validate_request(req, is_post=True)
    assert rejection is None, f"Expected bypass (None), got {rejection}"
    print(
        f"[BUG-1 REPRODUCED] TransportSecurityMiddleware accepted Host={spoofed_host!r} and "
        f"Origin={spoofed_origin!r} / {spoofed_subdomain_origin!r} against '127.0.0.1:*' / 'localhost:*'."
    )


async def repro_bug_2() -> None:
    print("=== BUG-2: Aliased tool failure on bound methods, partials, and BaseModel-shadowing names ===")

    class LinkHandler:
        def resolve(self, self_link: Annotated[str, Field(alias="self")]) -> str:
            return f"resolved:{self_link}"

    bound_method = LinkHandler().resolve
    kw_bound = accepted_keywords(bound_method)
    assert kw_bound is not None and "self" in kw_bound, f"Expected 'self' in {kw_bound}"

    srv = MCPServer("repro")
    srv.add_tool(bound_method, name="resolve_link")
    try:
        await srv.call_tool("resolve_link", {"self": "https://example.com/item/1"})
        raise AssertionError("Expected UnexpectedToolError on bound method with alias='self'")
    except UnexpectedToolError as exc:
        print(
            f"[BUG-2a REPRODUCED] Bound method accepted_keywords={sorted(kw_bound)} caused call_tool('resolve_link', "
            f"{{'self': ...}}) to skip alias translation and fail with {type(exc).__name__}: {exc}"
        )

    def _with_client(client: str, target_client: Annotated[str, Field(alias="client")]) -> str:
        return f"{client}->{target_client}"

    bare_partial = functools.partial(_with_client, "fixed-client")
    try:
        srv.add_tool(bare_partial, name="bare_partial_alias")
        raise AssertionError("Expected AttributeError from func_metadata accessing bare_partial.__name__")
    except AttributeError as exc:
        print(f"[BUG-2b REPRODUCED] add_tool(functools.partial(...), name=...) crashed in func_metadata: {exc}")

    named_partial = functools.partial(_with_client, "fixed-client")
    named_partial.__name__ = "named_partial_alias"  # type: ignore[attr-defined]
    kw_partial = accepted_keywords(named_partial)
    assert kw_partial is not None and "client" in kw_partial
    srv.add_tool(named_partial, name="named_partial_alias")
    try:
        await srv.call_tool("named_partial_alias", {"client": "override"})
        raise AssertionError("Expected UnexpectedToolError on positional partial with alias='client'")
    except UnexpectedToolError as exc:
        print(
            f"[BUG-2c REPRODUCED] functools.partial accepted_keywords={sorted(kw_partial)} included bound positional "
            f"'client', failing call_tool with {type(exc).__name__}: {exc}"
        )

    def check_json_schema(schema: Annotated[str, Field(alias="$schema")]) -> str:
        return schema

    schema_tool = Tool.from_function(check_json_schema)
    published_props = list(schema_tool.parameters.get("properties", {}).keys())
    assert published_props == ["schema"], f"Expected clobbered ['schema'], got {published_props}"
    print(
        f"[BUG-2d REPRODUCED] Parameter `schema: Annotated[str, Field(alias='$schema')]` had its '$schema' alias "
        f"clobbered by func_metadata; published properties={published_props}."
    )


class _ReproMode(StrEnum):
    ARRAY_LITERAL = "[1, 2]"
    RAW = "raw"


FilterExpr = NewType("FilterExpr", str)


def repro_bug_3() -> None:
    print("=== BUG-3: FuncMetadata.pre_parse_json / _takes_text corrupts 'null' and JSON strings on text types ===")

    def query_items(
        expr: FilterExpr | None = None,
        lit: Literal["[1, 2]", "null", "other"] | None = None,
        mode: _ReproMode = _ReproMode.RAW,
    ) -> str:
        return f"{expr}|{lit}|{mode}"

    tool = Tool.from_function(query_items)

    # 1. Silent corruption: passing literal 4-char string "null" becomes Python None!
    validated_null = tool.fn_metadata.validate_arguments({"expr": "null", "lit": "null"})
    assert validated_null["expr"] is None and validated_null["lit"] is None, f"Got {validated_null}"
    print(
        f"[BUG-3a REPRODUCED] Passing string 'null' to `NewType('FilterExpr', str) | None` and "
        f"`Literal['[1, 2]', 'null', 'other'] | None` silently corrupted values to: {validated_null!r}"
    )

    # 2. Validation crash on JSON-shaped string sent to NewType(..., str) | None
    try:
        tool.fn_metadata.validate_arguments({"expr": '{"id": 42}'})
        raise AssertionError("Expected ValidationError on JSON-object string for NewType(..., str)")
    except ValidationError as exc:
        err_type = exc.errors()[0]["type"]
        print(
            f"[BUG-3b REPRODUCED] Passing '{{\"id\": 42}}' to `NewType('FilterExpr', str) | None` raised "
            f"ValidationError ({err_type}) because pre_parse_json decoded it into a dict."
        )

    # 3. Validation crash on JSON-array string sent to StrEnum & Literal
    for field_key in ("lit", "mode"):
        try:
            tool.fn_metadata.validate_arguments({field_key: "[1, 2]"})
            raise AssertionError(f"Expected ValidationError for {field_key}='[1, 2]'")
        except ValidationError as exc:
            err_type = exc.errors()[0]["type"]
            print(
                f"[BUG-3c REPRODUCED] Passing valid member '[1, 2]' to `{field_key}` raised ValidationError ({err_type})."
            )


async def repro_bug_4() -> None:
    print("=== BUG-4: ClientAuthenticator rejects RFC 9110 lowercase 'basic' auth while _challenge recognizes it ===")

    class _Provider:
        async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
            if client_id == "demo-client":
                return OAuthClientInformationFull(
                    client_id="demo-client",
                    client_secret="demo-secret",
                    redirect_uris=["http://localhost:3000/cb"],
                    token_endpoint_auth_method="client_secret_basic",
                )
            return None

    authenticator = ClientAuthenticator(_Provider())  # type: ignore[arg-type]
    creds_b64 = base64.b64encode(b"demo-client:demo-secret").decode("ascii")
    req = _make_starlette_request(
        path="/token",
        headers=[
            (b"content-type", b"application/x-www-form-urlencoded"),
            (b"authorization", f"basic {creds_b64}".encode("ascii")),
        ],
        body=b"grant_type=refresh_token&refresh_token=rtok",
    )
    challenge = basic_challenge_headers(req)
    assert challenge == {"WWW-Authenticate": 'Basic realm="mcp"'}
    try:
        await authenticator.authenticate_request(req)
        raise AssertionError("Expected AuthenticationError on lowercase 'basic ' header")
    except AuthenticationError as exc:
        print(
            f"[BUG-4 REPRODUCED] basic_challenge_headers recognized lowercase 'basic' ({challenge}), "
            f"but ClientAuthenticator rejected valid credentials with AuthenticationError({exc.message!r})."
        )


async def repro_bug_5() -> None:
    print("=== BUG-5: OAuthClientProvider step-up decline permanently mutates client_metadata.scope ===")

    class _MemStorage(TokenStorage):
        def __init__(self) -> None:
            # Note: AS omitted `offline_access` from token response `scope` (explicitly noted at oauth2.py:761)
            self.tokens: OAuthToken | None = OAuthToken(
                access_token="initial-tok",
                token_type="Bearer",
                scope="read write",
            )
            self.client_info: OAuthClientInformationFull | None = OAuthClientInformationFull(
                client_id="cid-1",
                redirect_uris=["http://localhost:3000/cb"],
            )

        async def get_tokens(self) -> OAuthToken | None:
            return self.tokens

        async def set_tokens(self, tokens: OAuthToken) -> None:
            self.tokens = tokens

        async def get_client_info(self) -> OAuthClientInformationFull | None:
            return self.client_info

        async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
            self.client_info = client_info

    async def decline_step_up(offered: list[str]) -> list[str]:
        # Decline the newly challenged 'admin' scope altogether (returning empty selection)
        return []

    provider = OAuthClientProvider(
        server_url="https://resource.example.com/mcp",
        client_metadata=OAuthClientMetadata(
            redirect_uris=["http://localhost:3000/cb"],
            scope="read write offline_access",
        ),
        storage=_MemStorage(),
        select_scopes=decline_step_up,
    )

    flow = provider.async_auth_flow(httpx2.Request("POST", "https://resource.example.com/mcp"))
    req1 = await flow.asend(None)
    resp_403 = httpx2.Response(
        403,
        headers={"WWW-Authenticate": 'Bearer error="insufficient_scope", scope="admin"'},
        request=req1,
    )
    prm_req = await flow.asend(resp_403)
    prm_body = ProtectedResourceMetadata(
        resource="https://resource.example.com/mcp",
        authorization_servers=["https://auth.example.com"],
    ).model_dump_json()
    asm_req = await flow.asend(
        httpx2.Response(200, text=prm_body, headers={"content-type": "application/json"}, request=prm_req)
    )
    asm_body = OAuthMetadata(
        issuer="https://auth.example.com",
        authorization_endpoint="https://auth.example.com/authorize",
        token_endpoint="https://auth.example.com/token",
    ).model_dump_json()
    try:
        await flow.asend(
            httpx2.Response(200, text=asm_body, headers={"content-type": "application/json"}, request=asm_req)
        )
        raise AssertionError("Expected StopAsyncIteration when step-up is declined")
    except StopAsyncIteration:
        pass

    assert provider.context.client_metadata.scope is None, (
        f"Expected wiped scope None, got {provider.context.client_metadata.scope!r}"
    )
    print(
        "[BUG-5 REPRODUCED] Declining 403 step-up challenge for 'admin' wiped client_metadata.scope from "
        f"'read write offline_access' to {provider.context.client_metadata.scope!r}, losing 'offline_access' "
        "on subsequent SEP-2350 step-up operations."
    )


async def main() -> None:
    print(f"Loaded mcp from: {Path(mcp.__file__).resolve().parent}")
    await repro_bug_1()
    await repro_bug_2()
    repro_bug_3()
    await repro_bug_4()
    await repro_bug_5()
    print("\nALL 5 LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")


if __name__ == "__main__":
    anyio.run(main)
