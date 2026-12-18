"""Standalone deterministic reproduction suite for unpatched HEAD bugs in fastapi/fastapi.

Target repository: $GIT_AUTOPSY_TARGETS_DIR/fastapi__fastapi
HEAD commit: be154114d8e42cb8700f6da5e674581ee45acca0 (FastAPI 0.168.3)
"""

import datetime
import json
import os
import sys
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, Any

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "fastapi__fastapi" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "fastapi__fastapi") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "fastapi__fastapi").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "fastapi__fastapi"))).resolve()
sys.path.insert(0, str(REPO_ROOT))

import fastapi  # noqa: E402
from annotated_doc import Doc  # noqa: E402
from fastapi import APIRouter, Depends, FastAPI  # noqa: E402
from fastapi.encoders import jsonable_encoder  # noqa: E402
from fastapi.responses import Response  # noqa: E402
from fastapi.security import HTTPBearer  # noqa: E402
from fastapi.sse import EventSourceResponse, ServerSentEvent, format_sse_event  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field  # noqa: E402
from pydantic_core import PydanticSerializationError  # noqa: E402

assert Path(fastapi.__file__).resolve().is_relative_to(REPO_ROOT), (
    f"Expected fastapi from {REPO_ROOT}, got {fastapi.__file__}"
)


# --- Module-level types & models ---
def _verify_session_token() -> str:
    return "verified-server-principal"


type SessionPrincipalDep = Annotated[str, Depends(_verify_session_token)]


class WebhookEvent(BaseModel):
    event_id: str


class MetricPoint(BaseModel):
    internal_metric: str = Field(serialization_alias="metricName")
    optional_note: str | None = None


class OpaqueHandle:
    def __init__(self, tag: str) -> None:
        self.tag = tag


class TimestampModel(BaseModel):
    created_at: datetime.datetime


class ArbitraryFieldModel(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    handle: OpaqueHandle


class KwargsForwardingXMLResponse(Response):
    media_type = "application/xml"

    def __init__(self, content: Any = b"", **kwargs: Any) -> None:
        super().__init__(content=content, **kwargs)


def repro_bug_1_pep695_annotated_dependency_degrades_to_query() -> str:
    """BUG-1: PEP 695 TypeAliasType dependency wrapped in Annotated[..., Doc(...)]
    loses Depends() in _get_annotated_info(), turning an auth dependency into a
    client-controlled Query parameter and crashing decorator dependencies=[...].
    """
    app = FastAPI()

    @app.get("/whoami")
    def whoami(principal: Annotated[SessionPrincipalDep, Doc("Current authenticated principal")]):
        return {"principal": principal}

    client = TestClient(app)
    r_no_query = client.get("/whoami")
    assert r_no_query.status_code == 422, f"Expected 422, got {r_no_query.status_code}"

    r_spoofed = client.get("/whoami?principal=unverified-query-override")
    assert r_spoofed.status_code == 200
    assert r_spoofed.json() == {"principal": "unverified-query-override"}

    decorator_err = None
    try:

        @app.get("/guarded", dependencies=[Annotated[SessionPrincipalDep, Doc("Route guard")]])
        def guarded():
            return {"ok": True}

    except TypeError as exc:
        decorator_err = str(exc)
    assert decorator_err is not None and "Items in `dependencies` must be Depends()" in decorator_err

    msg = (
        f"[BUG-1 REPRODUCED] GET /whoami without query -> {r_no_query.status_code} (Depends skipped); "
        f"GET /whoami?principal=unverified-query-override -> {r_spoofed.json()} (client query injected); "
        f"dependencies=[Annotated[SessionPrincipalDep, Doc(...)]] -> TypeError: {decorator_err}"
    )
    print(msg)
    return msg


def repro_bug_2_openapi_callbacks_included_router_and_dangling_refs() -> str:
    """BUG-2: get_openapi_path() checks `isinstance(callback, routing.APIRoute)` instead of
    traversing `routing.iter_route_contexts(route.callbacks)`, silently dropping callbacks
    registered via `APIRouter.include_router()`, and discards `cb_security_schemes` + `cb_definitions`
    causing dangling `#/components/schemas/HTTPValidationError` and missing `securitySchemes`.
    """
    bearer = HTTPBearer()

    leaf_cb = APIRouter()

    @leaf_cb.post("{$callback_url}/events")
    def deliver_event(payload: WebhookEvent):
        return {"ok": True}

    composed_cb = APIRouter()
    composed_cb.include_router(leaf_cb, prefix="/v1")

    app_included = FastAPI()

    @app_included.get("/subscribe-composed", callbacks=composed_cb.routes)
    def subscribe_composed():
        return {"subscribed": True}

    schema_included = app_included.openapi()
    composed_callbacks = schema_included["paths"]["/subscribe-composed"]["get"]["callbacks"]
    assert "WebhookEvent" in schema_included["components"]["schemas"]
    assert composed_callbacks == {}, f"Expected empty dict on HEAD bug, got {composed_callbacks}"

    direct_cb = APIRouter()

    @direct_cb.post("{$callback_url}/hook", dependencies=[Depends(bearer)])
    def deliver_direct(payload: WebhookEvent):
        return {"ok": True}

    app_direct = FastAPI()

    @app_direct.get("/subscribe-direct", callbacks=direct_cb.routes)
    def subscribe_direct():
        return {"subscribed": True}

    schema_direct = app_direct.openapi()
    cb_op = schema_direct["paths"]["/subscribe-direct"]["get"]["callbacks"]["deliver_direct"][
        "{$callback_url}/hook"
    ]["post"]
    ref_422 = cb_op["responses"]["422"]["content"]["application/json"]["schema"]["$ref"]
    comp = schema_direct.get("components", {})
    schemas = comp.get("schemas", {})
    sec_schemes = comp.get("securitySchemes")

    assert cb_op["security"] == [{"HTTPBearer": []}]
    assert sec_schemes is None, f"Expected missing securitySchemes, got {sec_schemes}"
    assert ref_422 == "#/components/schemas/HTTPValidationError"
    assert "HTTPValidationError" not in schemas, "Expected dangling HTTPValidationError $ref on HEAD"

    msg = (
        f"[BUG-2 REPRODUCED] include_router() callbacks -> {composed_callbacks} (dropped despite "
        f"WebhookEvent in components.schemas); direct callback security={cb_op['security']} with "
        f"components.securitySchemes={sec_schemes} and dangling 422 $ref={ref_422} "
        f"(schemas={sorted(schemas.keys())})"
    )
    print(msg)
    return msg


def repro_bug_3_sse_serversentevent_basemodel_serialization_drift() -> str:
    """BUG-3: _serialize_sse_item() calls `item.data.model_dump_json()` with no arguments when
    `ServerSentEvent(data=BaseModel)` is yielded, flipping `by_alias` from FastAPI's True default
    to False and ignoring `response_model_by_alias` / `response_model_exclude_*`.
    """
    app = FastAPI()

    @app.get(
        "/stream",
        response_class=EventSourceResponse,
        response_model_by_alias=True,
        response_model_exclude_none=True,
    )
    async def stream_metrics() -> AsyncIterator[MetricPoint]:
        yield MetricPoint(internal_metric="cpu")
        yield ServerSentEvent(event="point", data=MetricPoint(internal_metric="mem"))
        yield ServerSentEvent(event="batch", data=[MetricPoint(internal_metric="disk")])

    raw = TestClient(app).get("/stream").text
    data_payloads = [
        json.loads(line[len("data: ") :])
        for line in raw.splitlines()
        if line.startswith("data: ")
    ]
    assert len(data_payloads) == 3
    assert data_payloads[0] == {"metricName": "cpu"}
    assert data_payloads[1] == {"internal_metric": "mem", "optional_note": None}
    assert data_payloads[2] == [{"metricName": "disk", "optional_note": None}]

    msg = (
        f"[BUG-3 REPRODUCED] Same SSE route serialized bare BaseModel as {data_payloads[0]}, "
        f"ServerSentEvent(data=BaseModel) as {data_payloads[1]} (by_alias & exclude_none lost!), "
        f"and ServerSentEvent(data=[BaseModel]) as {data_payloads[2]}"
    )
    print(msg)
    return msg


def repro_bug_4_format_sse_event_header_newline_and_null_injection() -> str:
    """BUG-4: Public `format_sse_event()` helper omits `_check_event_single_line` and
    `_check_id_valid` enforced by `ServerSentEvent`, allowing raw `\\r`, `\\n`, and `\\0`
    in `event` and `id` to inject forged SSE frames onto the wire.
    """
    wire = format_sse_event(
        data_str="legit",
        event="update\ndata: injected_payload\n\nevent: spoofed",
        id="42\0corrupt\nretry: 1",
    )
    frames = [f for f in wire.split(b"\n\n") if f]
    assert len(frames) == 2, f"Expected 2 split SSE frames from newline injection, got {len(frames)}"
    assert b"\x00" in wire

    msg = (
        f"[BUG-4 REPRODUCED] Single format_sse_event() call emitted {len(frames)} distinct SSE frames "
        f"and NUL byte in id: {wire!r}"
    )
    print(msg)
    return msg


def repro_bug_5_jsonable_encoder_basemodel_ignores_and_crashes_custom_encoder() -> str:
    """BUG-5: `jsonable_encoder` calls `obj.model_dump(mode='json')` on Pydantic v2 `BaseModel`
    before `custom_encoder` can encode model fields and omits `custom_encoder` from its recursive
    `jsonable_encoder(obj_dict, ...)` call — silently ignoring `custom_encoder` on standard types
    and raising `PydanticSerializationError` on `arbitrary_types_allowed=True` models.
    """
    ts = datetime.datetime(2026, 6, 15, 9, 30, 0)
    encoders = {
        datetime.datetime: lambda d: "CUSTOM_DT",
        OpaqueHandle: lambda h: f"handle:{h.tag}",
    }

    dict_encoded = jsonable_encoder({"created_at": ts}, custom_encoder=encoders)
    model_encoded = jsonable_encoder(TimestampModel(created_at=ts), custom_encoder=encoders)
    assert dict_encoded == {"created_at": "CUSTOM_DT"}
    assert model_encoded == {"created_at": "2026-06-15T09:30:00"}

    crash_type = None
    try:
        jsonable_encoder(ArbitraryFieldModel(handle=OpaqueHandle("abc")), custom_encoder=encoders)
    except PydanticSerializationError as exc:
        crash_type = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
    assert crash_type is not None

    msg = (
        f"[BUG-5 REPRODUCED] dict custom_encoder -> {dict_encoded} vs BaseModel custom_encoder -> "
        f"{model_encoded} (ignored); arbitrary_types_allowed BaseModel with custom_encoder -> {crash_type}"
    )
    print(msg)
    return msg


def repro_bug_6_openapi_custom_response_kwargs_unbound_status_code() -> str:
    """BUG-6: `get_openapi_path()` only inspects `current_response_class.__init__` for an explicit
    integer `status_code` parameter default; custom `Response` subclasses forwarding `**kwargs`
    to `super().__init__` work at runtime (200) but crash `app.openapi()` with `UnboundLocalError`.
    """
    app = FastAPI()

    @app.get("/feed.xml", response_class=KwargsForwardingXMLResponse)
    def get_feed():
        return KwargsForwardingXMLResponse("<ok/>")

    runtime_resp = TestClient(app).get("/feed.xml")
    assert runtime_resp.status_code == 200

    openapi_err = None
    try:
        app.openapi()
    except UnboundLocalError as exc:
        openapi_err = f"{type(exc).__name__}: {exc}"
    assert openapi_err is not None

    msg = (
        f"[BUG-6 REPRODUCED] GET /feed.xml -> {runtime_resp.status_code} ({runtime_resp.text!r}), "
        f"but app.openapi() crashed with {openapi_err}"
    )
    print(msg)
    return msg


def main() -> None:
    print(f"Running FastAPI HEAD reproductions against {fastapi.__version__} ({REPO_ROOT.name})")
    repro_bug_1_pep695_annotated_dependency_degrades_to_query()
    repro_bug_2_openapi_callbacks_included_router_and_dangling_refs()
    repro_bug_3_sse_serversentevent_basemodel_serialization_drift()
    repro_bug_4_format_sse_event_header_newline_and_null_injection()
    repro_bug_5_jsonable_encoder_basemodel_ignores_and_crashes_custom_encoder()
    repro_bug_6_openapi_custom_response_kwargs_unbound_status_code()
    print("ALL 6 LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")


if __name__ == "__main__":
    main()
