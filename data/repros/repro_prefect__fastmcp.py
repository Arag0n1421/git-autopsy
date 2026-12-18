"""Standalone deterministic HEAD reproduction script for PrefectHQ/fastmcp (prefect__fastmcp).

Imports and executes live HEAD modules from `$GIT_AUTOPSY_TARGETS_DIR/prefect__fastmcp`
to verify 4 unpatched cross-history bugs on HEAD (bf2308919e54dd01584e7a011d54431bd323dea7):

- BUG-1: Non-identifier URI template parameters ($top, $id, 1id) break `match_uri_template()`
         query-key normalization and crash `FunctionResourceTemplate.from_function()`
         (incomplete migration from origin commit 63f5718b379ff06a1736a0e457874f3fbeca83c0).
- BUG-2: CLI `coerce_value()` crashes with `AttributeError: 'bool' object has no attribute 'get'`
         on boolean branches in `anyOf`/`oneOf` and skips JSON decoding when a `type` list
         coexists with `anyOf`/`oneOf` (incomplete fix in origin commit 8d15b872add93fae53df97e6407d602b34a32e55).
- BUG-3: `RedisEventLog._rows()` unwraps 1-entry RESP3 list-pair `XREAD` replies into scalar
         elements, crashing `RedisEventLog.read()` with `ValueError: too many values to unpack`
         (broken tuple-only entry assumption in origin commit 7a5143e001e640fd0123997e6622710593fc15f8).
- BUG-4: `RedisEventLog.wait()` forwards unvalidated foreign / `InMemoryEventLog` cursors
         directly to Redis `XREAD`, crashing long-poll waiters with `ResponseError` instead of
         handling cross-log cursors like `RedisEventLog.read()` (invariant drift from origin
         commit 4031d999379005348d82d2f6743cf8eb6a69f786).
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import types
from contextlib import asynccontextmanager
from pathlib import Path

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "prefect__fastmcp" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "prefect__fastmcp") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "prefect__fastmcp").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "prefect__fastmcp")))
for _sub in ("fastmcp_slim", "fastmcp_tasks", "fastmcp_events", "fastmcp_remote", ".pydeps"):
    _candidate = REPO_ROOT / _sub
    if _candidate.exists():
        sys.path.insert(0, str(_candidate))

import fakeredis.aioredis  # noqa: E402
import fastmcp  # noqa: E402
from fastmcp.resources.template import (  # noqa: E402
    FunctionResourceTemplate,
    expand_uri_template,
    match_uri_template,
    template_param_key,
)
from fastmcp_events.extension import Event  # noqa: E402
from fastmcp_events.log import InMemoryEventLog  # noqa: E402
from fastmcp_events.redis_log import RedisEventLog, _rows  # noqa: E402

# Load `fastmcp.cli.client` directly without importing `fastmcp.cli.run` (`watchfiles` native ext).
if "fastmcp.cli" not in sys.modules:
    _cli_pkg = types.ModuleType("fastmcp.cli")
    _cli_pkg.__path__ = [str(REPO_ROOT / "fastmcp_slim" / "fastmcp" / "cli")]
    sys.modules["fastmcp.cli"] = _cli_pkg

from fastmcp.cli.client import coerce_value  # noqa: E402


def repro_bug_1() -> None:
    """BUG-1: template_param_key drift in match_uri_template & FunctionResourceTemplate.from_function."""
    print("=== BUG-1: URI template non-identifier parameter drift (resources/template.py) ===")
    assert template_param_key("$top") == "_top"
    assert template_param_key("$id") == "_id"
    assert template_param_key("1id") == "_1id"

    # Part A: expand_uri_template normalizes "$top" via template_param_key -> "_top",
    # but match_uri_template line 442 only calls name.replace("-", "_"), breaking round-trip.
    expanded = expand_uri_template("items://list{?$top}", {"_top": "5"})
    matched = match_uri_template(expanded, "items://list{?$top}")
    assert expanded == "items://list?%24top=5", f"Unexpected expansion: {expanded!r}"
    assert matched == {"$top": "5"} and "_top" not in matched, (
        f"Expected un-normalized key '$top' bug, got {matched!r}"
    )
    print(
        f"[BUG-1a REPRODUCED] expand_uri_template('items://list{{?$top}}', {{'_top': '5'}}) -> {expanded!r}, "
        f"but match_uri_template returned {matched!r} (missing normalized key '_top')."
    )

    # Part B: FunctionResourceTemplate.from_function uses r'{([\\w-]+)(?:\\*)?}' and .replace('-', '_'),
    # rejecting valid non-identifier placeholders like {$id} and {1id}.
    def get_by_dollar_id(_id: str) -> str:
        return _id

    try:
        FunctionResourceTemplate.from_function(get_by_dollar_id, "items://{$id}")
        raise AssertionError("Expected FunctionResourceTemplate.from_function to fail on {$id}")
    except ValueError as exc:
        msg_dollar = str(exc)
        assert "URI template must contain at least one parameter" in msg_dollar
        print(
            f"[BUG-1b REPRODUCED] FunctionResourceTemplate.from_function(..., 'items://{{$id}}') "
            f"raised ValueError: {msg_dollar}"
        )

    def get_by_digit_id(_1id: str) -> str:
        return _1id

    try:
        FunctionResourceTemplate.from_function(get_by_digit_id, "items://{1id}")
        raise AssertionError("Expected FunctionResourceTemplate.from_function to fail on {1id}")
    except ValueError as exc:
        msg_digit = str(exc)
        assert "must be a subset of the URI path parameters" in msg_digit
        print(
            f"[BUG-1c REPRODUCED] FunctionResourceTemplate.from_function(..., 'items://{{1id}}') "
            f"raised ValueError: {msg_digit}"
        )


def repro_bug_2() -> None:
    """BUG-2: CLI coerce_value boolean-subschema crash & type-list + oneOf/anyOf JSON decode bypass."""
    print("\n=== BUG-2: CLI coerce_value boolean-branch crash & type-list union bypass (cli/client.py) ===")

    # Part A: Boolean subschema inside `anyOf` crashes `_unwrap_nullable` (`False.get("type")`),
    # and `"null"` input against boolean subschema inside `oneOf` crashes `_schema_allows_null`.
    anyof_bool_schema = {"type": ["string", "array"], "anyOf": [False, {"type": "string"}]}
    try:
        coerce_value("hello", anyof_bool_schema)
        raise AssertionError("Expected AttributeError on boolean subschema in anyOf")
    except AttributeError as exc:
        print(
            f"[BUG-2a REPRODUCED] coerce_value('hello', {anyof_bool_schema!r}) "
            f"crashed with AttributeError: {exc}"
        )

    oneof_bool_schema = {"type": ["string", "array"], "oneOf": [False, {"type": "string"}]}
    try:
        coerce_value("null", oneof_bool_schema)
        raise AssertionError("Expected AttributeError on 'null' with boolean subschema in oneOf")
    except AttributeError as exc:
        print(
            f"[BUG-2b REPRODUCED] coerce_value('null', {oneof_bool_schema!r}) "
            f"crashed with AttributeError: {exc}"
        )

    # Part B: Non-string `type` list alongside `oneOf`/`anyOf` skips JSON decoding and returns raw str.
    plain_type_list = {"type": ["array", "object"]}
    constrained_type_list = {
        "type": ["array", "object"],
        "oneOf": [{"minItems": 1}, {"minProperties": 1}],
    }
    coerced_plain = coerce_value("[1, 2]", plain_type_list)
    coerced_constrained = coerce_value("[1, 2]", constrained_type_list)
    assert coerced_plain == [1, 2]
    assert coerced_constrained == "[1, 2]" and isinstance(coerced_constrained, str)
    print(
        f"[BUG-2c REPRODUCED] coerce_value('[1, 2]', plain_type_list) -> {coerced_plain!r} (list), "
        f"but adding oneOf constraints returned unparsed {type(coerced_constrained).__name__} {coerced_constrained!r}."
    )


class _FakeDocket:
    def __init__(self, redis_client: fakeredis.aioredis.FakeRedis) -> None:
        self._redis = redis_client

    def key(self, suffix: str) -> str:
        return f"fastmcp-events:{suffix}"

    @asynccontextmanager
    async def redis(self):
        yield self._redis


async def repro_bug_3_and_4() -> None:
    """BUG-3 & BUG-4 in fastmcp_events/redis_log.py."""
    print("\n=== BUG-3: RedisEventLog._rows RESP3 list-pair unpacking crash (fastmcp_events/redis_log.py) ===")
    # In RESP3 / hiredis list-pair replies where each stream entry is `[stream_id, fields]` (list, not tuple),
    # `_rows()` checks `if entries and isinstance(entries[0], list): entries = entries[0]`, mistaking the
    # first `[stream_id, fields]` entry for a legacy outer list wrapper.
    resp3_list_pair_reply = {
        b"fastmcp-events:events:orders": [
            [b"1700000000001-0", {b"event": b'{"data": {"order_id": 99}}'}]
        ]
    }
    extracted = _rows(resp3_list_pair_reply)
    assert extracted == [b"1700000000001-0", {b"event": b'{"data": {"order_id": 99}}'}]
    try:
        _ = [(sid, fields) for sid, fields in extracted]
        raise AssertionError("Expected unpacking _rows(resp3_list_pair_reply) to raise ValueError")
    except ValueError as exc:
        print(
            f"[BUG-3 REPRODUCED] _rows(resp3_list_pair_reply) unwrapped single entry into {extracted!r}, "
            f"crashing stream read unpacking with ValueError: {exc}"
        )

    print("\n=== BUG-4: RedisEventLog.wait unvalidated foreign/InMemory cursor crash (fastmcp_events/redis_log.py) ===")
    mem_log = InMemoryEventLog()
    mem_log._buffer("orders").epoch = "deadbeefcafe"
    await mem_log.append("orders", Event(data={"order_id": 1}))
    foreign_cursor = await mem_log.head("orders")

    fake_redis = fakeredis.aioredis.FakeRedis()
    redis_log = RedisEventLog(docket=_FakeDocket(fake_redis))  # type: ignore[arg-type]
    await redis_log.append("orders", Event(data={"order_id": 2}))

    # `read()` validates `_STREAM_ID.match(cursor)` and gracefully replays from `0-0` with `truncated=True`.
    read_res = await redis_log.read("orders", foreign_cursor, count=10)
    assert read_res.truncated is True and len(read_res.entries) == 1

    # `wait()` omits `_STREAM_ID.match(cursor)` and forwards the hex cursor straight to Redis `XREAD`.
    try:
        await redis_log.wait("orders", foreign_cursor, timeout=0.05)
        raise AssertionError("Expected RedisEventLog.wait to crash with ResponseError on foreign cursor")
    except Exception as exc:
        err_name = type(exc).__name__
        assert "Invalid stream ID" in str(exc), f"Unexpected exception: {err_name}: {exc}"
        print(
            f"[BUG-4 REPRODUCED] RedisEventLog.read(cursor={foreign_cursor!r}) succeeded (truncated=True, entries=1), "
            f"but RedisEventLog.wait(cursor={foreign_cursor!r}) crashed with {err_name}: {exc}"
        )


def main() -> None:
    print(f"Loaded fastmcp from: {Path(fastmcp.__file__).parent}")
    repro_bug_1()
    repro_bug_2()
    asyncio.run(repro_bug_3_and_4())
    print("\nALL 4 LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")


if __name__ == "__main__":
    main()
