"""Standalone live-HEAD reproduction suite for langchain-ai/langgraph (slug: langchain__langgraph).

Imports and tests the cloned repository's actual HEAD source tree directly from
`$GIT_AUTOPSY_TARGETS_DIR/langchain__langgraph`.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, TypedDict

import os

REPO_ROOT = Path(
    os.environ.get(
        "GIT_AUTOPSY_TARGET_REPO",
        str((Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "langchain__langgraph" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "langchain__langgraph") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "langchain__langgraph").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "langchain__langgraph")))),
    )
)
ISOLATED_DEPS = (Path(tempfile.gettempdir()) / ".deps_langchain__langgraph")

_LIB_PATHS = [
    REPO_ROOT / "libs" / "langgraph",
    REPO_ROOT / "libs" / "checkpoint",
    REPO_ROOT / "libs" / "prebuilt",
    REPO_ROOT / "libs" / "sdk-py",
    REPO_ROOT / "libs" / "checkpoint-sqlite",
    REPO_ROOT / "libs" / "cli",
]
if ISOLATED_DEPS.is_dir():
    _LIB_PATHS.append(ISOLATED_DEPS)

sys.path[:0] = [str(p) for p in _LIB_PATHS if p.is_dir()]

import langgraph  # noqa: E402
from langgraph.channels.binop import BinaryOperatorAggregate  # noqa: E402
from langgraph.channels.delta import DeltaChannel  # noqa: E402
from langgraph.channels.transcript import TranscriptChannel  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.checkpoint.serde.jsonplus import (  # noqa: E402
    JsonPlusSerializer,
    _msgpack_ext_hook_to_json,
)
from langgraph.checkpoint.serde.types import _DeltaSnapshot  # noqa: E402
from langgraph.errors import InvalidUpdateError  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langgraph.graph.message import Messages, add_messages  # noqa: E402
from langgraph.store.memory import InMemoryStore  # noqa: E402
from langgraph.types import Overwrite  # noqa: E402


@dataclass
class ComputedStepMetrics:
    raw_count: int
    doubled: int = field(init=False)

    def __post_init__(self) -> None:
        self.doubled = self.raw_count * 2


class _NonDefaultBox:
    def __init__(self, total: int) -> None:
        self.total = total

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _NonDefaultBox) and self.total == other.total

    def __repr__(self) -> str:
        return f"_NonDefaultBox({self.total})"


def _list_delta_reducer(state: list[str], writes: list[list[str]]) -> list[str]:
    merged = list(state)
    for batch in writes:
        merged.extend(batch)
    return merged


def repro_bug_1(*, expect_fixed: bool = False) -> str:
    """BUG-1: _msgpack_ext_hook_to_json omits EXT_DELTA_SNAPSHOT (code=7), silently erasing DeltaChannel snapshots to None."""

    class DeltaState(TypedDict):
        items: Annotated[list[str], DeltaChannel(_list_delta_reducer, list, snapshot_frequency=2)]

    builder = StateGraph(DeltaState)
    builder.add_node("step1", lambda s: {"items": ["alpha", "beta"]})
    builder.add_edge(START, "step1")
    builder.add_edge("step1", END)

    saver = InMemorySaver()
    graph = builder.compile(checkpointer=saver)
    cfg = {"configurable": {"thread_id": "bug1-delta-json"}}
    live_out = graph.invoke({"items": ["seed"]}, cfg)
    assert live_out == {"items": ["seed", "alpha", "beta"]}

    # Inspect raw msgpack channel blob written by Pregel into InMemorySaver.blobs (contains _DeltaSnapshot)
    thread_storage = saver.storage["bug1-delta-json"][""]
    latest_cid = next(reversed(thread_storage))
    ckpt_typed_blob, _, _ = thread_storage[latest_cid]
    latest_ckpt = JsonPlusSerializer().loads_typed(ckpt_typed_blob)
    items_version = latest_ckpt["channel_versions"]["items"]
    delta_blob = saver.blobs[("bug1-delta-json", "", "items", items_version)]

    normal_val = JsonPlusSerializer().loads_typed(delta_blob)
    json_val = JsonPlusSerializer(__unpack_ext_hook__=_msgpack_ext_hook_to_json).loads_typed(
        delta_blob
    )
    assert isinstance(normal_val, _DeltaSnapshot) and normal_val.value == ["seed", "alpha", "beta"]

    if expect_fixed:
        assert json_val == ["seed", "alpha", "beta"], f"Expected list in JSON projection, got {json_val!r}"
        return f"[BUG-1 FIXED] _msgpack_ext_hook_to_json preserved DeltaSnapshot: {json_val!r}"

    assert json_val is None, f"Expected BUG-1 None erasure on HEAD, got {json_val!r}"
    return (
        "[BUG-1 REPRODUCED] _msgpack_ext_hook_to_json erased EXT_DELTA_SNAPSHOT checkpoint blob "
        f"from {normal_val!r} -> {json_val!r}"
    )


@dataclass
class DefaultedConfigClass:
    host: str = "localhost"


def repro_bug_2(*, expect_fixed: bool = False) -> str:
    """BUG-2: JsonPlusSerializer serializes @dataclass init=False fields into EXT_CONSTRUCTOR_KW_ARGS and misencodes dataclass classes as builtins.type."""
    serde = JsonPlusSerializer(
        allowed_msgpack_modules=[
            (ComputedStepMetrics.__module__, ComputedStepMetrics.__qualname__),
            (DefaultedConfigClass.__module__, DefaultedConfigClass.__qualname__),
        ]
    )
    original = ComputedStepMetrics(raw_count=7)
    assert original.doubled == 14

    blob = serde.dumps_typed(original)
    restored = serde.loads_typed(blob)

    # Passing a dataclass *class* with default fields + pickle_fallback=True misencodes it as builtins.type(**kwargs) -> dict
    serde_pickle = JsonPlusSerializer(pickle_fallback=True)
    cls_blob = serde_pickle.dumps_typed(DefaultedConfigClass)
    cls_restored = serde_pickle.loads_typed(cls_blob)

    if expect_fixed:
        assert isinstance(restored, ComputedStepMetrics) and restored.doubled == 14
        assert cls_restored is DefaultedConfigClass
        return f"[BUG-2 FIXED] Restored {restored!r} ({type(restored).__name__}) and class {cls_restored!r}"

    assert isinstance(restored, dict) and not isinstance(restored, ComputedStepMetrics), (
        f"Expected degraded dict fallback, got {type(restored)}: {restored!r}"
    )
    assert isinstance(cls_restored, dict) and cls_restored is not DefaultedConfigClass, (
        f"Expected misencoded builtins.type dict fallback, got {cls_restored!r}"
    )
    return (
        "[BUG-2 REPRODUCED] ComputedStepMetrics(raw_count=7) degraded across checkpoint serde to "
        f"{type(restored).__name__} {restored!r}; DefaultedConfigClass type misencoded as {cls_blob[0]} -> {cls_restored!r}"
    )


def repro_bug_3(*, expect_fixed: bool = False) -> str:
    """BUG-3: BinaryOperatorAggregate.update and _update_indexed skip _get_overwrite when self.value is MISSING."""

    # 1) Indexed path via LangGraph's own `Annotated[Messages, add_messages]` (Union -> self.value is MISSING)
    class UnionMsgState(TypedDict):
        messages: Annotated[Messages, add_messages]

    g = StateGraph(UnionMsgState)
    g.add_node("noop", lambda s: {})
    g.add_edge(START, "noop")
    g.add_edge("noop", END)
    app = g.compile()
    state_out = app.invoke({"messages": Overwrite([("user", "hello")])})
    msg_val = state_out["messages"]

    # 2) Non-indexed path with non-default-constructible channel type + duplicate Overwrite in same superstep
    ch = BinaryOperatorAggregate(_NonDefaultBox, lambda a, b: _NonDefaultBox(a.total + b.total))
    dup_overwrite_raised = False
    try:
        ch.update([Overwrite(_NonDefaultBox(10)), Overwrite(_NonDefaultBox(99))])
    except InvalidUpdateError:
        dup_overwrite_raised = True

    ch_single = BinaryOperatorAggregate(_NonDefaultBox, lambda a, b: _NonDefaultBox(a.total + b.total))
    ch_single.update([Overwrite(_NonDefaultBox(42))])
    single_val = ch_single.get()

    if expect_fixed:
        assert isinstance(msg_val, list) and not isinstance(msg_val, Overwrite)
        assert dup_overwrite_raised, "Duplicate Overwrite in one superstep must raise InvalidUpdateError"
        assert isinstance(single_val, _NonDefaultBox) and single_val.total == 42
        return f"[BUG-3 FIXED] Unwrapped initial Overwrite cleanly: messages={msg_val!r}, box={single_val!r}"

    assert isinstance(msg_val, Overwrite), f"Expected leaked Overwrite wrapper, got {msg_val!r}"
    assert isinstance(single_val, Overwrite), f"Expected leaked Overwrite wrapper on binop, got {single_val!r}"
    assert not dup_overwrite_raised, "Expected duplicate Overwrite check to be bypassed when self.value is MISSING"
    return (
        "[BUG-3 REPRODUCED] Annotated[Messages, add_messages] leaked raw Overwrite into state: "
        f"{type(msg_val).__name__}; non-indexed channel stored {single_val!r} and bypassed duplicate-Overwrite guard"
    )


def repro_bug_4(*, expect_fixed: bool = False) -> str:
    """BUG-4: TranscriptChannel + ensure_message_ids crashes with InvalidUpdateError on Overwrite containing dict messages."""

    class TranscriptState(TypedDict):
        messages: Annotated[list, TranscriptChannel(list)]

    builder = StateGraph(TranscriptState)
    builder.add_node(
        "reset_history",
        lambda s: {"messages": Overwrite([{"role": "user", "content": "fresh start", "id": "msg-1"}])},
    )
    builder.add_edge(START, "reset_history")
    builder.add_edge("reset_history", END)
    app = builder.compile(checkpointer=InMemorySaver())

    caught_err: str | None = None
    out: dict | None = None
    try:
        out = app.invoke({"messages": []}, {"configurable": {"thread_id": "bug4-transcript-ow"}})
    except InvalidUpdateError as exc:
        caught_err = f"{type(exc).__name__}: {exc}"

    if expect_fixed:
        assert caught_err is None and out is not None
        assert len(out["messages"]) == 1 and out["messages"][0].id == "msg-1"
        return f"[BUG-4 FIXED] TranscriptChannel Overwrite coerced dict message cleanly: {out['messages']!r}"

    assert caught_err is not None, f"Expected InvalidUpdateError on TranscriptChannel dict Overwrite, got {out!r}"
    return f"[BUG-4 REPRODUCED] TranscriptChannel Overwrite with dict message crashed: {caught_err}"


def repro_bug_5(*, expect_fixed: bool = False) -> str:
    """BUG-5: InMemoryStore retains zombie vector embeddings across overwrites, crashes $gt on missing keys, and returns [] on negative-offset slices."""

    def deterministic_embed(texts: list[str]) -> list[list[float]]:
        return [[1.0 if "rust" in t else 0.0, 1.0 if "golang" in t else 0.0] for t in texts]

    # 1) Zombie vector retention after overwriting an item with different indexed fields
    vec_store = InMemoryStore(index={"dims": 2, "embed": deterministic_embed})
    vec_store.put(("docs",), "d1", {"old_field": "rust"}, index=["old_field"])
    vec_store.put(("docs",), "d1", {"new_field": "golang"}, index=["new_field"])
    rust_hits = vec_store.search(("docs",), query="rust")
    rust_score = rust_hits[0].score

    # 2) Numeric operator filter ($gt) crashes with TypeError when any item omits the filtered key
    filter_store = InMemoryStore()
    filter_store.put(("users",), "u1", {"name": "Alice", "age": 30})
    filter_store.put(("users",), "u2", {"name": "Bob"})
    filter_err: str | None = None
    filter_hits = None
    try:
        filter_hits = filter_store.search(("users",), filter={"age": {"$gt": 18}})
    except TypeError as exc:
        filter_err = f"{type(exc).__name__}: {exc}"

    # 3) Negative offset with matching positive limit (`offset=-2, limit=2`) explicitly preserved by #9633 evaluates `candidates[-2:0] == []`
    page_store = InMemoryStore()
    for idx in range(4):
        page_store.put(("logs",), f"k{idx}", {"i": idx})
    tail_page = page_store.search(("logs",), offset=-2, limit=2)

    if expect_fixed:
        assert rust_score == 0.0, f"Expected stale 'rust' vector purged (score 0.0), got {rust_score}"
        assert filter_err is None and filter_hits is not None and [h.key for h in filter_hits] == ["u1"]
        assert [h.key for h in tail_page] == ["k2", "k3"], f"Expected ['k2', 'k3'], got {[h.key for h in tail_page]}"
        return "[BUG-5 FIXED] InMemoryStore purged stale vectors, handled missing filter keys, and sliced negative offsets"

    assert rust_score == 1.0, f"Expected zombie vector score 1.0, got {rust_score}"
    assert filter_err is not None, "Expected TypeError on $gt filter with missing field"
    assert tail_page == [], f"Expected empty slice [] from candidates[-2:0], got {tail_page!r}"
    return (
        f"[BUG-5 REPRODUCED] Overwritten item {{'new_field': 'golang'}} matched query='rust' with zombie score={rust_score}; "
        f"filter={{'age': {{'$gt': 18}}}} raised {filter_err}; search(offset=-2, limit=2) returned {tail_page!r}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce verified HEAD bugs in langchain-ai/langgraph")
    parser.add_argument("--expect-fixed", action="store_true", help="Assert patched behavior instead of unpatched HEAD bugs")
    args = parser.parse_args()

    loaded_paths = [str(p) for p in langgraph.__path__]
    assert any(str(REPO_ROOT) in p for p in loaded_paths), (
        f"langgraph did not load from cloned target {REPO_ROOT}: {loaded_paths}"
    )
    print(f"Target repo loaded: {REPO_ROOT.name} ({len(loaded_paths)} namespace roots)")

    runners = [repro_bug_1, repro_bug_2, repro_bug_3, repro_bug_4, repro_bug_5]
    for fn in runners:
        line = fn(expect_fixed=args.expect_fixed)
        print(line)

    mode = "FIXED" if args.expect_fixed else "REPRODUCED ON LIVE HEAD"
    print(f"ALL {len(runners)} BUGS DETERMINISTICALLY {mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
