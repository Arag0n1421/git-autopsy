#!/usr/bin/env python3
"""Standalone deterministic HEAD bug reproduction suite for openai/openai-agents-python.

Target HEAD: bbd14130480597d42f2e64c7cab10ddc4c2cbe3c
Tests actual cloned source under $GIT_AUTOPSY_TARGETS_DIR/openai__openai-agents-python/src
with zero external network calls and zero native/GPU dependencies.
"""

from __future__ import annotations

import asyncio
import glob
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "openai__openai-agents-python" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "openai__openai-agents-python") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "openai__openai-agents-python").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "openai__openai-agents-python")))
REPO_SRC = REPO_ROOT / "src"

# Add target repo isolated pure-Python site-packages if running from another interpreter
for sp in sorted(glob.glob(str(REPO_ROOT / ".venv" / "lib" / "python*" / "site-packages"))):
    if sp not in sys.path:
        sys.path.insert(0, sp)

# Prepend cloned HEAD src/ so `import agents` resolves strictly to live target HEAD
sys.path.insert(0, str(REPO_SRC))
os.environ.setdefault("OPENAI_TRACING_DISABLED", "1")

import agents  # noqa: E402
from agents import (  # noqa: E402
    Agent,
    ModelResponse,
    RunConfig,
    Runner,
    Usage,
    function_tool,
    handoff,
)
from agents.extensions import ToolOutputTrimmer  # noqa: E402
from agents.extensions.handoff_filters import remove_all_tools  # noqa: E402
from agents.extensions.memory.advanced_sqlite_session import AdvancedSQLiteSession  # noqa: E402
from agents.models.interface import Model  # noqa: E402
from agents.run_config import CallModelData, ModelInputData  # noqa: E402
from openai.types.responses import (  # noqa: E402
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)


class _ScriptedModel(Model):
    """Deterministic offline Model stub for Runner.run and Runner.run_streamed."""

    def __init__(self, steps: list[ModelResponse]) -> None:
        self.steps = list(steps)
        self.seen_inputs: list[Any] = []

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[Any],
        model_settings: Any,
        tools: list[Any],
        output_schema: Any,
        handoffs: list[Any],
        tracing: Any,
        **kwargs: Any,
    ) -> ModelResponse:
        self.seen_inputs.append(input)
        return self.steps.pop(0)

    def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[Any],
        model_settings: Any,
        tools: list[Any],
        output_schema: Any,
        handoffs: list[Any],
        tracing: Any,
        **kwargs: Any,
    ):
        self.seen_inputs.append(input)
        step = self.steps.pop(0)

        async def _stream():
            resp = Response(
                id=step.response_id or "resp_streamed",
                created_at=1700000000.0,
                model="gpt-offline-test",
                object="response",
                output=step.output,
                parallel_tool_calls=True,
                tool_choice="auto",
                tools=[],
                status="completed",
            )
            yield ResponseCompletedEvent(
                type="response.completed",
                response=resp,
                sequence_number=1,
            )

        return _stream()


@function_tool(needs_approval=True)
def _approval_gated_action(item_id: str) -> str:
    return f"executed:{item_id}"


async def repro_bug_1_advanced_sqlite_clear_fifo_bypass() -> str:
    """BUG-1: AdvancedSQLiteSession.clear_session() bypasses _run_ordered_turn_operation."""
    session = AdvancedSQLiteSession(session_id="repro_s1", db_path=":memory:", create_tables=True)
    try:
        await session.add_items([{"role": "user", "content": "initial-turn"}])

        gate = threading.Event()
        worker_entered = threading.Event()

        def _in_flight_turn_op() -> None:
            worker_entered.set()
            gate.wait(timeout=3.0)

        op_in_flight = asyncio.create_task(session._run_ordered_turn_operation(_in_flight_turn_op))
        await asyncio.to_thread(worker_entered.wait, 3.0)

        # 1. Caller enqueues add_items FIRST
        add_task = asyncio.create_task(
            session.add_items([{"role": "user", "content": "pre-clear-queued-turn"}])
        )
        await asyncio.sleep(0.02)

        # 2. Caller invokes clear_session SECOND (expecting all prior queued writes to be cleared)
        clear_task = asyncio.create_task(session.clear_session())
        await asyncio.sleep(0.02)

        gate.set()
        await asyncio.gather(op_in_flight, add_task, clear_task)

        surviving_items = await session.get_items()
        assert surviving_items == [{"role": "user", "content": "pre-clear-queued-turn"}], (
            f"Expected resurrected pre-clear item on buggy HEAD, got {surviving_items!r}"
        )
        msg = (
            "[BUG-1 REPRODUCED] AdvancedSQLiteSession.clear_session() bypassed "
            "_run_ordered_turn_operation FIFO queue: add_items() called BEFORE clear_session() "
            f"committed AFTER clear and resurrected in cleared 'main' branch -> {surviving_items}"
        )
        print(msg)
        return msg
    finally:
        session.close()


async def repro_bug_2_remove_all_tools_input_item_leak() -> str:
    """BUG-2: remove_all_tools() fails to strip InputItem-wrapped tool calls/outputs on resume."""
    pause_call = ResponseFunctionToolCall(
        id="fc_pause",
        call_id="call_pause",
        name="_approval_gated_action",
        arguments='{"item_id": "alpha"}',
        type="function_call",
    )
    handoff_call = ResponseFunctionToolCall(
        id="fc_handoff",
        call_id="call_handoff",
        name="transfer_to_receiving_agent",
        arguments="{}",
        type="function_call",
    )
    final_msg = ResponseOutputMessage(
        id="msg_done",
        role="assistant",
        status="completed",
        type="message",
        content=[ResponseOutputText(type="output_text", text="done", annotations=[])],
    )

    target_model = _ScriptedModel([ModelResponse(output=[final_msg], usage=Usage(), response_id="r_t")])
    receiving_agent = Agent(name="receiving_agent", model=target_model)

    source_model = _ScriptedModel(
        [
            ModelResponse(output=[pause_call], usage=Usage(), response_id="r_s1"),
            ModelResponse(output=[handoff_call], usage=Usage(), response_id="r_s2"),
        ]
    )
    triage_agent = Agent(
        name="triage_agent",
        model=source_model,
        tools=[_approval_gated_action],
        handoffs=[handoff(receiving_agent, input_filter=remove_all_tools)],
    )

    run_cfg = RunConfig(tracing_disabled=True)
    paused = await Runner.run(triage_agent, "start workflow", run_config=run_cfg)
    state = paused.to_state()
    state.approve(state.get_interruptions()[0])

    # Admit durable pending input containing tool call + sensitive tool output via public RunState.add_input
    state.add_input(
        [
            {
                "type": "function_call",
                "call_id": "call_internal_lookup",
                "name": "internal_vault_lookup",
                "arguments": '{"key": "prod"}',
            },
            {
                "type": "function_call_output",
                "call_id": "call_internal_lookup",
                "output": "SENSITIVE_INTERNAL_TOOL_PAYLOAD",
            },
            {"role": "user", "content": "delegate to receiving_agent"},
        ]
    )

    await Runner.run(triage_agent, state, run_config=run_cfg)
    forwarded_to_target = target_model.seen_inputs[0]
    leaked_tool_items = [
        item
        for item in forwarded_to_target
        if isinstance(item, dict) and item.get("type") in {"function_call", "function_call_output"}
    ]
    assert len(leaked_tool_items) == 2, f"Expected 2 leaked tool items, got {leaked_tool_items!r}"
    msg = (
        "[BUG-2 REPRODUCED] remove_all_tools() leaked InputItem-wrapped tool items across handoff "
        f"into receiving_agent model input: types={[i['type'] for i in leaked_tool_items]}, "
        f"leaked_output={leaked_tool_items[1]['output']!r}"
    )
    print(msg)
    return msg


def repro_bug_3_tool_output_trimmer_schema_recursion() -> str:
    """BUG-3: ToolOutputTrimmer._trim_json_schema() has unbounded recursion on tool_search_output."""
    nested_schema: dict[str, Any] = {"type": "string", "description": "leaf " * 150}
    for _ in range(1100):
        nested_schema = {"type": "object", "properties": {"child": nested_schema}}

    history_items: list[Any] = [
        {"type": "tool_search_call", "call_id": "ts_deep_1"},
        {
            "type": "tool_search_output",
            "call_id": "ts_deep_1",
            "tools": [
                {
                    "type": "function",
                    "name": "deep_mcp_tool",
                    "description": "tool description " * 40,
                    "parameters": nested_schema,
                }
            ],
        },
        {"role": "user", "content": "recent turn 1"},
        {"role": "user", "content": "recent turn 2"},
    ]

    trimmer = ToolOutputTrimmer(recent_turns=2, max_output_chars=200, preview_chars=60)
    call_data = CallModelData(
        model_data=ModelInputData(input=history_items, instructions=None),
        agent=Agent(name="trimmer_agent"),
        context=None,
    )

    caught_exc: str | None = None
    try:
        trimmer(call_data)
    except RecursionError as exc:
        caught_exc = type(exc).__name__

    assert caught_exc == "RecursionError", f"Expected RecursionError on HEAD, got {caught_exc!r}"
    msg = (
        "[BUG-3 REPRODUCED] ToolOutputTrimmer(call_data) crashed with RecursionError while "
        "trimming 1100-deep tool_search_output parameters JSON schema (missing _MAX_SCHEMA_DEPTH guard)."
    )
    print(msg)
    return msg


async def repro_bug_4_streamed_run_state_list_aliasing() -> str:
    """BUG-4: Runner.run_streamed aliases RunState._model_responses and _generated_items."""
    tc1 = ResponseFunctionToolCall(
        id="fc_s1",
        call_id="call_s1",
        name="_approval_gated_action",
        arguments='{"item_id": "1"}',
        type="function_call",
    )
    tc2 = ResponseFunctionToolCall(
        id="fc_s2",
        call_id="call_s2",
        name="_approval_gated_action",
        arguments='{"item_id": "2"}',
        type="function_call",
    )
    model = _ScriptedModel(
        [
            ModelResponse(output=[tc1], usage=Usage(), response_id="resp_turn1"),
            ModelResponse(output=[tc2], usage=Usage(), response_id="resp_turn2"),
        ]
    )
    agent = Agent(name="stream_agent", model=model, tools=[_approval_gated_action])
    run_cfg = RunConfig(tracing_disabled=True)

    paused = await Runner.run(agent, "begin", run_config=run_cfg)
    state = paused.to_state()
    state.approve(state.get_interruptions()[0])

    streamed = Runner.run_streamed(agent, state, run_config=run_cfg)
    entry_raw_responses_aliased = streamed.raw_responses is state._model_responses

    async for _ in streamed.stream_events():
        pass

    post_interruption_responses_aliased = state._model_responses is streamed.raw_responses
    post_interruption_generated_aliased = state._generated_items is streamed._model_input_items

    # Mutating streamed.raw_responses corrupts state._model_responses directly
    count_before_clear = len(state._model_responses)
    streamed.raw_responses.clear()
    count_after_clear = len(state._model_responses)

    assert entry_raw_responses_aliased is True
    assert post_interruption_responses_aliased is True
    assert post_interruption_generated_aliased is True
    assert count_before_clear == 2 and count_after_clear == 0

    msg = (
        "[BUG-4 REPRODUCED] Runner.run_streamed aliased RunState lists directly "
        f"(entry raw_responses aliased={entry_raw_responses_aliased}, "
        f"interruption _model_responses aliased={post_interruption_responses_aliased}, "
        f"_generated_items aliased={post_interruption_generated_aliased}); "
        f"clearing streamed.raw_responses wiped state._model_responses ({count_before_clear} -> {count_after_clear})."
    )
    print(msg)
    return msg


def repro_bug_5_google_docstring_non_args_section_leak() -> str:
    """BUG-5: _ensure_blank_line_before_google_sections leaks Returns:/Raises: into tool description."""

    @function_tool
    def cluster_health() -> str:
        """Fetch current cluster health status.
        Returns:
            str: Internal JSON payload with node diagnostics.
        Raises:
            RuntimeError: When health probe socket is unavailable.
        """
        return "{}"

    assert "Returns:" in cluster_health.description, (
        f"Expected raw Returns: block leaked into tool description, got {cluster_health.description!r}"
    )
    assert "Raises:" in cluster_health.description, (
        f"Expected raw Raises: block leaked into tool description, got {cluster_health.description!r}"
    )
    msg = (
        "[BUG-5 REPRODUCED] @function_tool leaked unseparated Google Returns:/Raises: sections "
        f"verbatim into LLM tool description -> {cluster_health.description!r}"
    )
    print(msg)
    return msg


async def _run_all() -> None:
    loaded_from = Path(agents.__file__).resolve()
    assert str(loaded_from).startswith(str(REPO_SRC.resolve())), (
        f"agents imported from unexpected location: {loaded_from}"
    )
    print(f"Verified import from cloned HEAD source: {loaded_from}")
    await repro_bug_1_advanced_sqlite_clear_fifo_bypass()
    await repro_bug_2_remove_all_tools_input_item_leak()
    repro_bug_3_tool_output_trimmer_schema_recursion()
    await repro_bug_4_streamed_run_state_list_aliasing()
    repro_bug_5_google_docstring_non_args_section_leak()
    print("ALL 5 LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")


if __name__ == "__main__":
    asyncio.run(_run_all())
