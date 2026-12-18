"""Standalone live-HEAD reproduction suite for pydantic/pydantic-ai (59533d1d541b).

Deterministically reproduces 3 unpatched cross-history bugs on live HEAD:
- BUG-1: `keep_capability_loads` resurrects post-compaction unloaded capabilities
         on subsequent steps or resumed runs (`_capability_loads.py:156-188`).
- BUG-2: `_loads` and `_reveal_owner` corrupt capability tool ownership across
         already-active deltas and unloads (`_capability_loads.py:49-98`).
- BUG-3: `_dispatcher` bypasses deferred-group gating and eagerly fires
         `on_activate` on unloaded group children (`_capability_activation.py:23-44`).

Run default mode on unpatched HEAD to prove all 3 bugs reproduce, or pass
`--verify-fix` after applying the unified patches to assert all 3 fixes hold.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from dataclasses import dataclass

os.environ['PYDANTIC_AI_NO_BANNER'] = '1'
os.environ['PYDANTIC_AI_NO_VERSION_CHECK'] = '1'

REPO_ROOT = str((Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "pydantic__pydantic-ai" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "pydantic__pydantic-ai") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "pydantic__pydantic-ai").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "pydantic__pydantic-ai"))))
for _sub in ('pydantic_ai_slim', 'pydantic_graph', 'pydantic_evals', '.pydeps'):
    _path = os.path.join(REPO_ROOT, _sub)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from pydantic_ai import Agent, RunContext  # noqa: E402
from pydantic_ai._capability_activation import activate_capabilities  # noqa: E402
from pydantic_ai._capability_loads import _loads, keep_loaded_state  # noqa: E402
from pydantic_ai._deferred_capabilities import (  # noqa: E402
    LoadCapabilityCallPart,
    LoadCapabilityReturnPart,
)
from pydantic_ai.capabilities import (  # noqa: E402
    AbstractCapability,
    CombinedCapability,
    DynamicCapability,
)
from pydantic_ai.messages import (  # noqa: E402
    CapabilityLoadDeltaPart,
    CompactionPart,
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolAvailabilityDeltaPart,
    ToolCallPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel  # noqa: E402
from pydantic_ai.models.test import TestModel  # noqa: E402
from pydantic_ai.toolsets import FunctionToolset  # noqa: E402
from pydantic_ai.toolsets._tool_search import parse_discovered_tools  # noqa: E402
from pydantic_ai.usage import RunUsage  # noqa: E402


def repro_bug_1() -> tuple[bool, str]:
    """BUG-1: Post-compaction unloaded capability is silently resurrected."""

    @dataclass
    class ExtraBillingCap(AbstractCapability[None]):
        id: str = 'extra_billing'
        defer_loading: bool = True

        def get_instructions(self) -> str:
            return 'RESTRICTED BILLING INSTRUCTIONS'

        def get_toolset(self) -> FunctionToolset[None]:
            ts: FunctionToolset[None] = FunctionToolset()

            @ts.tool_plain
            def refund_invoice() -> str:
                return 'refunded'

            return ts

    # Step 3 drops the capability (recording `CapabilityLoadDeltaPart(unloaded=['extra_billing'])`),
    # then steps 4-5 offer it again as an unloaded on-demand capability (`defer_loading=True`).
    step_offers = {0: True, 1: True, 2: True, 3: False, 4: True, 5: True}

    def factory(ctx: RunContext[None]) -> AbstractCapability[None] | None:
        return ExtraBillingCap() if step_offers.get(ctx.run_step, True) else None

    tools_by_turn: dict[int, list[str]] = {}
    turn = 0

    def model_fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        nonlocal turn
        turn += 1
        tools_by_turn[turn] = sorted(t.name for t in info.function_tools)
        if turn == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name='load_capability',
                        args={'id': 'extra_billing'},
                        tool_call_id='call_load',
                    )
                ]
            )
        if turn == 2:
            # Provider performs response-side compaction on turn 2.
            return ModelResponse(
                parts=[
                    CompactionPart(content='compacted turn 1'),
                    ToolCallPart(tool_name='noop_step', args={}, tool_call_id='call_2'),
                ]
            )
        if turn in (3, 4):
            return ModelResponse(
                parts=[ToolCallPart(tool_name='noop_step', args={}, tool_call_id=f'call_{turn}')]
            )
        return ModelResponse(parts=[TextPart(content='done')])

    agent = Agent(FunctionModel(model_fn), capabilities=[DynamicCapability(factory, per_run_step=True)])

    @agent.tool_plain
    def noop_step() -> str:
        return 'ok'

    agent.run_sync('start')

    turn4_tools = tools_by_turn[4]
    turn5_tools = tools_by_turn[5]
    bug_present = 'refund_invoice' in turn5_tools and 'refund_invoice' not in turn4_tools
    detail = (
        f"turn4_tools={turn4_tools}, turn5_tools={turn5_tools} "
        f"(expected 'refund_invoice' absent on turn 5 after step-3 unload without re-calling load_capability)"
    )
    return bug_present, detail


def repro_bug_2() -> tuple[bool, str]:
    """BUG-2: `_loads` / `_reveal_owner` corrupt tool ownership across already-active deltas and unloads."""
    # Part A: `CapabilityLoadDeltaPart(loaded=['cap_new', 'cap_old'])` where `cap_old` was already active
    # misattributes `tool_new` to `cap_old`; unloading `cap_old` + compacting orphans `tool_new` as a
    # permanent standalone discovery that survives unloading `cap_new`.
    original = [
        ModelRequest(
            parts=[
                UserPromptPart('step 1'),
                CapabilityLoadDeltaPart(loaded=['cap_old']),
                ToolAvailabilityDeltaPart(tools_added=['tool_old']),
            ]
        ),
        ModelResponse(parts=[TextPart('ack 1')]),
        ModelRequest(
            parts=[
                UserPromptPart('step 2'),
                CapabilityLoadDeltaPart(loaded=['cap_new', 'cap_old']),
                ToolAvailabilityDeltaPart(tools_added=['tool_new']),
            ]
        ),
        ModelResponse(parts=[TextPart('ack 2')]),
        ModelRequest(parts=[UserPromptPart('step 3'), CapabilityLoadDeltaPart(unloaded=['cap_old'])]),
        ModelResponse(parts=[TextPart('ack 3')]),
    ]
    compacted = [
        ModelRequest(parts=[CompactionPart(content='summary')]),
        ModelRequest(parts=[UserPromptPart('step 4')]),
    ]
    restored = keep_loaded_state(original, compacted, kept_from=1, deferred_ids={'cap_new', 'cap_old'})
    after_unloading_all = [
        *restored,
        ModelResponse(parts=[TextPart('ack 4')]),
        ModelRequest(parts=[CapabilityLoadDeltaPart(unloaded=['cap_new'])]),
    ]
    leaked_tools = sorted(parse_discovered_tools(after_unloading_all))

    # Part B: Unloading a model-loaded capability leaves its `tool_call_id` in `calls`, so a later
    # `ToolAvailabilityDeltaPart` sharing `tool_call_id` resurrects the unloaded capability in `_loads()`.
    history_b = [
        ModelRequest(parts=[UserPromptPart('init')]),
        ModelResponse(parts=[LoadCapabilityCallPart(args={'id': 'cap_a'}, tool_call_id='c1')]),
        ModelRequest(parts=[LoadCapabilityReturnPart(content={'message': 'loaded'}, tool_call_id='c1')]),
        ModelResponse(parts=[TextPart('ok')]),
        ModelRequest(
            parts=[
                CapabilityLoadDeltaPart(unloaded=['cap_a']),
                ToolAvailabilityDeltaPart(tools_added=['unrelated_tool'], tool_call_id='c1'),
            ]
        ),
    ]
    ghost_loads = list(_loads(history_b).keys())

    bug_present = ('tool_new' in leaked_tools) and ('cap_a' in ghost_loads)
    detail = (
        f"leaked_tools_after_all_unloaded={leaked_tools} (expected []), "
        f"ghost_loaded_capabilities={ghost_loads} (expected [])"
    )
    return bug_present, detail


def repro_bug_3() -> tuple[bool, str]:
    """BUG-3: `_dispatcher` eagerly activates unloaded children of a single deferred `CombinedCapability` group."""
    activated_events: list[tuple[str, set[str]]] = []

    @dataclass
    class GroupChild(AbstractCapability[None]):
        label: str = 'child'

        async def on_activate(self, ctx: RunContext[None]) -> None:
            activated_events.append((self.label, set(ctx.loaded_capability_ids)))

    deferred_group = CombinedCapability(
        [GroupChild('child_a'), GroupChild('child_b')],
        id='deferred_pack',
        defer_loading=True,
    )
    ctx = RunContext(
        deps=None,
        model=TestModel(call_tools=[]),
        usage=RunUsage(),
        root_capability=deferred_group,
    )
    asyncio.run(activate_capabilities(ctx))

    bug_present = len(activated_events) > 0
    detail = (
        f"eager_activations_while_unloaded={activated_events} "
        f"(expected [] because deferred_pack has defer_loading=True and loaded_capability_ids=set())"
    )
    return bug_present, detail


def main() -> int:
    verify_fix = '--verify-fix' in sys.argv[1:]
    checks = [
        ('BUG-1', repro_bug_1),
        ('BUG-2', repro_bug_2),
        ('BUG-3', repro_bug_3),
    ]

    reproduced_count = 0
    for bug_id, fn in checks:
        bug_present, detail = fn()
        if bug_present:
            reproduced_count += 1
            print(f'[REPRODUCED {bug_id}] {detail}')
        else:
            print(f'[FIXED {bug_id}] {detail}')

    if verify_fix:
        if reproduced_count == 0:
            print(f'VERIFY_FIX_OK: 0/{len(checks)} bugs remain after patch.')
            return 0
        print(f'VERIFY_FIX_FAILED: {reproduced_count}/{len(checks)} bugs still present.')
        return 1

    print(f'SUMMARY: {reproduced_count}/{len(checks)} live HEAD bugs deterministically reproduced.')
    return 0 if reproduced_count == len(checks) else 1


if __name__ == '__main__':
    raise SystemExit(main())
