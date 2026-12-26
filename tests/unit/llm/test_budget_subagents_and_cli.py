"""Tests for shared parent/subagent budgets, CLI flags, and minimal TUI stop reason."""

import asyncio
import importlib
import os
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pentestagent.agents.base_agent import AgentMessage
from pentestagent.interface.tui import PentestAgentTUI
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
)
from pentestagent.mcp.server import mcp_tools
from pentestagent.tools import mcp_agent

cli_main = importlib.import_module("pentestagent.interface.main")


def _clean_env(**overrides: str) -> dict[str, str]:
    drop = {
        "MAX_COST_USD",
        "PENTESTAGENT_MAX_COST_USD",
        "MAX_STEPS",
        "PENTESTAGENT_MAX_STEPS",
        "PENTESTAGENT_PRICING_FILE",
        "PENTESTAGENT_MODEL_PRICING_JSON",
        "PENTESTAGENT_BUDGET_LEDGER",
    }
    base = {k: v for k, v in os.environ.items() if k not in drop}
    base.update(overrides)
    return base


def test_child_sublimit_clamped_to_parent_remaining_and_blocks_when_exhausted():
    b = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.00, max_steps=5)
    )
    with patch(
        "pentestagent.llm.budget.estimate_call_cost",
        return_value=(0.35, "litellm"),
    ):
        b.record_call("gpt-4o", 100, 100)
        b.record_call("gpt-4o", 100, 100)
    with patch(
        "pentestagent.llm.budget.estimate_call_cost",
        return_value=(0.0, "pricing_table"),
    ):
        b.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 10, 10)

    clamped = b.compute_child_limits(requested_max_cost_usd=0.80, requested_max_steps=4)
    assert clamped.max_cost_usd == pytest.approx(0.30)
    assert clamped.max_steps == 2

    smaller = b.compute_child_limits(requested_max_cost_usd=0.10, requested_max_steps=1)
    assert smaller.max_cost_usd == pytest.approx(0.10)
    assert smaller.max_steps == 1

    # Exhaust parent remaining steps
    with patch(
        "pentestagent.llm.budget.estimate_call_cost",
        return_value=(0.0, "pricing_table"),
    ):
        b.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 10, 10)
        b.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 10, 10)

    with pytest.raises(BudgetExceededError) as exc_info:
        b.compute_child_limits(requested_max_cost_usd=0.05, requested_max_steps=1)
    assert exc_info.value.limit_type == "steps"


def test_prepare_child_budget_args_emits_shared_ledger_and_sublimits(tmp_path):
    ledger_path = tmp_path / "session_budget.json"
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.00, max_steps=10),
        ledger_path=ledger_path,
    )
    agent = SimpleNamespace(llm=SimpleNamespace(budget_breaker=breaker))

    args, err = mcp_agent._prepare_child_budget_args(
        agent, {"max_cost_usd": 0.25, "max_steps": 3}
    )
    assert err is None
    assert "--budget-ledger" in args
    assert str(ledger_path) in args
    assert "--max-cost-usd" in args
    assert float(args[args.index("--max-cost-usd") + 1]) == pytest.approx(0.25)
    assert "--max-steps" in args
    assert int(args[args.index("--max-steps") + 1]) == 3

    # Exhaust steps -> blocks spawn
    with patch(
        "pentestagent.llm.budget.estimate_call_cost",
        return_value=(0.05, "pricing_table"),
    ):
        for _ in range(10):
            breaker.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 10, 10)

    args2, err2 = mcp_agent._prepare_child_budget_args(
        agent, {"max_cost_usd": 0.1, "max_steps": 1}
    )
    assert args2 == []
    assert err2 is not None
    assert "budget" in err2.lower() or "MAX_STEPS" in err2


@pytest.mark.asyncio
async def test_child_usage_accumulates_without_double_counting(tmp_path):
    ledger_path = tmp_path / "shared.json"
    parent = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=2.0, max_steps=10),
        ledger_path=ledger_path,
        actor="parent",
    )
    parent.ensure_ledger_file()

    child = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=2.0, max_steps=10),
        local_limits=BudgetLimits(max_cost_usd=0.5, max_steps=3),
        ledger_path=ledger_path,
        actor="child_1",
    )

    with patch(
        "pentestagent.llm.budget.estimate_call_cost",
        return_value=(0.20, "pricing_table"),
    ):
        r1 = child.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 100, 50)
        r2 = child.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 100, 50)

    # Parent sees child spend immediately via shared ledger.
    assert parent.snapshot().total_cost_usd == pytest.approx(0.40)
    assert parent.snapshot().total_steps == 2

    # Notification carrying same record_ids MUST NOT double-count.
    queue: asyncio.Queue = asyncio.Queue()
    fake_agent = SimpleNamespace(
        llm=SimpleNamespace(budget_breaker=parent),
        conversation_history=[],
        state_manager=SimpleNamespace(current_state="idle"),
    )
    watcher = asyncio.create_task(
        mcp_agent._watch_child_notifications(fake_agent, "child_agent_1", queue)
    )
    await queue.put(
        {
            "method": "notifications/task_completed",
            "params": {
                "task_id": "t1",
                "status": "done",
                "task": "scan",
                "stop_reason": "Child MAX_COST_USD reached",
                "budget_usage": {
                    "task_id": "t1",
                    "cost_usd": 0.40,
                    "steps": 2,
                    "prompt_tokens": 200,
                    "completion_tokens": 100,
                    "record_ids": [r1.record_id, r2.record_id],
                },
            },
        }
    )
    await asyncio.sleep(0.05)
    watcher.cancel()
    await watcher

    assert parent.snapshot().total_cost_usd == pytest.approx(0.40)
    assert parent.snapshot().total_steps == 2
    assert "Child MAX_COST_USD reached" in fake_agent.conversation_history[-1].content

    # Non-ledger / mocked child reporting new task_id DOES accumulate once.
    parent.merge_child_usage(
        {
            "task_id": "remote_mock_1",
            "cost_usd": 0.15,
            "steps": 1,
            "prompt_tokens": 50,
            "completion_tokens": 25,
        },
        actor="child:mock",
    )
    parent.merge_child_usage(
        {
            "task_id": "remote_mock_1",
            "cost_usd": 0.15,
            "steps": 1,
            "prompt_tokens": 50,
            "completion_tokens": 25,
        },
        actor="child:mock",
    )
    assert parent.snapshot().total_cost_usd == pytest.approx(0.55)
    assert parent.snapshot().total_steps == 3


@pytest.mark.asyncio
async def test_mcp_tools_shares_primary_budget_breaker_and_reports_usage():
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=5)
    )
    captured_llm_kwargs = []

    class _FakeLLM:
        def __init__(self, **kwargs):
            captured_llm_kwargs.append(kwargs)
            self.budget_breaker = kwargs.get("budget_breaker")

    class _FakeRuntime:
        async def start(self):
            return None

    primary_agent = SimpleNamespace(
        llm=SimpleNamespace(budget_breaker=breaker),
        get_tools=lambda: [],
        target="10.0.0.1",
        scope=["10.0.0.1"],
        max_iterations=5,
    )

    mcp_tools.bootstrap(
        primary_agent=primary_agent,
        llm_class=_FakeLLM,
        runtime_class=_FakeRuntime,
        llm_kwargs={"model": "openai/z-ai/glm-5.3-flash-cybersecurity"},
    )
    agent = await mcp_tools._make_agent("10.0.0.1", ["10.0.0.1"])
    assert captured_llm_kwargs[-1]["budget_breaker"] is breaker
    assert agent.llm.budget_breaker is breaker

    # Drain outgoing queue before testing _drive_task
    q = mcp_tools.get_outgoing_queue()
    while not q.empty():
        q.get_nowait()

    async def _fake_run_mcp(task: str):
        with patch(
            "pentestagent.llm.budget.estimate_call_cost",
            return_value=(0.12, "pricing_table"),
        ):
            breaker.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 100, 40)
        yield AgentMessage(
            role="assistant",
            content="[!] Stopped by budget circuit breaker: MAX_COST_USD reached",
            metadata={
                "budget_exceeded": True,
                "stop_reason": "MAX_COST_USD reached ($0.12 / $0.12)",
            },
        )

    fake_task_agent = SimpleNamespace(
        llm=SimpleNamespace(budget_breaker=breaker),
        tools=[],
        runtime=SimpleNamespace(),
        run_mcp=_fake_run_mcp,
        cleanup_after_cancel=lambda: None,
    )
    entry = mcp_tools._create_task("scan", fake_task_agent, "10.0.0.1", ["10.0.0.1"])
    await mcp_tools._drive_task(entry)

    assert entry.stop_reason == "MAX_COST_USD reached ($0.12 / $0.12)"
    assert entry.budget_usage["cost_usd"] == pytest.approx(0.12)
    assert entry.budget_usage["steps"] == 1

    notif = q.get_nowait()
    assert notif["params"]["stop_reason"] == "MAX_COST_USD reached ($0.12 / $0.12)"
    assert notif["params"]["budget_usage"]["cost_usd"] == pytest.approx(0.12)

    result_text = await mcp_tools.get_task_result({"task_id": entry.id})
    assert "stop_reason" in result_text
    assert "MAX_COST_USD reached" in result_text


def test_cli_argument_parsing_and_env_precedence(tmp_path):
    pricing_file = tmp_path / "rates.json"
    pricing_file.write_text("{}", encoding="utf-8")

    with patch.object(
        sys,
        "argv",
        [
            "pentestagent",
            "run",
            "-t",
            "10.0.0.1",
            "--max-cost-usd",
            "0.75",
            "--max-steps",
            "12",
            "--pricing-file",
            str(pricing_file),
            "scan",
        ],
    ):
        _, args = cli_main.parse_arguments()
    assert args.max_cost_usd == pytest.approx(0.75)
    assert args.max_steps == 12
    assert args.pricing_file == str(pricing_file)

    with patch.dict(
        os.environ,
        _clean_env(MAX_COST_USD="9.99", MAX_STEPS="99"),
        clear=True,
    ):
        breaker = BudgetCircuitBreaker.from_env_and_cli(
            max_cost_usd=args.max_cost_usd,
            max_steps=args.max_steps,
            pricing_file=args.pricing_file,
        )
    assert breaker.global_limits.max_cost_usd == pytest.approx(0.75)
    assert breaker.global_limits.max_steps == 12

    ledger = tmp_path / "ledger.json"
    with patch.object(
        sys,
        "argv",
        [
            "pentestagent",
            "mcp_server",
            "--budget-ledger",
            str(ledger),
            "--max-cost-usd",
            "0.5",
            "--max-steps",
            "4",
        ],
    ):
        _, mcp_args = cli_main.parse_arguments()
    assert mcp_args.budget_ledger == str(ledger)
    assert mcp_args.max_cost_usd == pytest.approx(0.5)
    assert mcp_args.max_steps == 4


@pytest.mark.asyncio
async def test_tui_displays_budget_stop_reason_without_claiming_task_complete():
    system_messages: list[str] = []
    fake_tui = SimpleNamespace(
        _should_stop=False,
        _last_budget_stop_reason=None,
        _set_status=MagicMock(),
        _add_system=lambda msg: system_messages.append(msg),
        _add_thinking=MagicMock(),
        _add_assistant=MagicMock(),
        _add_tool=MagicMock(),
        _add_tool_result=MagicMock(),
        agent=SimpleNamespace(get_state=lambda: "complete"),
    )

    async def _responses():
        yield AgentMessage(
            role="assistant",
            content="[!] Stopped by budget circuit breaker: MAX_COST_USD reached ($1.00 / $1.00)",
            metadata={
                "budget_exceeded": True,
                "stop_reason": "MAX_COST_USD reached ($1.00 / $1.00)",
                "task_complete": True,
            },
        )

    await PentestAgentTUI._display_responses(
        fake_tui, _responses(), {}, is_agent=True
    )

    assert fake_tui._last_budget_stop_reason == "MAX_COST_USD reached ($1.00 / $1.00)"
    assert any("MAX_COST_USD reached ($1.00 / $1.00)" in m for m in system_messages)


# ---------------------------------------------------------------------------
# Cycle 3: cross-process ledger fails closed on corruption/read errors (HIGH-6)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("corrupt_content", ["{broken json", "[]"])
def test_corrupt_ledger_fails_closed_without_overwriting(tmp_path, corrupt_content):
    from pentestagent.llm.budget import BudgetExceededError

    ledger = tmp_path / "ledger.json"
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
        ledger_path=ledger,
    )
    breaker.ensure_ledger_file()
    breaker.record_call("openai/gpt-4o-mini", prompt_tokens=1000, completion_tokens=500)

    ledger.write_text(corrupt_content, encoding="utf-8")

    # New instance pointing at corrupt ledger must fail closed
    with pytest.raises(BudgetExceededError) as exc_info:
        BudgetCircuitBreaker(
            global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
            ledger_path=ledger,
        )
    assert exc_info.value.limit_type == "ledger_corrupted"

    # Existing instance operations must also fail closed
    with pytest.raises(BudgetExceededError) as exc_snap:
        breaker.snapshot()
    assert exc_snap.value.limit_type == "ledger_corrupted"

    with pytest.raises(BudgetExceededError) as exc_chk:
        breaker.check_before_call(model="openai/gpt-4o-mini")
    assert exc_chk.value.limit_type == "ledger_corrupted"

    with pytest.raises(BudgetExceededError) as exc_rec:
        breaker.record_call("openai/gpt-4o-mini", prompt_tokens=10, completion_tokens=10)
    assert exc_rec.value.limit_type == "ledger_corrupted"

    # Corrupt file must NOT be overwritten or reset to empty records
    assert ledger.read_text(encoding="utf-8") == corrupt_content


def test_unreadable_ledger_oserror_fails_closed(tmp_path, monkeypatch):
    from pathlib import Path

    from pentestagent.llm.budget import BudgetExceededError

    ledger = tmp_path / "ledger.json"
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
        ledger_path=ledger,
    )
    breaker.ensure_ledger_file()
    orig_content = ledger.read_text(encoding="utf-8")

    orig_read_text = Path.read_text

    def _boom_read(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == ledger:
            raise OSError("permission denied")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _boom_read)

    with pytest.raises(BudgetExceededError) as exc_info:
        breaker.check_before_call(model="openai/gpt-4o-mini")
    assert exc_info.value.limit_type == "ledger_corrupted"

    monkeypatch.undo()
    assert ledger.read_text(encoding="utf-8") == orig_content


def test_missing_ledger_path_initializes_cleanly(tmp_path):
    ledger = tmp_path / "fresh_ledger.json"
    assert not ledger.exists()

    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=5),
        ledger_path=ledger,
    )
    snap = breaker.snapshot()
    assert snap.total_cost_usd == 0.0
    assert snap.total_steps == 0
