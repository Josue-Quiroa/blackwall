"""Tests for hard budget circuit breaker enforcement in LLM, BaseAgent, and CrewOrchestrator."""

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from pentestagent.agents.base_agent import BaseAgent, ToolResult
from pentestagent.agents.crew.orchestrator import CrewOrchestrator
from pentestagent.agents.state import AgentState, AgentStateManager
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
)
from pentestagent.llm.config import ModelConfig
from pentestagent.llm.llm import LLM
from pentestagent.llm.memory import ConversationMemory
from pentestagent.tools import Tool, ToolSchema
from pentestagent.tools import notes as notes_module


@pytest.fixture(autouse=True)
def _offline_and_isolated_notes(tmp_path, monkeypatch):
    """Ensure zero network calls and isolated notes.json for every test."""
    import tiktoken

    def _fail_get_encoding(name: str):
        raise OSError(f"offline test: {name}")

    monkeypatch.setattr(tiktoken, "get_encoding", _fail_get_encoding)
    notes_module.set_notes_file(tmp_path / "notes.json")
    notes_module._notes.clear()
    yield
    notes_module._notes.clear()


class _DummyAgent(BaseAgent):
    def get_system_prompt(self, mode: str = "agent") -> str:
        return "system"


def _make_llm(model: str, breaker: BudgetCircuitBreaker, acompletion) -> LLM:
    llm = LLM.__new__(LLM)
    llm.model = model
    llm.config = ModelConfig(max_retries=3, retry_delay=0.0)
    llm.memory = ConversationMemory(max_tokens=100_000)
    llm._litellm = SimpleNamespace(acompletion=acompletion)
    llm.budget_breaker = breaker
    return llm


def _make_response(
    model: str,
    *,
    content: str = "ok",
    prompt_tokens: int = 100,
    completion_tokens: int = 50,
    tool_calls=None,
    finish_reason: str = "stop",
):
    message = SimpleNamespace(
        content=content,
        tool_calls=tool_calls,
        reasoning_content=None,
    )
    choice = SimpleNamespace(message=message, finish_reason=finish_reason)
    usage = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }
    return SimpleNamespace(choices=[choice], usage=usage, model=model)


@pytest.mark.asyncio
async def test_llm_stops_immediately_at_max_steps_without_retries():
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        return _make_response(kwargs["model"])

    breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_steps=2))
    llm = _make_llm("openai/z-ai/glm-5.3-flash-cybersecurity", breaker, fake_acompletion)

    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        await llm.generate("sys", [{"role": "user", "content": "1"}])
        await llm.generate("sys", [{"role": "user", "content": "2"}])
        with pytest.raises(BudgetExceededError) as exc_info:
            await llm.generate("sys", [{"role": "user", "content": "3"}])

    assert exc_info.value.limit_type == "steps"
    assert calls == 2


@pytest.mark.asyncio
async def test_llm_stops_immediately_at_max_cost_usd_with_nanogpt_model():
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        # 5000 * 0.15/1M + 1000 * 0.50/1M = 0.00075 + 0.00050 = 0.00125 USD
        return _make_response(
            kwargs["model"], prompt_tokens=5000, completion_tokens=1000
        )

    breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_cost_usd=0.001))
    llm = _make_llm("openai/z-ai/glm-5.3-flash-cybersecurity", breaker, fake_acompletion)

    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        await llm.generate("sys", [{"role": "user", "content": "1"}])
        with pytest.raises(BudgetExceededError) as exc_info:
            await llm.generate("sys", [{"role": "user", "content": "2"}])

    assert exc_info.value.limit_type == "cost"
    assert calls == 1
    assert breaker.snapshot().total_cost_usd == pytest.approx(0.00125)


@pytest.mark.asyncio
async def test_llm_aborts_before_api_call_for_unpriced_model_when_max_cost_active():
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        return _make_response(kwargs["model"])

    breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_cost_usd=0.50))
    llm = _make_llm("openai/unknown/unpriced-model", breaker, fake_acompletion)

    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        with pytest.raises(BudgetExceededError) as exc_info:
            await llm.generate("sys", [{"role": "user", "content": "hi"}])

    assert exc_info.value.limit_type == "unpriced_model"
    assert calls == 0


@pytest.mark.asyncio
async def test_summarize_call_counts_cost_but_not_step_and_respects_cost_cap():
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        return _make_response(
            kwargs["model"],
            content="summary text",
            prompt_tokens=10_000,
            completion_tokens=2_000,
        )

    # Cost per call = 0.0015 + 0.0010 = 0.0025 USD
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=0.002, max_steps=2)
    )
    llm = _make_llm("openai/z-ai/glm-5.3-flash-cybersecurity", breaker, fake_acompletion)

    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        out = await llm._summarize_call("summarize this")
        assert out == "summary text"
        assert breaker.snapshot().total_steps == 0
        assert breaker.snapshot().total_cost_usd == pytest.approx(0.0025)

        with pytest.raises(BudgetExceededError) as exc_info:
            await llm._summarize_call("summarize again")

    assert exc_info.value.limit_type == "cost"
    assert calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("loop_mode", ["interact", "assist", "run", "run_mcp"])
async def test_base_agent_loops_cut_cleanly_save_notes_and_skip_post_limit_summary(
    loop_mode,
):
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        if calls >= 3:
            return _make_response(
                kwargs["model"],
                content="safety stop",
                tool_calls=None,
                finish_reason="stop",
            )
        tool_calls = [
            SimpleNamespace(
                id="call_1",
                function=SimpleNamespace(name="dummy_tool", arguments="{}"),
            )
        ]
        return _make_response(
            kwargs["model"],
            content="calling tool",
            prompt_tokens=100,
            completion_tokens=50,
            tool_calls=tool_calls,
            finish_reason="tool_calls",
        )

    breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_steps=1))
    llm = _make_llm("openai/z-ai/glm-5.3-flash-cybersecurity", breaker, fake_acompletion)

    async def _noop(arguments: dict, runtime) -> str:
        return "tool output"

    tool = Tool(
        name="dummy_tool",
        description="Dummy tool",
        schema=ToolSchema(properties={}, required=[]),
        execute_fn=_noop,
        category="test",
    )

    agent = object.__new__(_DummyAgent)
    agent.llm = llm
    agent.tools = [tool]
    agent.suggested_tools = []
    agent.runtime = SimpleNamespace()
    agent.target = "10.0.0.5"
    agent.scope = ["10.0.0.5"]
    agent.max_iterations = 5
    agent.conversation_history = []
    agent.state_manager = AgentStateManager()
    agent._task_plan = SimpleNamespace(
        steps=[SimpleNamespace(id=1, description="scan", status="done")],
        has_failure=lambda: False,
        is_complete=lambda: True,
    )
    agent._execute_tools = AsyncMock(
        return_value=[
            ToolResult(
                tool_call_id="call_1",
                tool_name="dummy_tool",
                result="tool output",
                success=True,
            )
        ]
    )

    async def _collect(gen):
        return [m async for m in gen]

    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        if loop_mode == "interact":
            messages = await asyncio.wait_for(_collect(agent.interact("go")), timeout=5.0)
        elif loop_mode == "assist":
            messages = await asyncio.wait_for(_collect(agent.assist("go")), timeout=5.0)
        elif loop_mode == "run":
            messages = await asyncio.wait_for(_collect(agent._run_loop()), timeout=5.0)
        else:
            messages = await asyncio.wait_for(_collect(agent.run_mcp("go")), timeout=5.0)

    assert calls == 1
    assert agent.get_state() == AgentState.COMPLETE
    assert any(m.metadata.get("budget_exceeded") is True for m in messages)
    stop_msg = next(m for m in messages if m.metadata.get("budget_exceeded"))
    assert "MAX_STEPS" in stop_msg.metadata["stop_reason"]

    saved_notes = await notes_module.get_all_notes()
    assert "budget_circuit_breaker_stop" in saved_notes


@pytest.mark.asyncio
async def test_crew_orchestrator_cuts_cleanly_on_budget_exceeded():
    calls = 0

    async def fake_acompletion(**kwargs):
        nonlocal calls
        calls += 1
        return _make_response(kwargs["model"])

    breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_steps=1))
    # Exhaust before crew loop starts
    with (
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        breaker.record_call("openai/z-ai/glm-5.3-flash-cybersecurity", 10, 10)
        llm = _make_llm(
            "openai/z-ai/glm-5.3-flash-cybersecurity", breaker, fake_acompletion
        )
        orchestrator = CrewOrchestrator(
            llm=llm,
            tools=[],
            runtime=SimpleNamespace(),
            target="10.0.0.10",
        )
        events = [ev async for ev in orchestrator.run("assess target")]

    assert calls == 0
    assert any(ev.get("budget_exceeded") is True for ev in events)
    stop_ev = next(ev for ev in events if ev.get("budget_exceeded"))
    assert "MAX_STEPS" in stop_ev["stop_reason"]
    saved_notes = await notes_module.get_all_notes()
    assert "budget_circuit_breaker_stop" in saved_notes


# ---------------------------------------------------------------------------
# Cycle 3: generate_stream() usage accounting & offline fallback (HIGH-5)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_generate_stream_bills_real_usage_chunk_and_handles_empty_choices():
    from pentestagent.llm.budget import ModelRate, PricingTable

    pricing = PricingTable(
        inline_rates={
            "openai/gpt-4o-mini": ModelRate(input_per_million=0.15, output_per_million=0.60)
        }
    )
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=5),
        pricing_table=pricing,
    )
    llm = LLM(model="openai/gpt-4o-mini", config=ModelConfig())
    llm.budget_breaker = breaker

    captured_kwargs: list[dict[str, Any]] = []

    async def _fake_stream(**kwargs: Any):
        captured_kwargs.append(dict(kwargs))

        async def _gen():
            yield SimpleNamespace(
                choices=[SimpleNamespace(delta=SimpleNamespace(content="Hello "))],
                usage=None,
                model="openai/gpt-4o-mini",
            )
            yield SimpleNamespace(
                choices=[SimpleNamespace(delta=SimpleNamespace(content="world"))],
                usage=None,
                model="openai/gpt-4o-mini",
            )
            yield SimpleNamespace(
                choices=[],
                usage={"prompt_tokens": 1000, "completion_tokens": 500},
                model="openai/gpt-4o-mini",
            )

        return _gen()

    llm._litellm = SimpleNamespace(acompletion=_fake_stream)

    chunks = [
        chunk
        async for chunk in llm.generate_stream("sys", [{"role": "user", "content": "hi"}])
    ]

    assert "".join(chunks) == "Hello world"
    assert captured_kwargs[0].get("stream_options") == {"include_usage": True}
    snap = breaker.snapshot()
    assert snap.total_prompt_tokens == 1000
    assert snap.total_completion_tokens == 500
    assert snap.total_steps == 1
    assert snap.total_cost_usd > 0.0


@pytest.mark.asyncio
async def test_generate_stream_retries_without_stream_options_and_estimates_offline(
    monkeypatch,
):
    import tiktoken

    from pentestagent.llm.budget import ModelRate, PricingTable

    monkeypatch.setattr(
        tiktoken,
        "get_encoding",
        lambda _name: (_ for _ in ()).throw(RuntimeError("offline")),
    )

    pricing = PricingTable(
        inline_rates={
            "openai/gpt-4o-mini": ModelRate(input_per_million=0.15, output_per_million=0.60)
        }
    )
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=5),
        pricing_table=pricing,
    )
    llm = LLM(model="openai/gpt-4o-mini", config=ModelConfig())
    llm.budget_breaker = breaker

    calls: list[dict[str, Any]] = []

    async def _fake_stream(**kwargs: Any):
        calls.append(dict(kwargs))
        if "stream_options" in kwargs:
            raise RuntimeError("Unknown parameter: stream_options")

        async def _gen():
            yield SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        delta=SimpleNamespace(content="Estimated stream output text.")
                    )
                ],
                usage=None,
                model="openai/gpt-4o-mini",
            )

        return _gen()

    llm._litellm = SimpleNamespace(acompletion=_fake_stream)

    chunks = [
        chunk
        async for chunk in llm.generate_stream(
            "system prompt", [{"role": "user", "content": "scan target"}]
        )
    ]

    assert "".join(chunks) == "Estimated stream output text."
    assert len(calls) == 2
    assert "stream_options" in calls[0]
    assert "stream_options" not in calls[1]
    snap = breaker.snapshot()
    assert snap.total_prompt_tokens > 0
    assert snap.total_completion_tokens > 0
    assert snap.total_steps == 1
    assert snap.total_cost_usd > 0.0


@pytest.mark.asyncio
async def test_generate_stream_skips_stream_options_for_anthropic_and_bills():
    from pentestagent.llm.budget import ModelRate, PricingTable

    pricing = PricingTable(
        inline_rates={"claude-*": ModelRate(input_per_million=3.0, output_per_million=15.0)}
    )
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=5),
        pricing_table=pricing,
    )
    llm = LLM(model="claude-3-5-sonnet-20241022", config=ModelConfig())
    llm.budget_breaker = breaker

    captured_kwargs: list[dict[str, Any]] = []

    async def _fake_stream(**kwargs: Any):
        captured_kwargs.append(dict(kwargs))

        async def _gen():
            yield SimpleNamespace(
                choices=[SimpleNamespace(delta=SimpleNamespace(content="Hi there"))],
                usage=None,
                model="claude-3-5-sonnet-20241022",
            )

        return _gen()

    llm._litellm = SimpleNamespace(acompletion=_fake_stream)

    chunks = [
        chunk
        async for chunk in llm.generate_stream("sys", [{"role": "user", "content": "hi"}])
    ]

    assert "".join(chunks) == "Hi there"
    assert "stream_options" not in captured_kwargs[0]
    snap = breaker.snapshot()
    assert snap.total_cost_usd > 0.0
    assert snap.total_steps == 1
