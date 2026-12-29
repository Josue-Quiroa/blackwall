"""Security tests verifying WorkerPool reuses parent runtime and propagates scope."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.agents.crew.orchestrator import CrewOrchestrator
from pentestagent.agents.crew.worker_pool import WorkerPool


def _make_agent_stub(captured: dict[str, Any]):
    class _StubAgent:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

        async def agent_loop(self, task: str):
            yield SimpleNamespace(
                content="done",
                tool_calls=None,
                usage=None,
                metadata={},
            )

    return _StubAgent


@pytest.mark.asyncio
async def test_worker_pool_reuses_parent_runtime_and_propagates_scope(monkeypatch):
    import pentestagent.agents.pa_agent as pa_mod
    import pentestagent.runtime.runtime as runtime_mod

    monkeypatch.setattr(
        runtime_mod,
        "LocalRuntime",
        MagicMock(
            side_effect=AssertionError("WorkerPool must not hardcode LocalRuntime")
        ),
    )

    captured: dict[str, Any] = {}
    monkeypatch.setattr(pa_mod, "PentestAgentAgent", _make_agent_stub(captured))

    parent_runtime = MagicMock()
    parent_runtime.start = AsyncMock()
    parent_runtime.stop = AsyncMock()

    pool = WorkerPool(
        llm=MagicMock(),
        tools=[],
        runtime=parent_runtime,
        target="10.0.0.5",
        scope=["10.0.0.0/24"],
    )

    worker_id = await pool.spawn("enumerate target")
    await asyncio.wait_for(pool._tasks[worker_id], timeout=5.0)

    assert captured["runtime"] is parent_runtime
    assert captured["target"] == "10.0.0.5"
    assert captured["scope"] == ["10.0.0.0/24"]
    parent_runtime.start.assert_not_awaited()
    parent_runtime.stop.assert_not_awaited()


@pytest.mark.asyncio
async def test_worker_pool_defaults_scope_to_target_when_omitted(monkeypatch):
    import pentestagent.agents.pa_agent as pa_mod
    import pentestagent.runtime.runtime as runtime_mod

    monkeypatch.setattr(
        runtime_mod,
        "LocalRuntime",
        MagicMock(
            side_effect=AssertionError("WorkerPool must not hardcode LocalRuntime")
        ),
    )

    captured: dict[str, Any] = {}
    monkeypatch.setattr(pa_mod, "PentestAgentAgent", _make_agent_stub(captured))

    parent_runtime = MagicMock()
    parent_runtime.stop = AsyncMock()

    pool = WorkerPool(
        llm=MagicMock(),
        tools=[],
        runtime=parent_runtime,
        target="10.0.0.5",
    )

    worker_id = await pool.spawn("check service")
    await asyncio.wait_for(pool._tasks[worker_id], timeout=5.0)

    assert captured["runtime"] is parent_runtime
    assert captured["scope"] == ["10.0.0.5"]
    parent_runtime.stop.assert_not_awaited()


@pytest.mark.asyncio
async def test_crew_orchestrator_forwards_scope_to_worker_pool(monkeypatch):
    import pentestagent.agents.crew.orchestrator as orch_mod

    captured_pool: dict[str, Any] = {}

    class _FakePool:
        def __init__(self, **kwargs: Any) -> None:
            captured_pool.update(kwargs)

        async def cancel_all(self) -> None:
            pass

    monkeypatch.setattr(orch_mod, "WorkerPool", _FakePool)
    monkeypatch.setattr(orch_mod, "create_crew_tools", lambda pool, llm: [])

    fake_llm = MagicMock()
    fake_llm.budget_breaker = None
    fake_llm.generate = AsyncMock(
        return_value=SimpleNamespace(
            content="complete",
            tool_calls=None,
            usage=None,
            metadata={},
        )
    )
    fake_runtime = MagicMock()
    fake_runtime.environment = SimpleNamespace(
        os="Linux",
        os_version="",
        architecture="x86_64",
        shell="bash",
        available_tools=[],
    )

    orchestrator = CrewOrchestrator(
        llm=fake_llm,
        tools=[],
        runtime=fake_runtime,
        target="10.0.0.5",
        scope=["10.0.0.0/24"],
    )

    async for _ in orchestrator.run("audit"):
        pass

    assert captured_pool["runtime"] is fake_runtime
    assert captured_pool["scope"] == ["10.0.0.0/24"]


@pytest.mark.asyncio
async def test_concurrent_workers_isolate_task_plans_with_shared_runtime(monkeypatch):
    """Two concurrent workers sharing one runtime must finish only their own TaskPlan."""
    import pentestagent.agents.pa_agent as pa_mod
    from pentestagent.tools.finish import PlanStep, StepStatus, finish

    parent_runtime = MagicMock()
    parent_runtime.plan = None
    seen_runtimes: list[Any] = []
    worker_plans: dict[str, Any] = {}
    barrier = asyncio.Event()
    started_count = 0

    class _ConcurrentFinishAgent:
        def __init__(self, **kwargs: Any) -> None:
            from pentestagent.tools.finish import TaskPlan

            self.runtime = kwargs["runtime"]
            self.task_label = ""
            seen_runtimes.append(self.runtime)
            self._task_plan = TaskPlan()
            self.runtime.plan = self._task_plan

        async def agent_loop(self, task: str):
            nonlocal started_count
            from pentestagent.tools.finish import ACTIVE_TASK_PLAN

            self.task_label = task
            self._task_plan.steps = [
                PlanStep(id=1, description=f"{task} step 1"),
                PlanStep(id=2, description=f"{task} step 2"),
            ]
            worker_plans[task] = self._task_plan
            token = ACTIVE_TASK_PLAN.set(self._task_plan)
            try:
                started_count += 1
                if started_count == 2:
                    barrier.set()
                await asyncio.wait_for(barrier.wait(), timeout=2.0)
                await finish(
                    {
                        "action": "complete",
                        "complete_all": True,
                        "result": f"done:{task}",
                    },
                    self.runtime,
                )
                assert self._task_plan.is_complete()
                assert all(
                    s.status == StepStatus.COMPLETE and s.result == f"done:{task}"
                    for s in self._task_plan.steps
                )
                yield SimpleNamespace(
                    content=f"finished {task}",
                    tool_calls=None,
                    tool_results=None,
                    usage=None,
                    metadata={"task_complete": True},
                )
            finally:
                ACTIVE_TASK_PLAN.reset(token)

    monkeypatch.setattr(pa_mod, "PentestAgentAgent", _ConcurrentFinishAgent)

    pool = WorkerPool(
        llm=MagicMock(),
        tools=[],
        runtime=parent_runtime,
        target="192.168.128.133",
        scope=["192.168.128.133", "192.168.128.134"],
    )

    w0 = await pool.spawn("worker-a")
    w1 = await pool.spawn("worker-b")
    await asyncio.wait_for(
        asyncio.gather(pool._tasks[w0], pool._tasks[w1]),
        timeout=5.0,
    )

    assert all(rt is parent_runtime for rt in seen_runtimes)
    assert worker_plans["worker-a"] is not worker_plans["worker-b"]
    assert all(s.result == "done:worker-a" for s in worker_plans["worker-a"].steps)
    assert all(s.result == "done:worker-b" for s in worker_plans["worker-b"].steps)
    assert "done:worker-a" in pool._workers[w0].result
    assert "done:worker-b" in pool._workers[w1].result


@pytest.mark.asyncio
async def test_worker_pool_emits_every_tool_call_redacted_and_thinking(monkeypatch):
    import pentestagent.agents.pa_agent as pa_mod
    from pentestagent.agents.base_agent import ToolCall, ToolResult

    events: list[tuple[str, str, dict[str, Any]]] = []

    class _MultiToolAgent:
        def __init__(self, **kwargs: Any) -> None:
            self._task_plan = SimpleNamespace(steps=[])

        async def agent_loop(self, _task: str):
            yield SimpleNamespace(
                content="Checking host OPENAI_API_KEY=sk-nano-secret1234567890",
                tool_calls=None,
                tool_results=None,
                usage=None,
                metadata={"intermediate": True},
            )
            yield SimpleNamespace(
                content="",
                tool_calls=[
                    ToolCall(
                        id="c1",
                        name="terminal",
                        arguments={"command": "nmap -sn 192.168.128.133"},
                    )
                ],
                tool_results=[
                    ToolResult(
                        tool_call_id="c1",
                        tool_name="terminal",
                        result="Exit Code: 0\nHost is up\nOPENAI_API_KEY=sk-nano-secret1234567890",
                        success=True,
                    )
                ],
                usage={"total_tokens": 100},
                metadata={},
            )
            yield SimpleNamespace(
                content="",
                tool_calls=[
                    ToolCall(
                        id="c2",
                        name="terminal",
                        arguments={"command": "netexec smb 192.168.128.133"},
                    )
                ],
                tool_results=[
                    ToolResult(
                        tool_call_id="c2",
                        tool_name="terminal",
                        result="Exit Code: 0\nsigning:True",
                        success=True,
                    )
                ],
                usage={"total_tokens": 120},
                metadata={},
            )

    monkeypatch.setattr(pa_mod, "PentestAgentAgent", _MultiToolAgent)

    pool = WorkerPool(
        llm=MagicMock(),
        tools=[],
        runtime=MagicMock(),
        target="192.168.128.133",
        on_worker_event=lambda wid, et, data: events.append((wid, et, data)),
    )

    wid = await pool.spawn("enumerate")
    await asyncio.wait_for(pool._tasks[wid], timeout=5.0)

    thinking_events = [d for _, et, d in events if et == "thinking"]
    assert len(thinking_events) == 1
    assert "sk-nano-secret1234567890" not in thinking_events[0]["content"]
    assert "[REDACTED]" in thinking_events[0]["content"]

    tool_events = [d for _, et, d in events if et == "tool"]
    assert len(tool_events) == 2
    assert tool_events[0]["command"] == "nmap -sn 192.168.128.133"
    assert tool_events[0]["exit_code"] == 0
    assert "sk-nano-secret1234567890" not in tool_events[0]["result"]
    assert "[REDACTED]" in tool_events[0]["result"]
    assert tool_events[1]["command"] == "netexec smb 192.168.128.133"
    assert tool_events[1]["exit_code"] == 0
