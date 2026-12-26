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
