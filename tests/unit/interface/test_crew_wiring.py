"""Unit tests for TUI /crew budget+scope wiring, CrewOrchestrator scope prompt, and CLI --mode crew."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.agents.crew.orchestrator import CrewOrchestrator
from pentestagent.interface.main import main, parse_arguments
from pentestagent.interface.tui import PentestAgentTUI


@pytest.mark.asyncio
async def test_tui_run_crew_mode_reuses_budget_breaker_and_workspace_scope(
    monkeypatch,
):
    captured_llm_kwargs: dict = {}
    captured_crew_kwargs: dict = {}
    captured_run_task: list[str] = []

    class _FakeLLM:
        def __init__(self, **kwargs):
            captured_llm_kwargs.update(kwargs)

    class _FakeCrew:
        def __init__(self, **kwargs):
            captured_crew_kwargs.update(kwargs)

        async def run(self, task: str):
            captured_run_task.append(task)
            yield {"phase": "complete", "report": "done"}

    class _FakeWM:
        def get_active(self):
            return "nha-lab"

        def list_targets(self, _name):
            return ["192.168.128.133", "192.168.128.134", "192.168.128.135"]

    import pentestagent.agents.crew as crew_mod
    import pentestagent.llm as llm_mod
    import pentestagent.workspaces.manager as wm_mod

    monkeypatch.setattr(llm_mod, "LLM", _FakeLLM)
    monkeypatch.setattr(crew_mod, "CrewOrchestrator", _FakeCrew)
    monkeypatch.setattr(wm_mod, "WorkspaceManager", _FakeWM)

    breaker = object()
    app = PentestAgentTUI(
        target="192.168.128.133",
        model="gpt-4o-mini",
        use_docker=True,
        max_cost_usd=3.5,
        max_steps=150,
    )
    app.runtime = MagicMock()
    app.agent = SimpleNamespace(
        llm=SimpleNamespace(budget_breaker=breaker),
        scope=[],
        conversation_history=[],
    )
    app.all_tools = []
    app.rag_engine = None
    app._build_prior_context = lambda: ""
    app._set_status = lambda *_a, **_kw: None
    app._add_system = lambda *_a, **_kw: None
    app._add_thinking = lambda *_a, **_kw: None
    app._add_tool = lambda *_a, **_kw: None
    app._add_assistant = lambda *_a, **_kw: None
    app._update_crew_stats = lambda *_a, **_kw: None

    long_prompt = "Perform a deep multi-host defensive posture assessment across all 5 lab hosts."
    # Call underlying coroutine directly to bypass Textual @work scheduling.
    await app._run_crew_mode.__wrapped__(app, long_prompt)

    assert captured_llm_kwargs["budget_breaker"] is breaker
    assert captured_crew_kwargs["target"] == "192.168.128.133"
    assert captured_crew_kwargs["scope"] == [
        "192.168.128.133",
        "192.168.128.134",
        "192.168.128.135",
    ]
    assert captured_run_task == [long_prompt]
    assert len(app.agent.conversation_history) == 2
    assert "192.168.128.133" in app.agent.conversation_history[0].content
    assert long_prompt in app.agent.conversation_history[0].content


@pytest.mark.asyncio
async def test_crew_orchestrator_renders_full_scope_in_prompt_and_message(monkeypatch):
    import pentestagent.agents.crew.orchestrator as orch_mod

    class _FakePool:
        def __init__(self, **_kwargs):
            pass

        async def cancel_all(self):
            pass

        def get_workers(self):
            return []

    monkeypatch.setattr(orch_mod, "WorkerPool", _FakePool)
    monkeypatch.setattr(orch_mod, "create_crew_tools", lambda _p, _l: [])

    captured_generate: dict = {}

    async def _fake_generate(system_prompt, messages, tools):
        captured_generate["system_prompt"] = system_prompt
        captured_generate["messages"] = messages
        return SimpleNamespace(
            content="complete",
            tool_calls=None,
            usage=None,
            metadata={},
        )

    fake_llm = MagicMock()
    fake_llm.budget_breaker = None
    fake_llm.generate = AsyncMock(side_effect=_fake_generate)

    fake_runtime = MagicMock()
    fake_runtime.environment = SimpleNamespace(
        os="Linux",
        os_version="",
        architecture="x86_64",
        shell="bash",
        available_tools=[],
    )

    scope_list = [
        "192.168.128.133",
        "192.168.128.134",
        "192.168.128.135",
    ]
    orchestrator = CrewOrchestrator(
        llm=fake_llm,
        tools=[],
        runtime=fake_runtime,
        target="192.168.128.133",
        scope=scope_list,
    )

    prompt = orchestrator._get_system_prompt()
    assert "## In-Scope Targets" in prompt
    for entry in scope_list:
        assert f"- {entry}" in prompt

    async for _ in orchestrator.run("audit all hosts"):
        pass

    initial_msg = captured_generate["messages"][0]["content"]
    assert "Scope: 192.168.128.133, 192.168.128.134, 192.168.128.135" in initial_msg
    assert "Task: audit all hosts" in initial_msg


def test_cli_run_parses_and_forwards_mode_crew(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pentestagent",
            "run",
            "--mode",
            "crew",
            "-t",
            "192.168.128.133",
            "-m",
            "gpt-4o-mini",
            "audit all hosts",
        ],
    )
    _parser, args = parse_arguments()
    assert args.mode == "crew"

    captured_cli: dict = {}

    async def _fake_run_cli(**kwargs):
        captured_cli.update(kwargs)

    import importlib

    main_mod = importlib.import_module("pentestagent.interface.main")

    monkeypatch.setattr(main_mod, "run_cli", _fake_run_cli)
    main()
    assert captured_cli["mode"] == "crew"
    assert captured_cli["target"] == "192.168.128.133"
    assert captured_cli["task"] == "audit all hosts"
