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


@pytest.mark.asyncio
async def test_crew_finish_tool_injects_fact_store_findings_into_prompt(
    tmp_path, monkeypatch
):
    from pentestagent.agents.crew.tools import create_crew_tools
    from pentestagent.store import FactStore, set_facts_db_path

    db_path = tmp_path / "crew_facts.db"
    set_facts_db_path(db_path)
    try:
        store = FactStore(db_path)
        store.upsert_finding(
            "SMB signing disabled on SHARE",
            "medium",
            "192.168.128.136",
            status="confirmed",
            verified=True,
            evidence_cmd="netexec smb 192.168.128.136",
            evidence_output="signing:False",
            source_tool="netexec",
        )

        fake_worker = SimpleNamespace(
            id="agent-0", task="audit", result="DC-AC checked.", error=None
        )
        fake_pool = MagicMock()
        fake_pool.wait_for = AsyncMock(return_value={})
        fake_pool.get_workers = MagicMock(return_value=[fake_worker])
        fake_pool.finish_tokens = 0

        captured_prompt: list[str] = []

        async def _fake_generate(system_prompt, messages, tools):
            captured_prompt.append(messages[0]["content"])
            return SimpleNamespace(
                content="### Summary\nVerified SMB signing gap on .136.",
                usage={"total_tokens": 42},
            )

        fake_llm = MagicMock()
        fake_llm.generate = AsyncMock(side_effect=_fake_generate)

        crew_tools = create_crew_tools(fake_pool, fake_llm)
        finish_tool = next(t for t in crew_tools if t.name == "finish")
        result = await finish_tool.execute({"context": "lab audit"}, MagicMock())

        assert "Verified SMB signing gap" in result
        assert "Recorded Structured Facts" in captured_prompt[0]
        assert "SMB signing disabled on SHARE" in captured_prompt[0]
        assert fake_pool.finish_tokens == 42
    finally:
        set_facts_db_path(None)


@pytest.mark.asyncio
async def test_cli_crew_logs_repeated_worker_commands_in_appendix(monkeypatch, tmp_path):
    from pentestagent.interface.cli import run_cli

    fake_rt = MagicMock()
    fake_rt.start = AsyncMock()
    fake_rt.stop = AsyncMock()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))

    import pentestagent.store as store_mod

    monkeypatch.setattr(store_mod, "get_facts_db_path", lambda: tmp_path / "missing.db")

    class _FakeCrew:
        def __init__(self, **kwargs):
            self.on_worker_event = kwargs["on_worker_event"]

        async def run(self, _task):
            yield {"phase": "starting"}
            yield {"phase": "iteration", "iteration": 1}
            self.on_worker_event(
                "agent-0",
                "tool",
                {
                    "tool": "terminal",
                    "command": "nmap -sn 192.168.128.133",
                    "result": "Exit Code: 0\nHost is up",
                    "error": "",
                    "exit_code": 0,
                    "iteration": 1,
                    "max_iterations": 30,
                },
            )
            self.on_worker_event(
                "agent-0",
                "tool",
                {
                    "tool": "terminal",
                    "command": "netexec smb 192.168.128.136",
                    "result": "Exit Code: 0\nsigning:False\nOPENAI_API_KEY=sk-nano-leak999999",
                    "error": "",
                    "exit_code": 0,
                    "iteration": 2,
                    "max_iterations": 30,
                },
            )
            yield {"phase": "complete", "report": "### Summary\nDone."}

    import pentestagent.agents.crew as crew_mod

    monkeypatch.setattr(crew_mod, "CrewOrchestrator", _FakeCrew)

    report_path = tmp_path / "crew_appendix.md"
    await run_cli(
        target="192.168.128.133",
        model="gpt-4o-mini",
        task="audit",
        mode="crew",
        report=str(report_path),
        no_mcp=True,
    )

    report = report_path.read_text(encoding="utf-8")
    assert "| **Execution Commands** | 2 |" in report
    assert "[agent-0] terminal" in report
    assert "nmap -sn 192.168.128.133" in report
    assert "netexec smb 192.168.128.136" in report
    assert "sk-nano-leak999999" not in report
    assert "OPENAI_API_KEY=[REDACTED]" in report
