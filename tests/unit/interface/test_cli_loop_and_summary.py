"""Unit tests for CLI loop counting, interrupted summaries, Crew events, and appendix limits."""

from __future__ import annotations

import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.agents.base_agent import AgentMessage, ToolCall, ToolResult
from pentestagent.config.constants import (
    AGENT_MAX_ITERATIONS,
    ORCHESTRATOR_MAX_ITERATIONS,
)
from pentestagent.interface.cli import _render_cli_report, run_cli


def _make_fake_runtime() -> MagicMock:
    rt = MagicMock()
    rt.start = AsyncMock()
    rt.stop = AsyncMock()
    rt._unsafe_local_warned = False
    return rt


def _make_tool_call_msg(call_id: str, cmd: str, output: str, exit_code: int = 0) -> AgentMessage:
    tc = ToolCall(id=call_id, name="terminal", arguments={"command": cmd})
    tr = ToolResult(
        tool_call_id=call_id,
        tool_name="terminal",
        result=f"Command: {cmd}\nExit Code: {exit_code}\n\n--- stdout ---\n{output}",
        success=exit_code == 0,
    )
    return AgentMessage(
        role="assistant",
        content="",
        tool_calls=[tc],
        tool_results=[tr],
        usage={"total_tokens": 100},
    )


def _patch_facts_absent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    import pentestagent.store as store_mod

    missing_db = tmp_path / "no_facts.db"
    monkeypatch.setattr(store_mod, "get_facts_db_path", lambda: missing_db)


@pytest.mark.asyncio
async def test_agent_mode_loop_count_and_nth_iteration_completion(monkeypatch, tmp_path):
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    fake_llm.generate = AsyncMock(return_value=SimpleNamespace(content="should not be called"))
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    captured_kwargs: dict = {}

    async def _fake_loop(_msg):
        yield AgentMessage(
            role="assistant",
            content="Plan:\n  1. Discover\n  2. Enumerate",
            metadata={"auto_plan": True},
            usage={"total_tokens": 50},
        )
        # Turn 1: pre-tool thinking + tool call/result
        yield AgentMessage(
            role="assistant",
            content="Running host discovery.",
            metadata={"intermediate": True, "has_tool_calls": True},
            usage={"total_tokens": 100},
        )
        yield _make_tool_call_msg("c1", "nmap -sn 192.168.128.133", "Host is up")
        # Turn 2 (max_loops=2): pre-tool thinking + tool call/result
        yield AgentMessage(
            role="assistant",
            content="Running version scan.",
            metadata={"intermediate": True, "has_tool_calls": True},
            usage={"total_tokens": 100},
        )
        yield _make_tool_call_msg("c2", "nmap -sV 192.168.128.133", "445/tcp open")
        # Final summary after N-th turn completes
        yield AgentMessage(
            role="assistant",
            content="All done. DC-VIL discovered on port 445.",
            metadata={"task_complete": True},
            usage={"total_tokens": 80},
        )

    def _make_agent(*_args, **kwargs):
        captured_kwargs.update(kwargs)
        agent = MagicMock()
        agent.agent_loop = _fake_loop
        return agent

    import pentestagent.agents.pa_agent as agent_mod

    monkeypatch.setattr(agent_mod, "PentestAgentAgent", _make_agent)

    report_path = tmp_path / "agent_complete.md"
    await run_cli(
        target="192.168.128.133",
        model="gpt-4o-mini",
        task="Discover target",
        max_loops=2,
        report=str(report_path),
        no_mcp=True,
    )

    assert captured_kwargs["max_iterations"] == 2
    assert fake_llm.generate.await_count == 0
    report = report_path.read_text(encoding="utf-8")
    assert "| **Status** | Complete |" in report
    assert "All done. DC-VIL discovered on port 445." in report


@pytest.mark.asyncio
async def test_interrupted_agent_run_generates_executive_summary(monkeypatch, tmp_path):
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    fake_llm.generate = AsyncMock(
        return_value=SimpleNamespace(content="Executive summary from interrupted run.")
    )
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    async def _fake_loop(_msg):
        yield AgentMessage(
            role="assistant",
            content="Plan:\n  1. Enumerate",
            metadata={"auto_plan": True},
        )
        # Standalone thinking adds content to `messages` before interruption.
        yield AgentMessage(
            role="assistant",
            content="Thinking through next step.",
            metadata={"intermediate": True},
        )
        yield _make_tool_call_msg("c1", "nmap -sV 192.168.128.134", "389/tcp open ldap")
        yield AgentMessage(
            role="assistant",
            content="[!] Reached maximum iterations (2).",
            metadata={"max_iterations_reached": True},
        )

    fake_agent = MagicMock()
    fake_agent.agent_loop = _fake_loop
    import pentestagent.agents.pa_agent as agent_mod

    monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

    report_path = tmp_path / "agent_interrupted.md"
    await run_cli(
        target="192.168.128.134",
        model="gpt-4o-mini",
        task="Enumerate",
        max_loops=2,
        report=str(report_path),
        no_mcp=True,
    )

    assert fake_llm.generate.await_count == 1
    report = report_path.read_text(encoding="utf-8")
    assert "| **Status** | Interrupted (max loops reached) |" in report
    assert "Executive summary from interrupted run." in report
    assert "Assessment incomplete" not in report
    assert report.index("Executive summary from interrupted run.") < report.index(
        "## Engagement Details"
    )


@pytest.mark.asyncio
async def test_budget_stopped_run_skips_llm_summary_and_uses_fallback(monkeypatch, tmp_path):
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    fake_llm.generate = AsyncMock(return_value=SimpleNamespace(content="should not run"))
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    async def _fake_loop(_msg):
        yield _make_tool_call_msg("c1", "netexec smb 192.168.128.135", "signing:False")
        yield AgentMessage(
            role="assistant",
            content="[!] Stopped by budget circuit breaker: cost limit reached",
            metadata={
                "budget_exceeded": True,
                "stop_reason": "cost limit reached",
                "task_complete": True,
            },
        )

    fake_agent = MagicMock()
    fake_agent.agent_loop = _fake_loop
    import pentestagent.agents.pa_agent as agent_mod

    monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

    report_path = tmp_path / "budget_stop.md"
    await run_cli(
        target="192.168.128.135",
        model="gpt-4o-mini",
        task="Audit SMB",
        report=str(report_path),
        no_mcp=True,
    )

    assert fake_llm.generate.await_count == 0
    report = report_path.read_text(encoding="utf-8")
    assert "Assessment stopped early (cost limit reached)" in report
    assert "1 execution command(s) were recorded" in report


@pytest.mark.asyncio
async def test_crew_mode_counts_iteration_events_and_tokens(monkeypatch, tmp_path):
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    fake_llm.generate = AsyncMock(return_value=SimpleNamespace(content="unused"))
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    captured_kwargs: dict = {}

    class _FakeCrew:
        def __init__(self, **kwargs):
            captured_kwargs.update(kwargs)

        async def run(self, _task):
            yield {"phase": "starting"}
            yield {"phase": "iteration", "iteration": 1}
            yield {"phase": "tokens", "tokens": 120}
            yield {"phase": "thinking", "content": "Dispatching recon worker."}
            yield {"phase": "tool_call", "tool": "spawn_agent", "args": {}}
            yield {"phase": "tool_result", "tool": "spawn_agent", "result": "ok"}
            yield {"phase": "iteration", "iteration": 2}
            yield {"phase": "tokens", "tokens": 230}
            yield {"phase": "complete", "report": "Crew synthesis complete."}

    import pentestagent.agents.crew as crew_mod

    monkeypatch.setattr(crew_mod, "CrewOrchestrator", _FakeCrew)

    report_path = tmp_path / "crew_report.md"
    await run_cli(
        target="192.168.128.133",
        model="gpt-4o-mini",
        task="Run crew recon",
        mode="crew",
        max_loops=AGENT_MAX_ITERATIONS,
        report=str(report_path),
        no_mcp=True,
    )

    assert captured_kwargs["max_iterations"] == ORCHESTRATOR_MAX_ITERATIONS
    report = report_path.read_text(encoding="utf-8")
    assert "| **Status** | Complete |" in report
    assert "| **Tokens** | 350 |" in report
    assert "Crew synthesis complete." in report


@pytest.mark.asyncio
async def test_crew_mode_stops_cleanly_on_max_iterations_reached(monkeypatch, tmp_path):
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.docker_runtime as docker_mod

    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    fake_llm.generate = AsyncMock(
        return_value=SimpleNamespace(content="Crew partial summary.")
    )
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    class _FakeCrew:
        def __init__(self, **kwargs):
            self.max_iterations = kwargs["max_iterations"]
            self.on_worker_event = kwargs.get("on_worker_event")

        async def run(self, _task):
            yield {"phase": "starting"}
            yield {"phase": "iteration", "iteration": 1}
            if self.on_worker_event is not None:
                self.on_worker_event("w1", "tool", {"tool": "terminal"})
            yield {"phase": "tool_call", "tool": "spawn_agent", "args": {}}
            yield {
                "phase": "complete",
                "report": "",
                "max_iterations_reached": True,
            }

    import pentestagent.agents.crew as crew_mod

    monkeypatch.setattr(crew_mod, "CrewOrchestrator", _FakeCrew)

    report_path = tmp_path / "crew_max.md"
    await run_cli(
        target="192.168.128.133",
        model="gpt-4o-mini",
        task="Run crew recon",
        mode="crew",
        max_loops=1,
        report=str(report_path),
        no_mcp=True,
    )

    assert fake_llm.generate.await_count == 1
    report = report_path.read_text(encoding="utf-8")
    assert "| **Status** | Interrupted (max loops reached) |" in report
    assert "Crew partial summary." in report


def test_render_cli_report_preserves_output_up_to_8000_chars():
    exact_output = "A" * 7500
    long_output = "B" * 8500
    report = _render_cli_report(
        target="192.168.128.134",
        task_msg="Check truncation",
        start_time=time.time() - 5,
        tool_log=[
            {
                "ts": "00:01",
                "name": "terminal",
                "command": "cmd1",
                "result": exact_output,
                "exit_code": 0,
            },
            {
                "ts": "00:02",
                "name": "terminal",
                "command": "cmd2",
                "result": long_output,
                "exit_code": 0,
            },
        ],
        findings=["Done."],
        stopped_reason=None,
        total_tokens=100,
        budget_breaker=None,
    )

    assert exact_output in report
    assert ("B" * 8000) in report
    assert "... (truncated, 8500 total chars)" in report


@pytest.mark.asyncio
async def test_run_cli_marks_local_runtime_warned_to_dedup_warning(
    monkeypatch, tmp_path, caplog
):
    monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
    fake_rt = _make_fake_runtime()
    import pentestagent.runtime.runtime as runtime_mod

    monkeypatch.setattr(runtime_mod, "LocalRuntime", MagicMock(return_value=fake_rt))

    fake_llm = MagicMock()
    import pentestagent.llm as llm_mod

    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=fake_llm))
    _patch_facts_absent(monkeypatch, tmp_path)

    async def _empty_loop(_msg):
        if False:
            yield None

    fake_agent = MagicMock()
    fake_agent.agent_loop = _empty_loop
    import pentestagent.agents.pa_agent as agent_mod

    monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

    with caplog.at_level(logging.WARNING):
        await run_cli(
            target="127.0.0.1",
            model="gpt-4o-mini",
            task="test",
            use_docker=False,
            unsafe_local=True,
            no_mcp=True,
        )

    assert fake_rt._unsafe_local_warned is True
    assert any("unsafe" in rec.message.lower() for rec in caplog.records)
