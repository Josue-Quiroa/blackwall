"""TDD tests for campaign CLI subcommands, redaction, exit codes, and legacy non-regression."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from orchestrator import (
    EXIT_FAILED,
    EXIT_INTERRUPTED,
    EXIT_INVALID_ARGS,
    EXIT_OK,
    ArtifactStore,
    CampaignRuntimeDeps,
    CampaignSpec,
    CampaignStatus,
    FailedAttemptRecord,
    OrchestratorDB,
    TaskPhase,
    TaskStateMachine,
    TaskStatus,
    handle_campaign_command,
)
from pentestagent.interface.main import main, parse_arguments
from pentestagent.tools.registry import Tool, ToolSchema
from tests.orchestrator.conftest import make_task_spec
from tests.orchestrator.test_e2e_mocked import (
    ScriptedLLMProvider,
    _FakeRuntime,
    _resp,
    _task_spec_json,
    _worker_done_json,
)


def _dummy_tool(name: str) -> Tool:
    async def _noop(arguments: dict[str, Any], runtime: Any) -> str:
        return json.dumps({"ok": True, "tool": name, "args": arguments})

    return Tool(
        name=name,
        description=f"Dummy {name}",
        schema=ToolSchema(type="object", properties={}, required=[]),
        execute_fn=_noop,
        category="general",
    )


def _default_tools() -> list[Tool]:
    return [
        _dummy_tool("terminal"),
        _dummy_tool("browser"),
        _dummy_tool("web_search"),
        _dummy_tool("record_fact"),
        _dummy_tool("query_facts"),
        _dummy_tool("finish"),
        _dummy_tool("notes"),
    ]


def _make_deps_factory(llm: ScriptedLLMProvider):
    async def _factory(**kwargs: Any) -> CampaignRuntimeDeps:
        del kwargs
        return CampaignRuntimeDeps(
            llm=llm,
            runtime=_FakeRuntime(),
            available_tools=_default_tools(),
        )

    return _factory


def _write_pricing_file(tmp_path: Path) -> str:
    pricing_path = tmp_path / "pricing.json"
    pricing_path.write_text(
        json.dumps(
            {
                "test-model": {
                    "input_per_million": 100.0,
                    "output_per_million": 100.0,
                }
            }
        ),
        encoding="utf-8",
    )
    return str(pricing_path)


def _capture_console() -> Console:
    return Console(record=True, width=160, force_terminal=False, no_color=True)


def _parse_campaign(argv: list[str], monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sys, "argv", ["pentestagent", *argv])
    _parser, args = parse_arguments()
    return args


def test_campaign_run_happy_path_and_max_cost_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "orch.db"
    ws_dir = tmp_path / "artifacts"
    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Initial recon",
                        "new_tasks": [
                            _task_spec_json(
                                host="10.10.10.10",
                                phase="recon",
                                profile="recon",
                                objective="Discover ports",
                            )
                        ],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
        ],
        worker_script=[_resp(_worker_done_json("Open TCP 80 and 445"))],
    )

    console = _capture_console()
    args = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.10",
            "--scope",
            "10.10.10.0/24",
            "--max-cost-usd",
            "5.0",
            "--max-steps",
            "40",
            "--objective",
            "Audit lab host",
            "--db",
            str(db_path),
            "--workspace-dir",
            str(ws_dir),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    code = handle_campaign_command(
        args, console=console, deps_factory=_make_deps_factory(llm)
    )
    out = console.export_text()

    assert code == EXIT_OK
    assert "completed" in out.lower()
    assert "Database" in out
    assert str(db_path.resolve()) in out
    assert db_path.exists()
    # Ensure recon worker never saw browser/web_search/finish/notes
    worker_tools = set(llm.worker_calls[0].tool_names or [])
    assert "terminal" in worker_tools
    assert "record_fact" in worker_tools
    assert "query_facts" in worker_tools
    assert "grep_artifact" in worker_tools
    assert "read_artifact_lines" in worker_tools
    assert "browser" not in worker_tools
    assert "finish" not in worker_tools
    assert "notes" not in worker_tools


def test_campaign_run_budget_exceeded_and_failed_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "budget.db"
    # Force budget exceeded right after first strategist call
    llm_budget = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Start task",
                        "new_tasks": [
                            _task_spec_json(
                                host="10.10.10.20",
                                phase="recon",
                                profile="recon",
                                objective="Scan",
                                max_cost_usd=0.001,
                            )
                        ],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                ),
                prompt_tokens=1000,
                completion_tokens=1000,
            )
        ],
        worker_script=[_resp(_worker_done_json("should not run"))],
    )
    console = _capture_console()
    pricing_file = _write_pricing_file(tmp_path)
    args = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.20",
            "--max-cost",
            "0.0001",
            "--max-steps",
            "10",
            "--db",
            str(db_path),
            "--pricing-file",
            pricing_file,
            "--no-mcp",
        ],
        monkeypatch,
    )
    code = handle_campaign_command(
        args, console=console, deps_factory=_make_deps_factory(llm_budget)
    )
    assert code == EXIT_FAILED
    assert "budget_exceeded" in console.export_text().lower()

    # Strategist abort -> exit code 1 (failed)
    db_fail = tmp_path / "fail.db"
    llm_abort = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "abort",
                        "rationale": "Unreachable target",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            )
        ]
    )
    console_fail = _capture_console()
    args_fail = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.21",
            "--max-cost",
            "2.0",
            "--max-steps",
            "10",
            "--db",
            str(db_fail),
            "--pricing-file",
            pricing_file,
            "--no-mcp",
        ],
        monkeypatch,
    )
    code_fail = handle_campaign_command(
        args_fail, console=console_fail, deps_factory=_make_deps_factory(llm_abort)
    )
    assert code_fail == EXIT_FAILED
    assert "failed" in console_fail.export_text().lower()


def test_campaign_run_keyboard_interrupt_returns_130_and_pauses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "paused.db"
    llm = ScriptedLLMProvider(strategist_script=[KeyboardInterrupt("ctrl-c")])
    console = _capture_console()
    args = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.30",
            "--max-cost",
            "3.0",
            "--max-steps",
            "15",
            "--db",
            str(db_path),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    code = handle_campaign_command(
        args, console=console, deps_factory=_make_deps_factory(llm)
    )
    assert code == EXIT_INTERRUPTED
    assert "paused" in console.export_text().lower()

    db = OrchestratorDB(db_path)
    try:
        campaigns = db.list_campaigns()
        assert len(campaigns) == 1
        assert campaigns[0].status is CampaignStatus.PAUSED
    finally:
        db.close()


def test_campaign_resume_continues_without_repeating_completed_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "resume.db"
    ws_dir = tmp_path / "artifacts"
    db = OrchestratorDB(db_path)
    try:
        campaign = db.create_campaign(
            CampaignSpec(
                name="Resume Test",
                objective="Resume cleanly",
                target_scope=["10.10.10.40"],
                max_cost_usd=10.0,
                max_steps=50,
            )
        )
        sm = TaskStateMachine(db)
        t1 = sm.create_task(
            campaign.id,
            make_task_spec(host="10.10.10.40", phase=TaskPhase.RECON, tool_profile="recon"),
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="started")
        sm.transition_task(t1.id, TaskStatus.COMPLETED, reason="done")
        t2 = sm.create_task(
            campaign.id,
            make_task_spec(
                host="10.10.10.40",
                phase=TaskPhase.WEB,
                tool_profile="web",
                depends_on=[t1.id],
            ),
        )
        db.update_campaign_status(campaign.id, CampaignStatus.PAUSED)
        campaign_id = campaign.id
        t1_id = t1.id
        t2_id = t2.id
    finally:
        db.close()

    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "All done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            )
        ],
        worker_script=[_resp(_worker_done_json("Web enumeration complete"))],
    )
    console = _capture_console()
    args = _parse_campaign(
        [
            "campaign",
            "resume",
            campaign_id,
            "--db",
            str(db_path),
            "--workspace-dir",
            str(ws_dir),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    code = handle_campaign_command(
        args, console=console, deps_factory=_make_deps_factory(llm)
    )
    assert code == EXIT_OK
    resume_out = console.export_text()
    assert "Database" in resume_out
    assert str(db_path.resolve()) in resume_out
    assert len(llm.worker_calls) == 1

    db = OrchestratorDB(db_path)
    try:
        reloaded_t1 = db.get_task(t1_id)
        reloaded_t2 = db.get_task(t2_id)
        assert reloaded_t1 is not None and reloaded_t1.attempts == 1
        assert reloaded_t2 is not None and reloaded_t2.status is TaskStatus.COMPLETED
    finally:
        db.close()

    # Non-existent campaign id -> exit code 2
    console_missing = _capture_console()
    args_missing = _parse_campaign(
        ["campaign", "resume", "camp_does_not_exist", "--db", str(db_path), "--no-mcp"],
        monkeypatch,
    )
    assert (
        handle_campaign_command(
            args_missing, console=console_missing, deps_factory=_make_deps_factory(llm)
        )
        == EXIT_INVALID_ARGS
    )


def test_campaign_status_and_inspect_redact_secrets_and_host_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "inspect.db"
    ws_dir = tmp_path / "sensitive_user_home" / "workspace_root"
    secret_key = "sk-proj-supersecretvalue1234567890"
    bearer_tok = "tok_secret_bearer_998877"

    db = OrchestratorDB(db_path)
    try:
        campaign = db.create_campaign(
            CampaignSpec(
                name=f"Audit OPENAI_API_KEY={secret_key}",
                objective=f"Verify auth Authorization: Bearer {bearer_tok}",
                target_scope=["10.10.10.50"],
                max_cost_usd=10.0,
                max_steps=100,
            )
        )
        db.record_campaign_usage(campaign.id, delta_steps=7, delta_cost_usd=1.25)
        sm = TaskStateMachine(db)
        t1 = sm.create_task(
            campaign.id,
            make_task_spec(
                host="10.10.10.50",
                phase=TaskPhase.ENUM,
                tool_profile="enum",
                objective="Enumerate SMB shares",
            ),
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="running")
        sm.transition_task(
            t1.id,
            TaskStatus.STUCK,
            reason=f"Auth failed with OPENAI_API_KEY={secret_key}",
            delta_steps=3,
            delta_cost_usd=0.5,
        )
        store = ArtifactStore(db, ws_dir)
        artifact, _rel = store.save_artifact(
            campaign_id=campaign.id,
            task_id=t1.id,
            step_number=1,
            tool_name="terminal",
            command_hash="a" * 64,
            exit_code=1,
            raw_output=f"scan failed OPENAI_API_KEY={secret_key}\n",
        )
        db.record_failed_attempt(
            campaign.id,
            t1.id,
            FailedAttemptRecord(
                host="10.10.10.50",
                service="smb",
                technique=f"netexec --token {bearer_tok}",
                reason=f"Denied Authorization: Bearer {bearer_tok}",
                evidence_artifact_id=artifact.id,
            ),
        )
        db.append_task_event(
            campaign.id,
            t1.id,
            "worker_finished",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.STUCK,
            reason=f"Last event leaked OPENAI_API_KEY={secret_key}",
        )
        campaign_id = campaign.id
        t1_id = t1.id
    finally:
        db.close()

    # Status
    status_console = _capture_console()
    status_args = _parse_campaign(
        ["campaign", "status", campaign_id, "--db", str(db_path)],
        monkeypatch,
    )
    assert handle_campaign_command(status_args, console=status_console) == EXIT_OK
    status_out = status_console.export_text()
    assert campaign_id in status_out
    assert "1.25" in status_out
    assert "10.00" in status_out
    assert "7" in status_out and "100" in status_out
    assert "stuck" in status_out.lower()
    assert secret_key not in status_out
    assert bearer_tok not in status_out

    # Inspect with both --failed-attempts and --artifacts
    inspect_console = _capture_console()
    inspect_args = _parse_campaign(
        [
            "campaign",
            "inspect",
            campaign_id,
            "--failed-attempts",
            "--artifacts",
            "--task",
            t1_id,
            "--db",
            str(db_path),
            "--workspace-dir",
            str(ws_dir),
        ],
        monkeypatch,
    )
    assert handle_campaign_command(inspect_args, console=inspect_console) == EXIT_OK
    inspect_out = inspect_console.export_text()
    assert t1_id in inspect_out
    assert "smb" in inspect_out
    assert "terminal" in inspect_out
    assert secret_key not in inspect_out
    assert bearer_tok not in inspect_out
    # Host absolute prefix must never leak in artifact listing
    assert "sensitive_user_home" not in inspect_out
    assert str(tmp_path) not in inspect_out

    # Invalid inspect limit / missing campaign -> exit 2
    bad_limit = _parse_campaign(
        ["campaign", "inspect", campaign_id, "--limit", "0", "--db", str(db_path)],
        monkeypatch,
    )
    assert handle_campaign_command(bad_limit, console=_capture_console()) == EXIT_INVALID_ARGS

    missing_status = _parse_campaign(
        ["campaign", "status", "missing_camp", "--db", str(db_path)],
        monkeypatch,
    )
    assert (
        handle_campaign_command(missing_status, console=_capture_console())
        == EXIT_INVALID_ARGS
    )


@pytest.mark.parametrize(
    "bad_argv",
    [
        ["campaign", "run", "--target", "10.0.0.1", "--max-cost", "0", "--max-steps", "10"],
        ["campaign", "run", "--target", "10.0.0.1", "--max-cost", "-2", "--max-steps", "10"],
        ["campaign", "run", "--target", "10.0.0.1", "--max-cost", "2", "--max-steps", "0"],
        ["campaign", "run", "--max-cost", "2", "--max-steps", "10"],
        [
            "campaign",
            "run",
            "--target",
            "10.0.0.1",
            "--max-cost",
            "2",
            "--max-steps",
            "10",
            "--docker",
            "--unsafe-local",
        ],
    ],
)
def test_campaign_run_invalid_arguments_return_exit_2(
    bad_argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "invalid.db"
    args = _parse_campaign([*bad_argv, "--db", str(db_path), "--no-mcp"], monkeypatch)
    code = handle_campaign_command(args, console=_capture_console())
    assert code == EXIT_INVALID_ARGS
    assert not db_path.exists()


@pytest.mark.parametrize(
    ("argv", "expected_mode"),
    [
        (["run", "-t", "192.168.1.10", "-m", "gpt-4o-mini", "scan"], "agent"),
        (["run", "--mode", "crew", "-t", "192.168.1.10", "-m", "gpt-4o-mini", "scan"], "crew"),
    ],
)
def test_legacy_run_command_has_no_regression_or_orchestrator_side_effects(
    argv: list[str],
    expected_mode: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "argv", ["pentestagent", *argv])
    captured: dict[str, Any] = {}

    async def _fake_run_cli(**kwargs: Any) -> None:
        captured.update(kwargs)

    main_mod = importlib.import_module("pentestagent.interface.main")
    monkeypatch.setattr(main_mod, "run_cli", _fake_run_cli)
    monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(tmp_path / "legacy_facts.db"))

    main()

    assert captured["mode"] == expected_mode
    assert captured["target"] == "192.168.1.10"
    assert captured["task"] == "scan"
    assert not (tmp_path / "legacy_facts.db").exists()


def test_campaign_cli_helpers_redaction_and_default_paths(tmp_path: Path) -> None:
    from orchestrator.campaign_cli import (
        _build_breaker,
        _resolve_db_path,
        _resolve_workspace_dir,
        _safe_artifact_display_path,
        _safe_text,
    )

    # _safe_text truncation + secret redaction
    assert len(_safe_text("x" * 300, max_len=40)) == 40
    assert "sk-proj-secret1234567890" not in _safe_text(
        "OPENAI_API_KEY=sk-proj-secret1234567890"
    )
    assert "my_tok_99" not in _safe_text("Authorization: Bearer my_tok_99")
    assert "cli_tok_99" not in _safe_text("netexec --token cli_tok_99")

    # _safe_artifact_display_path edge cases
    assert _safe_artifact_display_path("") == ""
    assert _safe_artifact_display_path("campaigns/c1/artifacts/a.txt") == (
        "campaigns/c1/artifacts/a.txt"
    )
    assert (
        _safe_artifact_display_path(
            r"C:\Users\alice\secret\c1\artifacts\scan.txt",
            workspace_dir=tmp_path / "other",
            campaign_id="c1",
        )
        == "c1/artifacts/scan.txt"
    )
    assert (
        _safe_artifact_display_path(
            r"C:\Users\alice\secret\c1\dump.log",
            workspace_dir=tmp_path / "other",
            campaign_id="c1",
        )
        == "c1/dump.log"
    )
    assert (
        _safe_artifact_display_path(
            r"C:\Users\alice\secret\raw.log",
            workspace_dir=tmp_path / "other",
        )
        == "raw.log"
    )

    # default db / workspace helpers
    import argparse

    default_db = _resolve_db_path(argparse.Namespace(db_path=None))
    assert default_db.name.endswith(".db")
    assert _resolve_workspace_dir(argparse.Namespace(workspace_dir=None), default_db) == (
        default_db.parent / "campaign_artifacts"
    )
    # _build_breaker without pricing file
    breaker = _build_breaker(max_cost_usd=5.0, max_steps=10, pricing_file=None)
    assert breaker.global_limits.max_cost_usd == 5.0


def test_campaign_cli_scope_file_and_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("# comment\n10.10.10.1\n10.10.10.2\n", encoding="utf-8")

    # comma-separated scope + targets file
    db_path = tmp_path / "scope.db"
    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Scope verified",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            )
        ]
    )
    args = _parse_campaign(
        [
            "campaign",
            "run",
            "--scope",
            "10.10.10.3,10.10.10.4",
            "--targets-file",
            str(targets_file),
            "--max-cost",
            "5.0",
            "--max-steps",
            "20",
            "--db",
            str(db_path),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    code = handle_campaign_command(
        args, console=_capture_console(), deps_factory=_make_deps_factory(llm)
    )
    assert code == EXIT_OK

    # invalid --max-planner-cycles
    bad_cycles = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.1",
            "--max-cost",
            "5.0",
            "--max-steps",
            "20",
            "--max-planner-cycles",
            "0",
            "--db",
            str(tmp_path / "never.db"),
        ],
        monkeypatch,
    )
    assert (
        handle_campaign_command(bad_cycles, console=_capture_console())
        == EXIT_INVALID_ARGS
    )

    # missing DB file on resume/status/inspect
    missing_db = tmp_path / "missing.db"
    for argv in (
        ["campaign", "resume", "c1", "--db", str(missing_db)],
        ["campaign", "status", "c1", "--db", str(missing_db)],
        ["campaign", "inspect", "c1", "--db", str(missing_db)],
    ):
        a = _parse_campaign(argv, monkeypatch)
        assert (
            handle_campaign_command(a, console=_capture_console())
            == EXIT_INVALID_ARGS
        )

    # blank campaign_id and unknown subcommand
    from types import SimpleNamespace

    for ns in (
        SimpleNamespace(campaign_command="resume", campaign_id="   ", docker=False, unsafe_local=False),
        SimpleNamespace(campaign_command="resume", campaign_id="c1", docker=True, unsafe_local=True),
        SimpleNamespace(campaign_command="resume", campaign_id="c1", max_planner_cycles=0, docker=False, unsafe_local=False),
        SimpleNamespace(campaign_command="status", campaign_id="   "),
        SimpleNamespace(campaign_command="inspect", campaign_id="   ", limit=10),
        SimpleNamespace(campaign_command="bogus"),
    ):
        assert (
            handle_campaign_command(ns, console=_capture_console())  # type: ignore[arg-type]
            == EXIT_INVALID_ARGS
        )

    # missing campaign inside existing DB for inspect
    missing_insp = _parse_campaign(
        ["campaign", "inspect", "not_there", "--db", str(db_path)],
        monkeypatch,
    )
    assert (
        handle_campaign_command(missing_insp, console=_capture_console())
        == EXIT_INVALID_ARGS
    )

    # status on campaign with no task events yet
    db = OrchestratorDB(db_path)
    try:
        camp = db.create_campaign(
            CampaignSpec(
                name="Empty",
                objective="No events",
                target_scope=["10.10.10.99"],
                max_cost_usd=2.0,
                max_steps=10,
            )
        )
        empty_id = camp.id
    finally:
        db.close()
    stat_console = _capture_console()
    stat_args = _parse_campaign(
        ["campaign", "status", empty_id, "--db", str(db_path)],
        monkeypatch,
    )
    assert handle_campaign_command(stat_args, console=stat_console) == EXIT_OK
    assert "no task events yet" in stat_console.export_text().lower()

    # invalid --scope returns exit 2
    bad_scope = _parse_campaign(
        [
            "campaign",
            "run",
            "--scope",
            "not a valid host !!!",
            "--max-cost",
            "2.0",
            "--max-steps",
            "10",
            "--db",
            str(tmp_path / "badscope.db"),
        ],
        monkeypatch,
    )
    assert (
        handle_campaign_command(bad_scope, console=_capture_console())
        == EXIT_INVALID_ARGS
    )


@pytest.mark.asyncio
async def test_build_default_runtime_deps_docker_local_and_mcp_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    import pentestagent.llm as llm_mod
    import pentestagent.mcp as mcp_mod
    import pentestagent.runtime.docker_runtime as docker_mod
    import pentestagent.runtime.runtime as runtime_mod
    import pentestagent.tools as tools_mod
    from orchestrator.campaign_cli import _build_default_runtime_deps

    fake_rt = MagicMock()
    fake_rt.start = AsyncMock()
    fake_rt.stop = AsyncMock()
    monkeypatch.setattr(docker_mod, "DockerRuntime", MagicMock(return_value=fake_rt))
    monkeypatch.setattr(runtime_mod, "LocalRuntime", MagicMock(return_value=fake_rt))
    monkeypatch.setattr(tools_mod, "get_all_tools", lambda: [_dummy_tool("terminal")])
    monkeypatch.setattr(llm_mod, "LLM", MagicMock(return_value=object()))

    fake_mgr = MagicMock()
    fake_mgr.connect_all = AsyncMock(return_value=[_dummy_tool("mcp_ad-guardian_adg_list_findings")])
    fake_mgr.disconnect_all = AsyncMock()
    monkeypatch.setattr(mcp_mod, "MCPManager", MagicMock(return_value=fake_mgr))

    # Docker + MCP connected + cleanup
    deps = await _build_default_runtime_deps(
        model="gpt-4o-mini",
        use_docker=True,
        unsafe_local=False,
        no_mcp=False,
        budget_breaker=None,
    )
    assert len(deps.available_tools) == 2
    assert deps.cleanup is not None
    await deps.cleanup()
    fake_mgr.disconnect_all.assert_awaited_once()
    fake_rt.stop.assert_awaited_once()

    # LocalRuntime refused without unsafe_local
    monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
    with pytest.raises(RuntimeError):
        await _build_default_runtime_deps(
            model="gpt-4o-mini",
            use_docker=False,
            unsafe_local=False,
            no_mcp=True,
            budget_breaker=None,
        )

    # LocalRuntime allowed with unsafe_local=True
    deps_local = await _build_default_runtime_deps(
        model="gpt-4o-mini",
        use_docker=False,
        unsafe_local=True,
        no_mcp=True,
        budget_breaker=None,
    )
    assert deps_local.mcp_manager is None
    if deps_local.cleanup is not None:
        await deps_local.cleanup()


def test_campaign_run_and_resume_inject_runtime_capabilities_and_warn_reused_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pentestagent.store import FactStore

    class _CapRuntime(_FakeRuntime):
        def describe_capabilities(self) -> str:
            return "LocalRuntime (non-root, no sudo/raw-sockets/privileged-ports, no background daemons, argv-only)"

    def _cap_deps_factory(llm: ScriptedLLMProvider):
        async def _factory(**kwargs: Any) -> CampaignRuntimeDeps:
            del kwargs
            return CampaignRuntimeDeps(
                llm=llm,
                runtime=_CapRuntime(),
                available_tools=_default_tools(),
            )

        return _factory

    # 1. Clean DB -> no reused-DB warning, Runtime: line present in snapshots
    fresh_db = tmp_path / "fresh_caps.db"
    llm_fresh = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Recon",
                        "new_tasks": [
                            _task_spec_json(
                                host="10.10.10.10",
                                phase="recon",
                                profile="recon",
                                objective="Scan host",
                            )
                        ],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
        ],
        worker_script=[_resp(_worker_done_json("Scanned"))],
    )
    c_fresh = _capture_console()
    args_fresh = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.10",
            "--max-cost",
            "5.0",
            "--max-steps",
            "40",
            "--db",
            str(fresh_db),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    assert handle_campaign_command(
        args_fresh, console=c_fresh, deps_factory=_cap_deps_factory(llm_fresh)
    ) == EXIT_OK
    assert "already contains factstore facts" not in c_fresh.export_text().lower()
    assert "Runtime: LocalRuntime (non-root" in str(llm_fresh.strategist_calls[0].messages)
    assert "Runtime: LocalRuntime (non-root" in str(llm_fresh.worker_calls[0].messages)

    # 2. Reused DB with existing FactStore facts -> prints yellow warning, still succeeds
    reused_db = tmp_path / "reused_facts.db"
    FactStore(reused_db).upsert_host("10.10.10.99", os="Linux")
    llm_reused = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            )
        ]
    )
    c_reused = _capture_console()
    args_reused = _parse_campaign(
        [
            "campaign",
            "run",
            "--target",
            "10.10.10.10",
            "--max-cost",
            "5.0",
            "--max-steps",
            "40",
            "--db",
            str(reused_db),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    assert handle_campaign_command(
        args_reused, console=c_reused, deps_factory=_cap_deps_factory(llm_reused)
    ) == EXIT_OK
    assert "already contains factstore facts" in c_reused.export_text().lower()

    # 3. Resume also injects Runtime: capabilities line
    db = OrchestratorDB(reused_db)
    try:
        camp = db.create_campaign(
            CampaignSpec(
                name="Resume Caps",
                objective="Verify resume runtime line",
                target_scope=["10.10.10.10"],
                max_cost_usd=5.0,
                max_steps=40,
            )
        )
        db.update_campaign_status(camp.id, CampaignStatus.PAUSED)
        cid = camp.id
    finally:
        db.close()

    llm_resume = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            )
        ]
    )
    c_resume = _capture_console()
    args_resume = _parse_campaign(
        [
            "campaign",
            "resume",
            cid,
            "--db",
            str(reused_db),
            "--pricing-file",
            _write_pricing_file(tmp_path),
            "--no-mcp",
        ],
        monkeypatch,
    )
    assert handle_campaign_command(
        args_resume, console=c_resume, deps_factory=_cap_deps_factory(llm_resume)
    ) == EXIT_OK
    assert "Runtime: LocalRuntime (non-root" in str(llm_resume.strategist_calls[0].messages)

