"""Tests for subagent facts DB propagation, CLI flags, and multi-process WAL writes (Cycle 4)."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pentestagent.interface.initializer import build_agent_components
from pentestagent.store import FactStore, get_facts_db_path, set_facts_db_path
from pentestagent.tools import mcp_agent

cli_main = importlib.import_module("pentestagent.interface.main")


@pytest.fixture(autouse=True)
def reset_facts_db_path():
    set_facts_db_path(None)
    yield
    set_facts_db_path(None)


def test_prepare_child_facts_db_args_uses_agent_path_and_initializes_db(tmp_path: Path):
    db_path = tmp_path / "session_facts.db"
    agent = SimpleNamespace(facts_db_path=db_path)

    args, resolved = mcp_agent._prepare_child_facts_db_args(agent)

    assert args == ["--facts-db", str(db_path)]
    assert resolved == db_path
    assert db_path.exists()
    assert FactStore(db_path).get_schema_version() == "1"


def test_prepare_child_facts_db_args_falls_back_to_get_facts_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    env_db = tmp_path / "env_facts.db"
    monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(env_db))
    agent = SimpleNamespace(facts_db_path=None)

    args, resolved = mcp_agent._prepare_child_facts_db_args(agent)

    assert args == ["--facts-db", str(env_db)]
    assert resolved == env_db
    assert env_db.exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["pentestagent", "tui", "--facts-db", "custom_tui.db"],
        ["pentestagent", "run", "-t", "10.0.0.1", "--facts-db", "custom_run.db", "scan"],
        ["pentestagent", "mcp_server", "--type", "stdio", "--facts-db", "custom_mcp.db"],
    ],
)
def test_main_parse_arguments_accepts_facts_db_flag(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
):
    monkeypatch.setattr(sys, "argv", argv)
    _, parsed = cli_main.parse_arguments()
    assert parsed.facts_db is not None
    assert parsed.facts_db.endswith(".db")


@pytest.mark.asyncio
async def test_build_agent_components_facts_db_overrides_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    env_db = tmp_path / "env_override_loser.db"
    cli_db = tmp_path / "cli_override_winner.db"
    monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(env_db))

    fake_runtime = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())
    fake_agent = SimpleNamespace(
        target="10.0.0.1", scope=["10.0.0.1"], facts_db_path=None
    )

    with (
        patch("pentestagent.runtime.docker_runtime.DockerRuntime", return_value=fake_runtime),
        patch("pentestagent.llm.LLM", MagicMock()),
        patch("pentestagent.tools.get_all_tools", return_value=[]),
        patch("pentestagent.agents.pa_agent.PentestAgentAgent", return_value=fake_agent),
    ):
        components = await build_agent_components(
            target="10.0.0.1",
            scope=["10.0.0.1"],
            model="openai/z-ai/glm-5.3-flash-cybersecurity",
            docker=True,
            no_rag=True,
            no_mcp=True,
            facts_db=str(cli_db),
        )

    assert get_facts_db_path() == cli_db
    assert components["facts_db_path"] == cli_db
    assert fake_agent.facts_db_path == cli_db
    assert cli_db.exists()
    assert not env_db.exists()


def test_start_mcp_server_wires_facts_db_precedence_over_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    env_db = tmp_path / "mcp_env.db"
    flag_db = tmp_path / "mcp_flag.db"
    monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(env_db))

    args = SimpleNamespace(
        type="stdio",
        host="127.0.0.1",
        port=8080,
        target="10.0.0.1",
        scope=["10.0.0.1"],
        model="openai/z-ai/glm-5.3-flash-cybersecurity",
        docker=True,
        unsafe_local=False,
        no_rag=True,
        no_mcp=True,
        tui=False,
        facts_db=str(flag_db),
    )

    async def _fake_initialize(passed_args):
        # Verify set_facts_db_path already ran before _initialize completed
        assert get_facts_db_path() == flag_db
        return {}

    with (
        patch.object(cli_main, "_initialize", side_effect=_fake_initialize),
        patch.object(
            cli_main.mcp_transport_stdio, "run_stdio", new=AsyncMock(return_value=None)
        ),
    ):
        cli_main.start_mcp_server(args)

    assert get_facts_db_path() == flag_db


def test_multiprocess_wal_concurrent_writes_on_windows(tmp_path: Path):
    shared_db = tmp_path / "shared_facts.db"
    parent_store = FactStore(shared_db)
    assert parent_store.get_pragmas()["journal_mode"].lower() == "wal"

    worker_code = (
        "import os, sys; "
        "from pentestagent.store import get_default_store; "
        "worker = sys.argv[1]; "
        "s = get_default_store(); "
        "[("
        "s.upsert_host(f'10.30.{worker}.{i}', os='Linux'), "
        "s.upsert_service(f'10.30.{worker}.{i}', 80, service='http'), "
        "s.upsert_credential(f'user_{worker}_{i}', 'password', f'SuperRawPass_{worker}_{i}!', source=f'10.30.{worker}.{i}'), "
        "s.upsert_finding("
        "f'Finding {worker}-{i}', 'high', f'10.30.{worker}.{i}', "
        "verified=(i % 2 == 0), "
        "evidence_cmd=('curl -I http://target' if i % 2 == 0 else None), "
        "external_ref=f'MP-{worker}-{i}'"
        ")"
        ") for i in range(1, 13)]"
    )

    child_env = {**os.environ, "PENTESTAGENT_FACTS_DB": str(shared_db)}
    p1 = subprocess.Popen(
        [sys.executable, "-c", worker_code, "1"],
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, "-c", worker_code, "2"],
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    out1, err1 = p1.communicate(timeout=30)
    out2, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, f"worker 1 failed: {out1}\n{err1}"
    assert p2.returncode == 0, f"worker 2 failed: {out2}\n{err2}"

    summary = parent_store.get_summary()
    assert summary["hosts"] == 24
    assert summary["services"] == 24
    assert summary["credentials"] == 24
    assert summary["findings_total"] == 24
    assert summary["findings_verified"] == 12
    assert summary["findings_unverified"] == 12

    # Confirm zero raw secrets landed in DB file bytes
    assert b"SuperRawPass_" not in shared_db.read_bytes()

    # Confirm Windows file handles are cleanly released for immediate unlink
    for candidate in (
        shared_db,
        Path(f"{shared_db}-wal"),
        Path(f"{shared_db}-shm"),
    ):
        if candidate.exists():
            candidate.unlink()
    assert not shared_db.exists()
