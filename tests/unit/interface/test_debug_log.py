"""Unit tests for beta --debug / --debug-log secret-redacted JSONL session logger."""

from __future__ import annotations

import json
import logging
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.interface.cli import run_cli
from pentestagent.interface.debug_log import DebugSessionLogger, resolve_debug_log_path
from pentestagent.interface.main import parse_arguments


def test_resolve_debug_log_path_precedence(monkeypatch, tmp_path):
    monkeypatch.delenv("PENTESTAGENT_DEBUG_LOG", raising=False)
    assert resolve_debug_log_path(debug=False, debug_log=None, target="10.0.0.1") is None

    auto_path = resolve_debug_log_path(debug=True, debug_log=None, target="10.0.0.1:443")
    assert auto_path is not None
    assert str(auto_path).replace("\\", "/").startswith("loot/debug/debug_")
    assert auto_path.suffix == ".jsonl"

    env_file = tmp_path / "env_debug.jsonl"
    monkeypatch.setenv("PENTESTAGENT_DEBUG_LOG", str(env_file))
    assert resolve_debug_log_path(debug=True, debug_log=None, target="10.0.0.1") == env_file

    explicit_file = tmp_path / "explicit.jsonl"
    assert (
        resolve_debug_log_path(
            debug=False, debug_log=str(explicit_file), target="10.0.0.1"
        )
        == explicit_file
    )


def test_debug_logger_redacts_secrets_and_captures_python_logs(tmp_path):
    log_path = tmp_path / "sub" / "debug.jsonl"
    logger = DebugSessionLogger(log_path)
    logger.attach_logging_handler()
    try:
        logger.log_event(
            "worker_tool",
            command="curl -H 'Authorization: Bearer sk-nano-supersecret999'",
            nested={"token": "OPENAI_API_KEY=sk-proj-secret1234567890"},
        )
        logging.getLogger("pentestagent.test_debug").debug(
            "Internal debug OPENAI_API_KEY=sk-ant-internal999999"
        )
        try:
            raise RuntimeError("boom sk-nano-excsecret888888")
        except RuntimeError:
            logging.getLogger("external.lib").exception("Unhandled error")
    finally:
        logger.close()

    assert logger._handler is None
    lines = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    raw = log_path.read_text(encoding="utf-8")
    assert "sk-nano-supersecret999" not in raw
    assert "sk-proj-secret1234567890" not in raw
    assert "sk-ant-internal999999" not in raw
    assert "sk-nano-excsecret888888" not in raw
    assert "[REDACTED]" in raw

    events = [entry["event"] for entry in lines]
    assert "worker_tool" in events
    assert "python_log" in events
    assert any("Traceback" in str(entry.get("traceback", "")) for entry in lines)


def test_parse_arguments_supports_debug_flags(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pentestagent",
            "run",
            "-t",
            "192.168.128.133",
            "--debug",
            "--debug-log",
            "loot/custom_debug.jsonl",
            "audit",
        ],
    )
    _parser, args = parse_arguments()
    assert args.debug is True
    assert args.debug_log == "loot/custom_debug.jsonl"


@pytest.mark.asyncio
async def test_run_cli_writes_debug_jsonl_session_events(monkeypatch, tmp_path):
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

    async def _empty_loop(_msg):
        if False:
            yield None

    fake_agent = MagicMock()
    fake_agent.agent_loop = _empty_loop
    import pentestagent.agents.pa_agent as agent_mod

    monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

    dbg_path = tmp_path / "session_debug.jsonl"
    await run_cli(
        target="192.168.128.133",
        model="gpt-4o-mini",
        task="debug check",
        no_mcp=True,
        debug_log=str(dbg_path),
    )

    assert dbg_path.exists()
    records = [
        json.loads(line)
        for line in dbg_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [r["event"] for r in records]
    assert "session_start" in events
    assert "session_end" in events
