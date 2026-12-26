"""Unit tests for ad_guardian_audit playbook, CLI MCP wiring, and stdio example (Cycle 4).

All tests run 100% offline with mocked runtime, LLM, and MCPManager calls.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.interface import cli
from pentestagent.mcp.manager import MCPManager
from pentestagent.playbooks import get_playbook, list_playbooks

main_mod = importlib.import_module("pentestagent.interface.main")

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
EXAMPLE_CONFIG = REPO_ROOT / "mcp_examples" / "stdio" / "ad-guardian" / "mcp_servers.json"


class TestAdGuardianPlaybook:
    def test_auto_discovered_and_structured_for_hitl_audit(self) -> None:
        assert "ad_guardian_audit" in list_playbooks()
        pb = get_playbook("ad_guardian_audit")
        assert pb.name == "ad_guardian_audit"
        assert pb.mode == "agent"
        assert len(pb.phases) >= 4

        task = pb.get_task()
        for expected_token in (
            "adg_run_audit",
            "adg_list_findings",
            "adg_get_finding",
            "query_facts",
            "adg_attach_poc",
            "adg_suggest_remediation",
            "AD-001",
            "AD-002",
            "AD-003",
            "AD-004",
            "AD-005",
            "AD-006",
            "AD-007",
            "AD-008",
            "scope",
        ):
            assert expected_token in task

        lowered = task.lower()
        assert "never execute" in lowered or "do not execute" in lowered
        assert "human" in lowered


class TestMainParserNoMcpFlag:
    def test_run_parser_supports_no_mcp_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        async def fake_run_cli(**kwargs: Any) -> None:
            captured.update(kwargs)

        monkeypatch.setattr(main_mod, "run_cli", fake_run_cli)
        monkeypatch.setattr(
            "sys.argv",
            [
                "pentestagent",
                "run",
                "--target",
                "10.10.0.10",
                "--model",
                "openai/gpt-4o-mini",
                "--playbook",
                "ad_guardian_audit",
                "--no-mcp",
            ],
        )
        main_mod.main()
        assert captured.get("no_mcp") is True

        captured.clear()
        monkeypatch.setattr(
            "sys.argv",
            [
                "pentestagent",
                "run",
                "--target",
                "10.10.0.10",
                "--model",
                "openai/gpt-4o-mini",
                "--playbook",
                "ad_guardian_audit",
            ],
        )
        main_mod.main()
        assert captured.get("no_mcp") is False


class TestCliMcpWiring:
    def _patch_cli_dependencies(
        self, monkeypatch: pytest.MonkeyPatch, captured: dict[str, Any]
    ) -> None:
        class FakeRuntime:
            def __init__(self, mcp_manager: Any = None, **kwargs: Any) -> None:
                captured["runtime_mcp_manager"] = mcp_manager

            async def start(self) -> None:
                pass

            async def stop(self) -> None:
                pass

        class FakeLLM:
            def __init__(self, **kwargs: Any) -> None:
                pass

        class FakeAgent:
            def __init__(self, tools: list[Any], **kwargs: Any) -> None:
                captured["agent_tools"] = list(tools)

            async def agent_loop(self, task: str) -> Any:
                if False:
                    yield None

        monkeypatch.setattr("pentestagent.runtime.runtime.LocalRuntime", FakeRuntime)
        monkeypatch.setattr("pentestagent.llm.LLM", FakeLLM)
        monkeypatch.setattr("pentestagent.agents.pa_agent.PentestAgentAgent", FakeAgent)
        monkeypatch.setattr("pentestagent.tools.get_all_tools", lambda: [])
        monkeypatch.setattr("pentestagent.knowledge.RAGEngine", MagicMock())

    @pytest.mark.asyncio
    async def test_connects_mcp_when_config_exists_and_disconnects_in_finally(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg_file = tmp_path / "mcp_servers.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ad-guardian": {
                            "command": "python",
                            "args": ["mcp_servers/ad_guardian_mcp.py"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)

        fake_tool = MagicMock()
        fake_tool.name = "mcp_ad-guardian_adg_run_audit"
        connect_mock = AsyncMock(return_value=[fake_tool])
        disconnect_mock = AsyncMock()

        captured: dict[str, Any] = {}
        self._patch_cli_dependencies(monkeypatch, captured)
        monkeypatch.setattr(MCPManager, "connect_all", connect_mock)
        monkeypatch.setattr(MCPManager, "disconnect_all", disconnect_mock)

        await cli.run_cli(
            target="10.10.0.10",
            model="openai/gpt-4o-mini",
            task="audit",
            use_docker=False,
            unsafe_local=True,
            no_mcp=False,
        )

        connect_mock.assert_awaited_once()
        disconnect_mock.assert_awaited_once()
        assert captured["runtime_mcp_manager"] is not None
        assert any(t.name == "mcp_ad-guardian_adg_run_audit" for t in captured["agent_tools"])

    @pytest.mark.asyncio
    async def test_skips_mcp_when_no_mcp_true(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg_file = tmp_path / "mcp_servers.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ad-guardian": {
                            "command": "python",
                            "args": ["mcp_servers/ad_guardian_mcp.py"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)

        connect_mock = AsyncMock(return_value=[])
        captured: dict[str, Any] = {}
        self._patch_cli_dependencies(monkeypatch, captured)
        monkeypatch.setattr(MCPManager, "connect_all", connect_mock)

        await cli.run_cli(
            target="10.10.0.10",
            model="openai/gpt-4o-mini",
            task="audit",
            use_docker=False,
            unsafe_local=True,
            no_mcp=True,
        )

        connect_mock.assert_not_awaited()
        assert captured["runtime_mcp_manager"] is None

    @pytest.mark.asyncio
    async def test_skips_mcp_when_config_missing_or_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        connect_mock = AsyncMock(return_value=[])
        captured: dict[str, Any] = {}
        self._patch_cli_dependencies(monkeypatch, captured)
        monkeypatch.setattr(MCPManager, "connect_all", connect_mock)

        # Case 1: missing mcp_servers.json
        await cli.run_cli(
            target="10.10.0.10",
            model="openai/gpt-4o-mini",
            task="audit",
            use_docker=False,
            unsafe_local=True,
            no_mcp=False,
        )
        connect_mock.assert_not_awaited()
        assert captured["runtime_mcp_manager"] is None

        # Case 2: empty mcpServers object
        (tmp_path / "mcp_servers.json").write_text('{"mcpServers": {}}', encoding="utf-8")
        await cli.run_cli(
            target="10.10.0.10",
            model="openai/gpt-4o-mini",
            task="audit",
            use_docker=False,
            unsafe_local=True,
            no_mcp=False,
        )
        connect_mock.assert_not_awaited()
        assert captured["runtime_mcp_manager"] is None


class TestStdioExampleConfig:
    def test_example_mcp_servers_json_loads_cleanly(self) -> None:
        assert EXAMPLE_CONFIG.is_file()
        manager = MCPManager(config_path=EXAMPLE_CONFIG)
        servers = manager.list_configured_servers()
        assert len(servers) == 1
        srv = servers[0]
        assert srv["name"] == "ad-guardian"
        assert srv["type"] == "stdio"
        assert srv["command"] == "blackwall-ad-guardian-mcp"
        assert srv["args"] == []
