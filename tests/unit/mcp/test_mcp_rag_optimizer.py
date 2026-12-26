"""Tests for strictly optional, lazy MCP RAG optimizer."""

import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from pentestagent.mcp.manager import MCPManager
from pentestagent.mcp.mcp_rag_optimizer import (
    create_mcp_rag_optimizer,
    should_enable_mcp_rag_optimizer,
)
from pentestagent.tools import Tool, ToolSchema

_ENV_KEYS = (
    "PENTESTAGENT_MCP_RAG_OPTIMIZER",
    "PENTESTAGENT_EMBEDDINGS",
    "PENTESTAGENT_EMBEDDING_MODEL",
    "PENTESTAGENT_LOCAL_EMBEDDING_MODEL",
    "PENTESTAGENT_EMBEDDING_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
)


def _clean_env(**overrides: str) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
    base.update(overrides)
    return base


def _make_tools(count: int) -> list[Tool]:
    async def _noop(arguments: dict, runtime) -> str:
        return "ok"

    tools: list[Tool] = []
    for i in range(count):
        if i == 0:
            name = "nmap_port_scanner"
            desc = "Scan open TCP and UDP ports on a target host"
        elif i == 1:
            name = "http_dir_enum"
            desc = "Enumerate web directories and endpoints"
        else:
            name = f"tool_{i}"
            desc = f"Generic utility tool number {i}"
        tools.append(
            Tool(
                name=name,
                description=desc,
                schema=ToolSchema(properties={}, required=[]),
                execute_fn=_noop,
                category="test",
            )
        )
    return tools


def _make_server(count: int, name: str = "test_srv") -> SimpleNamespace:
    tool_defs = []
    for i in range(count):
        if i == 0:
            tool_defs.append(
                {
                    "name": "nmap_port_scanner",
                    "description": "Scan open TCP and UDP ports on a target host",
                    "inputSchema": {"type": "object", "properties": {}},
                }
            )
        else:
            tool_defs.append(
                {
                    "name": f"tool_{i}",
                    "description": f"Generic utility tool number {i}",
                    "inputSchema": {"type": "object", "properties": {}},
                }
            )
    return SimpleNamespace(
        name=name,
        config=SimpleNamespace(description="Test MCP server"),
        tools=tool_defs,
    )


@pytest.mark.parametrize("count", [0, 10, 40])
def test_disabled_when_tool_count_at_or_below_40(count):
    env = _clean_env(
        OPENAI_API_KEY="sk-test",
        PENTESTAGENT_EMBEDDING_MODEL="text-embedding-3-small",
    )
    server = _make_server(count)
    tools = _make_tools(count)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        assert should_enable_mcp_rag_optimizer(count) is False
        assert create_mcp_rag_optimizer(tools, server) is None

        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == count
        assert not any(
            t.metadata.get("is_rag_optimizer", False) for t in manager_tools
        )

    mock_remote.assert_not_called()
    mock_local.assert_not_called()


@pytest.mark.parametrize("count", [45, 130])
def test_disabled_when_no_embedding_model_or_api_key_configured(count):
    server = _make_server(count)
    tools = _make_tools(count)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        assert should_enable_mcp_rag_optimizer(count) is False
        assert create_mcp_rag_optimizer(tools, server) is None

        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == count
        assert not any(
            t.metadata.get("is_rag_optimizer", False) for t in manager_tools
        )

    mock_remote.assert_not_called()
    mock_local.assert_not_called()


def test_disabled_when_model_set_without_api_key():
    env = _clean_env(PENTESTAGENT_EMBEDDING_MODEL="text-embedding-3-small")
    server = _make_server(50)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        assert should_enable_mcp_rag_optimizer(50) is False
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 50
        assert not any(
            t.metadata.get("is_rag_optimizer", False) for t in manager_tools
        )

    mock_remote.assert_not_called()
    mock_local.assert_not_called()


@pytest.mark.parametrize(
    "api_base",
    [None, "https://nano-gpt.com/api/v1"],
)
def test_disabled_when_only_openai_key_set_without_embedding_model(api_base):
    overrides = {"OPENAI_API_KEY": "sk-test"}
    if api_base:
        overrides["OPENAI_API_BASE"] = api_base
    env = _clean_env(**overrides)
    server = _make_server(50)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        assert should_enable_mcp_rag_optimizer(50) is False
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 50
        assert not any(
            t.metadata.get("is_rag_optimizer", False) for t in manager_tools
        )

    mock_remote.assert_not_called()
    mock_local.assert_not_called()


@pytest.mark.parametrize(
    "override_key,override_value",
    [
        ("PENTESTAGENT_MCP_RAG_OPTIMIZER", "false"),
        ("PENTESTAGENT_EMBEDDINGS", "off"),
    ],
)
def test_disabled_by_explicit_env_override(override_key, override_value):
    env = _clean_env(
        OPENAI_API_KEY="sk-test",
        PENTESTAGENT_EMBEDDING_MODEL="text-embedding-3-small",
        **{override_key: override_value},
    )
    server = _make_server(50)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        assert should_enable_mcp_rag_optimizer(50) is False
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 50

    mock_remote.assert_not_called()
    mock_local.assert_not_called()


@pytest.mark.asyncio
async def test_enabled_when_over_40_tools_and_embeddings_configured_is_lazy_at_startup():
    env = _clean_env(
        OPENAI_API_KEY="sk-test",
        PENTESTAGENT_EMBEDDING_MODEL="text-embedding-3-small",
    )
    server = _make_server(45)

    def _fake_embeddings(texts, model="text-embedding-3-small"):
        vecs = []
        for text in texts:
            if "port" in text.lower() or "nmap" in text.lower():
                vecs.append([1.0, 0.0, 0.0])
            else:
                vecs.append([0.0, 1.0, 0.0])
        return np.array(vecs, dtype=np.float32)

    mock_remote = MagicMock(side_effect=_fake_embeddings)
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 1
        rag_tool = manager_tools[0]
        assert rag_tool.metadata["is_rag_optimizer"] is True

        # Zero network or local embedding calls at startup.
        mock_remote.assert_not_called()
        mock_local.assert_not_called()

        # Executing the optimizer lazily triggers embedding calls.
        output = await rag_tool.execute(
            {"queries": ["port scanner"], "top_k": 3},
            runtime=None,
        )

    assert mock_remote.call_count >= 1
    assert all(
        call.kwargs.get("model") == "text-embedding-3-small"
        for call in mock_remote.call_args_list
    )
    mock_local.assert_not_called()
    retrieved = rag_tool.metadata["top_k_tools"]["retrieved_top_k_tools"]
    assert retrieved
    assert retrieved[0].name.endswith("nmap_port_scanner")
    assert "nmap_port_scanner" in output


@pytest.mark.asyncio
async def test_execute_falls_back_to_keyword_search_if_embeddings_fail_at_runtime():
    env = _clean_env(
        OPENAI_API_KEY="sk-test",
        PENTESTAGENT_EMBEDDING_MODEL="text-embedding-3-small",
    )
    server = _make_server(45)
    mock_remote = MagicMock(side_effect=RuntimeError("connection refused"))
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 1
        rag_tool = manager_tools[0]
        mock_remote.assert_not_called()

        output = await rag_tool.execute(
            {"queries": ["nmap port scan"], "top_k": 3},
            runtime=None,
        )

    retrieved = rag_tool.metadata["top_k_tools"]["retrieved_top_k_tools"]
    assert retrieved
    assert retrieved[0].name.endswith("nmap_port_scanner")
    assert "nmap_port_scanner" in output


def test_explicit_local_embeddings_opt_in_is_lazy_at_startup():
    env = _clean_env(PENTESTAGENT_EMBEDDINGS="local")
    server = _make_server(45)
    mock_remote = MagicMock()
    mock_local = MagicMock()

    with (
        patch.dict(os.environ, env, clear=True),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings", mock_remote),
        patch("pentestagent.mcp.mcp_rag_optimizer.get_embeddings_local", mock_local),
    ):
        manager_tools = MCPManager().create_mcp_tools_from_server(server)
        assert len(manager_tools) == 1
        assert manager_tools[0].metadata["is_rag_optimizer"] is True

    mock_remote.assert_not_called()
    mock_local.assert_not_called()
