"""Security tests for MCP server authentication, loopback binding, scope validation, and CLI runtime defaults."""

from __future__ import annotations

import asyncio
import importlib
import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from pentestagent.mcp.server import mcp_tools
from pentestagent.mcp.server import mcp_transport_streamable_http as http_mod
from pentestagent.mcp.server.mcp_core import MCPRouter, ToolRegistry
from pentestagent.runtime.tool_server import ToolServer

main_mod = importlib.import_module("pentestagent.interface.main")

VALID_TOKEN = "a" * 32
VALID_TOKEN_LONG = "b" * 48
WRONG_TOKEN = "c" * 32


def _make_router() -> MCPRouter:
    registry = ToolRegistry()

    @registry.register(
        name="ping",
        description="Return pong",
        schema={"type": "object", "properties": {}},
    )
    async def ping(args: dict) -> str:
        return "pong"

    return MCPRouter(registry)


def _init_payload() -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"},
        },
    }


def _tools_list_payload() -> dict:
    return {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


def _parse(argv: list[str]):
    with patch.object(sys, "argv", ["pentestagent", *argv]):
        return main_mod.parse_arguments()[1]


# ---------------------------------------------------------------------------
# 1. Argument parsing defaults
# ---------------------------------------------------------------------------


class TestMCPArgumentDefaults:
    def test_mcp_server_defaults_to_stdio_and_loopback(self):
        args = _parse(["mcp_server"])
        assert args.type == "stdio"
        assert args.host == "127.0.0.1"

    def test_mcp_server_sse_defaults_to_loopback(self):
        args = _parse(["mcp_server", "--type", "sse"])
        assert args.type == "sse"
        assert args.host == "127.0.0.1"

    def test_unsafe_local_flag_accepted_on_run_tui_and_mcp_server(self):
        assert _parse(["run", "-t", "127.0.0.1", "--unsafe-local", "scan"]).unsafe_local is True
        assert _parse(["tui", "--unsafe-local"]).unsafe_local is True
        assert _parse(["mcp_server", "--unsafe-local"]).unsafe_local is True


# ---------------------------------------------------------------------------
# 2. Loopback-only bind host enforcement
# ---------------------------------------------------------------------------


class TestBindHostValidation:
    @pytest.mark.parametrize("bad_host", ["0.0.0.0", "::", "192.168.1.10", "example.com", ""])
    def test_non_loopback_hosts_rejected_by_validator(self, bad_host: str):
        assert hasattr(http_mod, "validate_http_bind_host"), (
            "validate_http_bind_host helper is missing"
        )
        with pytest.raises(ValueError):
            http_mod.validate_http_bind_host(bad_host)

    @pytest.mark.parametrize("good_host", ["127.0.0.1", " 127.0.0.1 "])
    def test_loopback_host_accepted(self, good_host: str):
        assert hasattr(http_mod, "validate_http_bind_host")
        assert http_mod.validate_http_bind_host(good_host) == "127.0.0.1"

    @pytest.mark.parametrize("bad_host", ["0.0.0.0", "::", "192.168.1.10", "example.com"])
    def test_start_mcp_server_rejects_non_loopback_before_init_or_bind(
        self, bad_host: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        monkeypatch.setenv("PENTESTAGENT_MCP_TOKEN", VALID_TOKEN)
        args = _parse(["mcp_server", "--type", "sse", "--host", bad_host])
        init_mock = AsyncMock()
        run_app_mock = AsyncMock()

        with (
            patch.object(main_mod, "_initialize", init_mock),
            patch.object(main_mod.web, "_run_app", run_app_mock),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.start_mcp_server(args)

        assert exc_info.value.code == 2
        init_mock.assert_not_called()
        run_app_mock.assert_not_called()
        assert bad_host in capsys.readouterr().err or "127.0.0.1" in capsys.readouterr().err

    def test_mcp_server_sse_tui_rejects_non_loopback_before_init(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("PENTESTAGENT_MCP_TOKEN", VALID_TOKEN)
        args = _parse(["mcp_server", "--type", "sse", "--host", "0.0.0.0", "--tui"])
        init_mock = AsyncMock(return_value={})
        fake_tui = MagicMock()
        fake_tui.run_async = AsyncMock()
        fake_runner = MagicMock()
        fake_runner.setup = AsyncMock()
        fake_runner.cleanup = AsyncMock()
        fake_site = MagicMock()
        fake_site.start = AsyncMock()

        with (
            patch.object(main_mod, "_initialize", init_mock),
            patch("pentestagent.interface.tui.PentestAgentTUI", return_value=fake_tui),
            patch.object(main_mod.web, "AppRunner", return_value=fake_runner),
            patch.object(main_mod.web, "TCPSite", return_value=fake_site),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.start_mcp_server(args)

        assert exc_info.value.code == 2
        init_mock.assert_not_called()
        fake_site.start.assert_not_called()


# ---------------------------------------------------------------------------
# 3. Auth token fail-closed validation (min 32 chars, no secret leakage)
# ---------------------------------------------------------------------------


class TestAuthTokenValidation:
    @pytest.mark.parametrize(
        "bad_token",
        [
            None,
            "",
            "   \t\n  ",
            "x" * 16,
            "secret-short-31-chars-123456789",
        ],
    )
    def test_missing_or_short_token_rejected_without_leak(
        self, bad_token: str | None, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.delenv("PENTESTAGENT_MCP_TOKEN", raising=False)
        if bad_token is not None:
            monkeypatch.setenv("PENTESTAGENT_MCP_TOKEN", bad_token)

        assert hasattr(http_mod, "resolve_mcp_auth_token"), (
            "resolve_mcp_auth_token helper is missing"
        )
        with pytest.raises(ValueError) as exc_info:
            http_mod.resolve_mcp_auth_token()

        msg = str(exc_info.value)
        if bad_token and bad_token.strip():
            assert bad_token.strip() not in msg

    def test_create_app_rejects_short_explicit_token_without_leak(self):
        short_secret = "super-secret-short-token-123456"  # 31 chars
        assert len(short_secret) == 31
        router = _make_router()

        with pytest.raises(ValueError) as exc_info:
            http_mod.create_streamable_http_app(router, auth_token=short_secret)

        assert short_secret not in str(exc_info.value)

    @pytest.mark.parametrize(
        "bad_token",
        [None, "", "   ", "t" * 16, "s" * 31],
    )
    def test_start_mcp_server_rejects_invalid_token_before_init_or_bind(
        self,
        bad_token: str | None,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ):
        monkeypatch.delenv("PENTESTAGENT_MCP_TOKEN", raising=False)
        if bad_token is not None:
            monkeypatch.setenv("PENTESTAGENT_MCP_TOKEN", bad_token)

        args = _parse(["mcp_server", "--type", "sse", "--host", "127.0.0.1"])
        init_mock = AsyncMock()
        run_app_mock = AsyncMock()

        with (
            patch.object(main_mod, "_initialize", init_mock),
            patch.object(main_mod.web, "_run_app", run_app_mock),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.start_mcp_server(args)

        assert exc_info.value.code == 2
        init_mock.assert_not_called()
        run_app_mock.assert_not_called()
        err = capsys.readouterr().err
        if bad_token and bad_token.strip():
            assert bad_token.strip() not in err

    def test_mcp_server_sse_tui_rejects_missing_token_before_init(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.delenv("PENTESTAGENT_MCP_TOKEN", raising=False)
        args = _parse(["mcp_server", "--type", "sse", "--host", "127.0.0.1", "--tui"])
        init_mock = AsyncMock(return_value={})
        fake_tui = MagicMock()
        fake_tui.run_async = AsyncMock()
        fake_runner = MagicMock()
        fake_runner.setup = AsyncMock()
        fake_runner.cleanup = AsyncMock()
        fake_site = MagicMock()
        fake_site.start = AsyncMock()

        with (
            patch.object(main_mod, "_initialize", init_mock),
            patch("pentestagent.interface.tui.PentestAgentTUI", return_value=fake_tui),
            patch.object(main_mod.web, "AppRunner", return_value=fake_runner),
            patch.object(main_mod.web, "TCPSite", return_value=fake_site),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.start_mcp_server(args)

        assert exc_info.value.code == 2
        init_mock.assert_not_called()
        fake_site.start.assert_not_called()


# ---------------------------------------------------------------------------
# 4. Streamable HTTP transport: auth, origin, sessions, DELETE termination
# ---------------------------------------------------------------------------


class TestStreamableHTTPTransportSecurity:
    async def test_unauthenticated_requests_return_401_with_www_authenticate(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        async with TestClient(TestServer(app)) as client:
            for method, payload in [
                ("POST", _init_payload()),
                ("POST", _tools_list_payload()),
                ("GET", None),
                ("DELETE", None),
            ]:
                resp = await client.request(method, "/mcp", json=payload)
                assert resp.status == 401, f"Expected 401 for {method} /mcp, got {resp.status}"
                assert resp.headers.get("WWW-Authenticate") == "Bearer"

    @pytest.mark.parametrize(
        "auth_header",
        [
            f"Bearer {WRONG_TOKEN}",
            "Basic dXNlcjpwYXNz",
            f"Token {VALID_TOKEN}",
            "Bearer ",
        ],
    )
    async def test_wrong_token_or_scheme_returns_401(self, auth_header: str):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        async with TestClient(TestServer(app)) as client:
            resp = await client.post(
                "/mcp",
                json=_init_payload(),
                headers={"Authorization": auth_header},
            )
            assert resp.status == 401
            assert resp.headers.get("WWW-Authenticate") == "Bearer"

    async def test_valid_bearer_token_initializes_session(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN_LONG)
        headers = {"Authorization": f"Bearer {VALID_TOKEN_LONG}"}
        async with TestClient(TestServer(app)) as client:
            resp = await client.post("/mcp", json=_init_payload(), headers=headers)
            assert resp.status == 200
            sid = resp.headers.get("Mcp-Session-Id")
            assert sid
            data = await resp.json()
            assert data["result"]["serverInfo"]["name"] == "pentest-mcp"

            # Follow-up tools/list with issued session succeeds
            list_resp = await client.post(
                "/mcp",
                json=_tools_list_payload(),
                headers={**headers, "Mcp-Session-Id": sid},
            )
            assert list_resp.status == 200

    async def test_missing_session_id_returns_400(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        headers = {"Authorization": f"Bearer {VALID_TOKEN}"}
        async with TestClient(TestServer(app)) as client:
            assert (await client.post("/mcp", json=_tools_list_payload(), headers=headers)).status == 400
            assert (await client.get("/mcp", headers=headers)).status == 400
            assert (await client.delete("/mcp", headers=headers)).status == 400

    async def test_forged_session_id_returns_404_and_does_not_create_queue(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        headers = {
            "Authorization": f"Bearer {VALID_TOKEN}",
            "Mcp-Session-Id": "forged-session-id",
        }
        async with TestClient(TestServer(app)) as client:
            post_resp = await client.post("/mcp", json=_tools_list_payload(), headers=headers)
            assert post_resp.status == 404

            get_resp = await client.get("/mcp", headers=headers)
            assert get_resp.status == 404

            del_resp = await client.delete("/mcp", headers=headers)
            assert del_resp.status == 404

        if "sse_queues" in app:
            assert "forged-session-id" not in app["sse_queues"]

    async def test_origin_validation(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        base_headers = {"Authorization": f"Bearer {VALID_TOKEN}"}
        async with TestClient(TestServer(app)) as client:
            evil = await client.post(
                "/mcp",
                json=_init_payload(),
                headers={**base_headers, "Origin": "https://evil.example"},
            )
            assert evil.status == 403

            for allowed_origin in [
                "http://127.0.0.1:8080",
                "http://localhost:3000",
                None,
            ]:
                hdrs = dict(base_headers)
                if allowed_origin is not None:
                    hdrs["Origin"] = allowed_origin
                ok = await client.post("/mcp", json=_init_payload(), headers=hdrs)
                assert ok.status == 200, f"Origin {allowed_origin!r} should be allowed"

    async def test_delete_invalidates_session_and_terminates_waiting_get(self):
        app = http_mod.create_streamable_http_app(_make_router(), auth_token=VALID_TOKEN)
        auth_headers = {"Authorization": f"Bearer {VALID_TOKEN}"}
        async with TestClient(TestServer(app)) as client:
            init_resp = await client.post("/mcp", json=_init_payload(), headers=auth_headers)
            assert init_resp.status == 200
            sid = init_resp.headers["Mcp-Session-Id"]
            sess_headers = {**auth_headers, "Mcp-Session-Id": sid}

            async def _consume_sse():
                async with client.get("/mcp", headers=sess_headers) as sse_resp:
                    assert sse_resp.status == 200
                    body = await sse_resp.read()
                    return body

            get_task = asyncio.create_task(_consume_sse())
            await asyncio.sleep(0.05)

            del_resp = await client.delete("/mcp", headers=sess_headers)
            assert del_resp.status == 200

            # Waiting GET /mcp must exit promptly and cleanly
            await asyncio.wait_for(get_task, timeout=2.0)

            # Subsequent requests with invalidated session ID return 404
            assert (
                await client.post("/mcp", json=_tools_list_payload(), headers=sess_headers)
            ).status == 404
            assert (await client.get("/mcp", headers=sess_headers)).status == 404
            assert (await client.delete("/mcp", headers=sess_headers)).status == 404


# ---------------------------------------------------------------------------
# 5. ToolServer loopback default
# ---------------------------------------------------------------------------


class TestToolServerDefaults:
    def test_tool_server_defaults_to_loopback(self):
        server = ToolServer()
        assert server.host == "127.0.0.1"


# ---------------------------------------------------------------------------
# 6. mcp_tools scope validation
# ---------------------------------------------------------------------------


class TestMCPToolsScopeValidation:
    def _setup_primary_agent(self, monkeypatch: pytest.MonkeyPatch):
        agent = SimpleNamespace(
            target="10.0.0.1",
            scope=["10.0.0.0/24"],
            max_iterations=10,
            get_tools=lambda: [],
        )
        monkeypatch.setattr(mcp_tools, "_primary_agent", agent)
        monkeypatch.setattr(mcp_tools, "_tasks", {})
        return agent

    @pytest.mark.parametrize(
        "bad_scope",
        [
            [],
            "10.0.0.1",
            123,
            [""],
            ["   "],
            [123],
            ["not a valid target!"],
            ["http://evil.example/path"],
            ["bad..host"],
            ["10.0.0.1", "invalid host"],
        ],
    )
    async def test_update_config_rejects_empty_or_malformed_scope(
        self, bad_scope, monkeypatch: pytest.MonkeyPatch
    ):
        agent = self._setup_primary_agent(monkeypatch)
        result = await mcp_tools.update_config({"scope": bad_scope})
        assert result.startswith("[error]")
        assert agent.scope == ["10.0.0.0/24"]

    async def test_update_config_accepts_valid_scope(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        agent = self._setup_primary_agent(monkeypatch)
        result = await mcp_tools.update_config({"scope": ["192.168.1.0/24", "Example.COM"]})
        assert result.startswith("Updated:")
        assert agent.scope == ["192.168.1.0/24", "example.com"]

    @pytest.mark.parametrize(
        "bad_scope",
        [[], "10.0.0.1", [""], ["invalid target!"], [42]],
    )
    async def test_run_task_rejects_empty_or_malformed_scope(
        self, bad_scope, monkeypatch: pytest.MonkeyPatch
    ):
        self._setup_primary_agent(monkeypatch)
        make_agent_mock = AsyncMock()
        monkeypatch.setattr(mcp_tools, "_make_agent", make_agent_mock)

        result = await mcp_tools.run_task({"task": "scan", "scope": bad_scope})
        assert result.startswith("[error]")
        make_agent_mock.assert_not_called()

    @pytest.mark.parametrize(
        "bad_scope",
        [[], "10.0.0.1", [""], ["invalid target!"], [42]],
    )
    async def test_run_task_async_rejects_empty_or_malformed_scope(
        self, bad_scope, monkeypatch: pytest.MonkeyPatch
    ):
        self._setup_primary_agent(monkeypatch)
        make_agent_mock = AsyncMock()
        monkeypatch.setattr(mcp_tools, "_make_agent", make_agent_mock)

        result = await mcp_tools.run_task_async({"task": "scan", "scope": bad_scope})
        assert result.startswith("[error]")
        make_agent_mock.assert_not_called()


# ---------------------------------------------------------------------------
# 7. CLI runtime mode defaults and mcp_server non-fallthrough
# ---------------------------------------------------------------------------


class TestCLIRuntimeModeDefaults:
    def test_run_defaults_to_docker(self):
        run_cli_mock = AsyncMock()
        with (
            patch.object(sys, "argv", ["pentestagent", "run", "-t", "127.0.0.1", "-m", "gpt-5", "scan"]),
            patch.object(main_mod, "run_cli", run_cli_mock),
        ):
            main_mod.main()

        run_cli_mock.assert_awaited_once()
        kwargs = run_cli_mock.call_args.kwargs
        assert kwargs["use_docker"] is True
        assert kwargs.get("unsafe_local", False) is False

    def test_run_rejects_docker_and_unsafe_local_together(
        self, capsys: pytest.CaptureFixture[str]
    ):
        run_cli_mock = AsyncMock()
        with (
            patch.object(
                sys,
                "argv",
                ["pentestagent", "run", "-t", "127.0.0.1", "-m", "gpt-5", "--docker", "--unsafe-local", "scan"],
            ),
            patch.object(main_mod, "run_cli", run_cli_mock),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.main()

        assert exc_info.value.code == 2
        run_cli_mock.assert_not_called()
        assert "unsafe-local" in capsys.readouterr().err.lower()

    def test_run_unsafe_local_warns_and_passes_flag(
        self, capsys: pytest.CaptureFixture[str]
    ):
        run_cli_mock = AsyncMock()
        with (
            patch.object(
                sys,
                "argv",
                ["pentestagent", "run", "-t", "127.0.0.1", "-m", "gpt-5", "--unsafe-local", "scan"],
            ),
            patch.object(main_mod, "run_cli", run_cli_mock),
        ):
            main_mod.main()

        kwargs = run_cli_mock.call_args.kwargs
        assert kwargs["use_docker"] is False
        assert kwargs["unsafe_local"] is True
        assert "warning" in capsys.readouterr().err.lower()

    def test_tui_defaults_to_docker(self):
        run_tui_mock = MagicMock()
        with (
            patch.object(sys, "argv", ["pentestagent", "tui", "-m", "gpt-5"]),
            patch.object(main_mod, "run_tui", run_tui_mock),
        ):
            main_mod.main()

        run_tui_mock.assert_called_once()
        assert run_tui_mock.call_args.kwargs["use_docker"] is True

    def test_tui_rejects_docker_and_unsafe_local_together(self):
        run_tui_mock = MagicMock()
        with (
            patch.object(
                sys,
                "argv",
                ["pentestagent", "tui", "-m", "gpt-5", "--docker", "--unsafe-local"],
            ),
            patch.object(main_mod, "run_tui", run_tui_mock),
        ):
            with pytest.raises(SystemExit) as exc_info:
                main_mod.main()

        assert exc_info.value.code == 2
        run_tui_mock.assert_not_called()

    def test_tui_unsafe_local_sets_env_warns_and_disables_docker(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        run_tui_mock = MagicMock()
        with (
            patch.object(
                sys,
                "argv",
                ["pentestagent", "tui", "-m", "gpt-5", "--unsafe-local"],
            ),
            patch.object(main_mod, "run_tui", run_tui_mock),
        ):
            main_mod.main()

        assert os.environ.get("PENTESTAGENT_UNSAFE_LOCAL") == "1"
        assert run_tui_mock.call_args.kwargs["use_docker"] is False
        assert "warning" in capsys.readouterr().err.lower()

    def test_default_command_defaults_to_docker(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(main_mod, "DEFAULT_MODEL", "gpt-5")
        run_tui_mock = MagicMock()
        with (
            patch.object(sys, "argv", ["pentestagent"]),
            patch.object(main_mod, "run_tui", run_tui_mock),
        ):
            main_mod.main()

        run_tui_mock.assert_called_once()
        assert run_tui_mock.call_args.kwargs["use_docker"] is True

    def test_mcp_server_returns_cleanly_without_fallthrough(self):
        import inspect

        start_mock = MagicMock()
        run_tui_mock = MagicMock()
        with (
            patch.object(sys, "argv", ["pentestagent", "mcp_server"]),
            patch.object(main_mod, "start_mcp_server", start_mock),
            patch.object(main_mod, "run_tui", run_tui_mock),
        ):
            main_mod.main()

        start_mock.assert_called_once()
        run_tui_mock.assert_not_called()

        src = inspect.getsource(main_mod.main)
        idx = src.index("start_mcp_server(args)")
        after = src[idx:].splitlines()[1].strip()
        assert after == "return", f"Expected immediate return after start_mcp_server(args), got: {after!r}"

    async def test_initialize_propagates_unsafe_local_and_runtime_kwargs(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        fake_runtime = SimpleNamespace()
        fake_components = {
            "agent": SimpleNamespace(),
            "runtime": fake_runtime,
            "model": "gpt-5",
            "rag_engine": None,
            "all_tools": [],
            "mcp_server_count": 0,
            "rag_doc_count": 0,
        }
        build_mock = AsyncMock(return_value=fake_components)
        bootstrap_mock = MagicMock()

        from pentestagent.interface import initializer
        from pentestagent.mcp import server as mcp_server_pkg

        monkeypatch.setattr(initializer, "build_agent_components", build_mock)
        monkeypatch.setattr(mcp_server_pkg, "bootstrap", bootstrap_mock)

        args = _parse(["mcp_server", "--unsafe-local"])
        await main_mod._initialize(args)

        assert build_mock.call_args.kwargs["docker"] is False
        assert build_mock.call_args.kwargs["unsafe_local"] is True
        assert bootstrap_mock.call_args.kwargs["runtime_kwargs"] == {
            "allow_unsafe_local": True
        }

    async def test_initialize_defaults_to_docker_without_allow_unsafe_local(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        fake_runtime = SimpleNamespace()
        fake_components = {
            "agent": SimpleNamespace(),
            "runtime": fake_runtime,
            "model": "gpt-5",
            "rag_engine": None,
            "all_tools": [],
            "mcp_server_count": 0,
            "rag_doc_count": 0,
        }
        build_mock = AsyncMock(return_value=fake_components)
        bootstrap_mock = MagicMock()

        from pentestagent.interface import initializer
        from pentestagent.mcp import server as mcp_server_pkg

        monkeypatch.setattr(initializer, "build_agent_components", build_mock)
        monkeypatch.setattr(mcp_server_pkg, "bootstrap", bootstrap_mock)

        args = _parse(["mcp_server"])
        await main_mod._initialize(args)

        assert build_mock.call_args.kwargs["docker"] is True
        assert build_mock.call_args.kwargs["unsafe_local"] is False
        assert bootstrap_mock.call_args.kwargs["runtime_kwargs"] == {}
