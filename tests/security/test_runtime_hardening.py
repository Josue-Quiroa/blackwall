"""Security tests for LocalRuntime, DockerRuntime, terminal tool, and runtime defaults."""

import asyncio
import inspect
import logging
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.interface.cli import run_cli
from pentestagent.interface.initializer import build_agent_components
from pentestagent.runtime.docker_runtime import DockerConfig, DockerRuntime
from pentestagent.runtime.runtime import CommandResult, LocalRuntime, Runtime
from pentestagent.tools.terminal import terminal

# ---------------------------------------------------------------------------
# API contract checks
# ---------------------------------------------------------------------------


class TestRuntimeContract:
    def test_runtime_execute_command_has_cwd_param(self):
        sig = inspect.signature(Runtime.execute_command)
        assert "cwd" in sig.parameters
        assert sig.parameters["cwd"].default is None
        assert sig.parameters["timeout"].default == 300

    def test_local_runtime_init_has_keyword_only_allow_unsafe_local(self):
        sig = inspect.signature(LocalRuntime.__init__)
        param = sig.parameters["allow_unsafe_local"]
        assert param.kind is inspect.Parameter.KEYWORD_ONLY
        assert param.default is False

    def test_build_agent_components_defaults_to_docker(self):
        sig = inspect.signature(build_agent_components)
        assert sig.parameters["docker"].default is True
        assert sig.parameters["unsafe_local"].default is False

    def test_run_cli_defaults_to_docker(self):
        sig = inspect.signature(run_cli)
        assert sig.parameters["use_docker"].default is True
        assert sig.parameters["unsafe_local"].default is False


# ---------------------------------------------------------------------------
# LocalRuntime opt-in gate
# ---------------------------------------------------------------------------


class TestLocalRuntimeOptIn:
    @pytest.mark.asyncio
    async def test_execute_command_blocked_without_opt_in(self, monkeypatch):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        shell_spy = AsyncMock(side_effect=AssertionError("create_subprocess_shell must never be called"))
        exec_spy = AsyncMock(side_effect=AssertionError("create_subprocess_exec must not be called"))
        monkeypatch.setattr(asyncio, "create_subprocess_shell", shell_spy)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime()
        result = await runtime.execute_command("echo hi")

        assert result.exit_code == -1
        assert result.success is False
        assert shell_spy.call_count == 0
        assert exec_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_execute_command_allowed_with_env_var(self, monkeypatch, tmp_path, caplog):
        monkeypatch.setenv("PENTESTAGENT_UNSAFE_LOCAL", "1")
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
        exec_spy = AsyncMock(return_value=fake_proc)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        with caplog.at_level(logging.WARNING):
            runtime = LocalRuntime()
            result = await runtime.execute_command("echo ok", cwd=str(tmp_path))

        assert result.exit_code == 0
        assert exec_spy.call_count == 1
        assert exec_spy.call_args.kwargs.get("cwd") == str(tmp_path)
        assert any("unsafe" in rec.message.lower() or "local" in rec.message.lower() for rec in caplog.records)

    @pytest.mark.asyncio
    async def test_unsafe_local_warning_emitted_once(self, monkeypatch, caplog):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
        monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=fake_proc))

        with caplog.at_level(logging.WARNING):
            runtime = LocalRuntime(allow_unsafe_local=True)
            await runtime.execute_command("echo 1")
            await runtime.execute_command("echo 2")

        unsafe_warnings = [
            rec for rec in caplog.records
            if "allow_unsafe_local" in rec.message.lower()
            or "pentestagent_unsafe_local" in rec.message.lower()
            or "unsafe local" in rec.message.lower()
        ]
        assert len(unsafe_warnings) == 1


# ---------------------------------------------------------------------------
# LocalRuntime shell injection prevention
# ---------------------------------------------------------------------------


SHELL_INJECTION_COMMANDS = [
    "echo ok; echo PWNED",
    "echo ok && echo PWNED",
    "echo ok || echo PWNED",
    "echo $(id)",
    "echo `id`",
    "echo a | cat",
    "echo a > out.txt",
    "echo a >> out.txt",
    "echo a < in.txt",
    "echo a << EOF",
    "echo a & echo b",
    "(echo a)",
    "echo a\nid",
    "echo a\rid",
    "echo a\x00b",
]


class TestLocalRuntimeShellInjection:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("payload", SHELL_INJECTION_COMMANDS)
    async def test_injection_payloads_fail_closed(self, payload, monkeypatch, tmp_path):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        shell_spy = AsyncMock(side_effect=AssertionError("create_subprocess_shell MUST NOT be called"))
        exec_spy = AsyncMock(side_effect=AssertionError("create_subprocess_exec MUST NOT be called for injection"))
        monkeypatch.setattr(asyncio, "create_subprocess_shell", shell_spy)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command(payload, cwd=str(tmp_path))

        assert result.exit_code == -1
        assert result.success is False
        assert shell_spy.call_count == 0
        assert exec_spy.call_count == 0
        assert not (tmp_path / "out.txt").exists()

    @pytest.mark.asyncio
    async def test_redirect_payload_creates_no_side_effect_file(self, monkeypatch, tmp_path):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        marker = tmp_path / "pwned.txt"
        runtime = LocalRuntime(allow_unsafe_local=True)

        result = await runtime.execute_command(f"echo PWNED > {marker.as_posix()}")

        assert result.exit_code == -1
        assert not marker.exists()

    @pytest.mark.asyncio
    async def test_legitimate_command_uses_exec_with_argv_and_cwd(self, monkeypatch, tmp_path):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        shell_spy = AsyncMock(side_effect=AssertionError("create_subprocess_shell MUST NOT be called"))
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"hello world\n", b""))
        exec_spy = AsyncMock(return_value=fake_proc)

        monkeypatch.setattr(asyncio, "create_subprocess_shell", shell_spy)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command('echo "hello world"', timeout=10, cwd=str(tmp_path))

        assert result.exit_code == 0
        assert result.stdout == "hello world\n"
        assert shell_spy.call_count == 0
        assert exec_spy.call_count == 1
        assert list(exec_spy.call_args.args) == ["echo", "hello world"]
        assert exec_spy.call_args.kwargs["cwd"] == str(tmp_path)

    @pytest.mark.asyncio
    async def test_legitimate_real_command_with_cwd(self, monkeypatch, tmp_path):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        runtime = LocalRuntime(allow_unsafe_local=True)
        py_exec = Path(sys.executable).as_posix()
        result = await runtime.execute_command(
            f'{py_exec} -c "import os; print(os.getcwd())"',
            timeout=10,
            cwd=str(tmp_path),
        )
        assert result.success is True
        assert Path(result.stdout.strip()).resolve() == tmp_path.resolve()


# ---------------------------------------------------------------------------
# Terminal tool working_dir handling
# ---------------------------------------------------------------------------


class TestTerminalToolHardening:
    @pytest.mark.asyncio
    async def test_working_dir_passed_as_cwd_not_shell_cd(self):
        fake_runtime = MagicMock()
        fake_runtime.execute_command = AsyncMock(
            return_value=CommandResult(exit_code=0, stdout="ok", stderr="")
        )

        malicious_dir = "/tmp; id"
        await terminal({"command": "echo hi", "working_dir": malicious_dir, "timeout": 15}, fake_runtime)

        assert fake_runtime.execute_command.call_count == 1
        call = fake_runtime.execute_command.call_args
        assert call.args[0] == "echo hi"
        assert "cd " not in call.args[0]
        assert call.kwargs["cwd"] == malicious_dir
        assert call.kwargs["timeout"] == 15

    @pytest.mark.asyncio
    async def test_flags_only_heuristic_runs_only_on_command(self):
        fake_runtime = MagicMock()
        tool_info = MagicMock()
        tool_info.name = "nmap"
        fake_runtime.environment = MagicMock(available_tools=[tool_info])
        fake_runtime.execute_command = AsyncMock(
            return_value=CommandResult(exit_code=0, stdout="", stderr="")
        )

        await terminal({"command": "-sV 10.0.0.1", "working_dir": "/tmp && id"}, fake_runtime)

        call = fake_runtime.execute_command.call_args
        assert call.args[0] == "nmap -sV 10.0.0.1"
        assert call.kwargs["cwd"] == "/tmp && id"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_env", ["", "abc", "0", "-5", "99999"])
    async def test_default_timeout_is_90_and_invalid_env_falls_back(
        self, monkeypatch, bad_env
    ):
        if bad_env:
            monkeypatch.setenv("PENTESTAGENT_COMMAND_TIMEOUT", bad_env)
        else:
            monkeypatch.delenv("PENTESTAGENT_COMMAND_TIMEOUT", raising=False)

        fake_runtime = MagicMock()
        fake_runtime.execute_command = AsyncMock(
            return_value=CommandResult(exit_code=0, stdout="ok", stderr="")
        )

        await terminal({"command": "echo hi"}, fake_runtime)
        assert fake_runtime.execute_command.call_args.kwargs["timeout"] == 90

    def test_terminal_schema_documents_argv_only_and_timeout_90(self):
        from pentestagent.tools.registry import get_tool
        from pentestagent.tools.terminal import DEFAULT_TERMINAL_TIMEOUT

        assert DEFAULT_TERMINAL_TIMEOUT == 90
        tool = get_tool("terminal")
        assert tool is not None
        assert tool.description == (
            "Execute a single bounded command directly "
            "(argv-only in LocalRuntime: no shell pipes, chaining, redirections, "
            "sudo, or background daemons)."
        )
        props = tool.schema.properties or {}
        assert props["command"]["description"] == (
            "Single command with arguments (no unquoted pipes '|', "
            "chaining '; && ||', redirections '>', or literal newlines)."
        )
        assert props["timeout"]["description"] == (
            "Timeout in seconds (default: 90, max: 120 in orchestrated workers; "
            "override default via PENTESTAGENT_COMMAND_TIMEOUT)."
        )
        assert props["timeout"]["default"] == 90

    @pytest.mark.asyncio
    async def test_env_timeout_override_and_explicit_arg_precedence(self, monkeypatch):
        monkeypatch.setenv("PENTESTAGENT_COMMAND_TIMEOUT", "45")
        fake_runtime = MagicMock()
        fake_runtime.execute_command = AsyncMock(
            return_value=CommandResult(exit_code=0, stdout="ok", stderr="")
        )

        await terminal({"command": "echo hi"}, fake_runtime)
        assert fake_runtime.execute_command.call_args.kwargs["timeout"] == 45

        await terminal({"command": "echo hi", "timeout": 12}, fake_runtime)
        assert fake_runtime.execute_command.call_args.kwargs["timeout"] == 12

    @pytest.mark.asyncio
    async def test_cancelled_command_terminates_subprocess_and_reraises(
        self, monkeypatch
    ):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        runtime = LocalRuntime(allow_unsafe_local=True)
        py_exec = Path(sys.executable).as_posix()

        task = asyncio.create_task(
            runtime.execute_command(
                f'{py_exec} -c "import time; time.sleep(60)"', timeout=30
            )
        )
        # Wait until the real subprocess has been spawned and tracked
        for _ in range(100):
            if runtime._active_processes:
                break
            await asyncio.sleep(0.05)

        assert len(runtime._active_processes) == 1
        proc = runtime._active_processes[0]
        assert proc.returncode is None

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert runtime._active_processes == []
        assert proc.returncode is not None

    def test_prompts_document_non_interactive_argv_only_and_no_sudo(self):
        repo_root = Path(__file__).resolve().parent.parent.parent
        pa_agent = (
            repo_root / "pentestagent" / "agents" / "prompts" / "pa_agent.jinja"
        ).read_text(encoding="utf-8")
        pa_crew = (
            repo_root / "pentestagent" / "agents" / "prompts" / "pa_crew.jinja"
        ).read_text(encoding="utf-8")

        for text in (pa_agent, pa_crew):
            lower = text.lower()
            assert "sudo" in lower
            assert "non-interactive" in lower
            assert "nmap -sT" in text
            assert "2>&1" in text


# ---------------------------------------------------------------------------
# DockerRuntime & DockerConfig hardening
# ---------------------------------------------------------------------------


class TestDockerRuntimeHardening:
    def test_docker_config_defaults_hardened_and_non_mutable(self):
        cfg1 = DockerConfig()
        cfg2 = DockerConfig()

        assert cfg1.cap_drop == ["ALL"]
        assert cfg1.cap_add == []
        assert cfg1.security_opt == ["no-new-privileges:true"]
        assert cfg1.pids_limit == 256
        assert cfg1.volumes == {}
        assert cfg1.environment == {}

        # Must not share mutable defaults across instances
        cfg1.cap_drop.append("X")
        cfg1.cap_add.append("Y")
        cfg1.security_opt.append("Z")
        cfg1.volumes["a"] = "b"
        cfg1.environment["K"] = "V"
        assert cfg2.cap_drop == ["ALL"]
        assert cfg2.cap_add == []
        assert cfg2.security_opt == ["no-new-privileges:true"]
        assert cfg2.volumes == {}
        assert cfg2.environment == {}

        # No None defaults on list/dict fields
        for attr in ("cap_drop", "cap_add", "security_opt", "volumes", "environment"):
            assert getattr(DockerConfig(), attr) is not None

    @pytest.mark.asyncio
    async def test_docker_start_passes_hardening_options_without_vpn(self, monkeypatch):
        fake_container = MagicMock()
        fake_client = MagicMock()
        fake_client.containers.get.side_effect = Exception("not found")
        fake_client.containers.run.return_value = fake_container

        fake_docker = MagicMock()
        fake_docker.from_env.return_value = fake_client
        monkeypatch.setitem(sys.modules, "docker", fake_docker)
        monkeypatch.setattr(asyncio, "sleep", AsyncMock())

        rt = DockerRuntime()
        await rt.start()

        kwargs = fake_client.containers.run.call_args.kwargs
        assert kwargs["cap_drop"] == ["ALL"]
        assert kwargs["cap_add"] == []
        assert kwargs["security_opt"] == ["no-new-privileges:true"]
        assert kwargs["pids_limit"] == 256

    @pytest.mark.asyncio
    async def test_docker_start_adds_net_admin_only_with_vpn(self, monkeypatch, tmp_path):
        vpn_file = tmp_path / "client.ovpn"
        vpn_file.write_text("client\n")

        fake_container = MagicMock()
        fake_client = MagicMock()
        fake_client.containers.get.side_effect = Exception("not found")
        fake_client.containers.run.return_value = fake_container

        fake_docker = MagicMock()
        fake_docker.from_env.return_value = fake_client
        monkeypatch.setitem(sys.modules, "docker", fake_docker)
        monkeypatch.setattr(asyncio, "sleep", AsyncMock())

        rt = DockerRuntime(vpn_config=vpn_file)
        rt._setup_vpn = AsyncMock()
        await rt.start()

        kwargs = fake_client.containers.run.call_args.kwargs
        assert kwargs["cap_drop"] == ["ALL"]
        assert "NET_ADMIN" in kwargs["cap_add"]
        assert kwargs["security_opt"] == ["no-new-privileges:true"]
        assert kwargs["pids_limit"] == 256

    @pytest.mark.asyncio
    async def test_browser_navigate_uses_safe_argv_not_bash_c(self):
        fake_container = MagicMock()
        recorded_cmds: list[list[str]] = []
        created_path: list[str] = []

        def _fake_exec_run(*args, **kwargs):
            cmd = kwargs.get("cmd") if "cmd" in kwargs else args[0]
            recorded_cmds.append(list(cmd))
            res = MagicMock()
            res.exit_code = 0
            if cmd[0] == "mktemp":
                temp_path = f"/var/tmp/{cmd[2].replace('XXXXXX', 'a1b2c3')}"
                created_path.append(temp_path)
                res.output = (f"{temp_path}\n".encode(), b"")
            elif cmd[0] == "head":
                res.output = (b"<html>ok</html>", b"")
            else:
                res.output = (b"", b"")
            return res

        fake_container.exec_run.side_effect = _fake_exec_run

        rt = DockerRuntime()
        rt.container = fake_container

        evil_url = "http://a' && id #"
        result = await rt.browser_action("navigate", url=evil_url)

        assert "error" not in result
        assert result["content"] == "<html>ok</html>"
        assert len(created_path) == 1
        temp_path = created_path[0]
        assert temp_path != "/tmp/page.html"
        assert all("bash" not in cmd for cmd in recorded_cmds)
        assert ["curl", "-s", "-L", "-o", temp_path, "--", evil_url] in recorded_cmds
        assert ["rm", "-f", "--", temp_path] in recorded_cmds

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, "8080", "8080; id", None])
    async def test_proxy_start_rejects_invalid_port(self, bad_port):
        rt = DockerRuntime()
        rt.container = MagicMock()

        result = await rt.proxy_action("start", port=bad_port)
        assert "error" in result
        rt.container.exec_run.assert_not_called()


# ---------------------------------------------------------------------------
# Initializer & CLI default-to-Docker & fail-closed gate
# ---------------------------------------------------------------------------


class TestInitializerAndCLIDefaults:
    @pytest.mark.asyncio
    async def test_initializer_rejects_local_without_unsafe_local(self, monkeypatch):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        with pytest.raises(RuntimeError, match="unsafe"):
            await build_agent_components(
                target="10.0.0.1",
                scope=["10.0.0.1"],
                model="gpt-4o-mini",
                docker=False,
                no_rag=True,
                no_mcp=True,
            )

    @pytest.mark.asyncio
    async def test_initializer_warns_and_allows_local_with_unsafe_local(self, monkeypatch, caplog):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        progress_messages = []

        fake_runtime = MagicMock()
        fake_runtime.start = AsyncMock()
        fake_local_cls = MagicMock(return_value=fake_runtime)

        import pentestagent.runtime.runtime as runtime_mod
        monkeypatch.setattr(runtime_mod, "LocalRuntime", fake_local_cls)

        import pentestagent.llm as llm_mod
        monkeypatch.setattr(llm_mod, "LLM", MagicMock())

        import pentestagent.agents.pa_agent as agent_mod
        monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock())

        with caplog.at_level(logging.WARNING):
            await build_agent_components(
                target="10.0.0.1",
                scope=["10.0.0.1"],
                model="gpt-4o-mini",
                docker=False,
                unsafe_local=True,
                no_rag=True,
                no_mcp=True,
                on_progress=lambda level, msg: progress_messages.append((level, msg)),
            )

        assert fake_local_cls.call_count == 1
        assert fake_local_cls.call_args.kwargs.get("allow_unsafe_local") is True
        assert any(
            level == "warning" and "unsafe" in msg.lower()
            for level, msg in progress_messages
        ) or any("unsafe" in rec.message.lower() for rec in caplog.records)

    @pytest.mark.asyncio
    async def test_run_cli_rejects_local_without_unsafe_local(self, monkeypatch):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        with pytest.raises(RuntimeError, match="unsafe"):
            await run_cli(
                target="10.0.0.1",
                model="gpt-4o-mini",
                task="test",
                use_docker=False,
            )

    @pytest.mark.asyncio
    async def test_run_cli_defaults_to_docker_runtime(self, monkeypatch):
        fake_runtime = MagicMock()
        fake_runtime.start = AsyncMock()
        fake_runtime.stop = AsyncMock()
        fake_docker_cls = MagicMock(return_value=fake_runtime)

        import pentestagent.runtime.docker_runtime as docker_mod
        monkeypatch.setattr(docker_mod, "DockerRuntime", fake_docker_cls)

        import pentestagent.llm as llm_mod
        monkeypatch.setattr(llm_mod, "LLM", MagicMock())

        async def _empty_loop(_msg):
            if False:
                yield None

        fake_agent = MagicMock()
        fake_agent.agent_loop = _empty_loop
        import pentestagent.agents.pa_agent as agent_mod
        monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

        # Patch Path.exists to skip RAG indexing
        monkeypatch.setattr(Path, "exists", lambda self: False)

        await run_cli(target="10.0.0.1", model="gpt-4o-mini", task="test")

        assert fake_docker_cls.call_count == 1

    @pytest.mark.asyncio
    async def test_run_cli_warns_and_allows_local_with_unsafe_local(self, monkeypatch, caplog):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        fake_runtime = MagicMock()
        fake_runtime.start = AsyncMock()
        fake_runtime.stop = AsyncMock()
        fake_local_cls = MagicMock(return_value=fake_runtime)

        import pentestagent.runtime.runtime as runtime_mod
        monkeypatch.setattr(runtime_mod, "LocalRuntime", fake_local_cls)

        import pentestagent.llm as llm_mod
        monkeypatch.setattr(llm_mod, "LLM", MagicMock())

        async def _empty_loop(_msg):
            if False:
                yield None

        fake_agent = MagicMock()
        fake_agent.agent_loop = _empty_loop
        import pentestagent.agents.pa_agent as agent_mod
        monkeypatch.setattr(agent_mod, "PentestAgentAgent", MagicMock(return_value=fake_agent))

        monkeypatch.setattr(Path, "exists", lambda self: False)

        with caplog.at_level(logging.WARNING):
            await run_cli(
                target="10.0.0.1",
                model="gpt-4o-mini",
                task="test",
                use_docker=False,
                unsafe_local=True,
            )

        assert fake_local_cls.call_count == 1
        assert fake_local_cls.call_args.kwargs.get("allow_unsafe_local") is True
        assert any("unsafe" in rec.message.lower() for rec in caplog.records)


# ---------------------------------------------------------------------------
# Cycle 1: docker-compose hardening & copy_to_container command injection
# ---------------------------------------------------------------------------


class TestDockerComposeHardening:
    def test_kali_compose_services_are_hardened_without_privileged_or_sys_admin(self):
        import yaml

        compose_path = Path(__file__).resolve().parent.parent.parent / "docker-compose.yml"
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        services = data["services"]

        for svc_name in ("pentestagent-kali", "pentestagent-kali-arm64"):
            svc = services[svc_name]
            assert not svc.get("privileged", False), f"{svc_name} must not set privileged: true"
            cap_drop = svc.get("cap_drop") or []
            cap_add = svc.get("cap_add") or []
            security_opt = svc.get("security_opt") or []
            assert "SYS_ADMIN" not in cap_add, f"{svc_name} must not grant SYS_ADMIN"
            assert "ALL" in cap_drop, f"{svc_name} must drop ALL capabilities"
            assert set(cap_add) == {"NET_RAW", "NET_ADMIN"}, (
                f"{svc_name} must only add NET_RAW and NET_ADMIN, got {cap_add}"
            )
            assert "no-new-privileges:true" in security_opt, (
                f"{svc_name} must set no-new-privileges:true"
            )


class TestDockerCopyToContainerInjection:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "container_path",
        [
            "/tmp/a; id/file.txt",
            "/tmp/$(whoami)/file.txt",
            "/tmp/a`id`/file.txt",
        ],
    )
    async def test_copy_to_container_uses_exec_argv_not_shell(
        self, tmp_path: Path, container_path: str
    ):
        from pathlib import PurePosixPath

        local_file = tmp_path / "payload.txt"
        local_file.write_text("hello", encoding="utf-8")

        fake_exec = MagicMock()
        fake_exec.exit_code = 0
        fake_exec.output = (b"", b"")
        fake_container = MagicMock()
        fake_container.exec_run = MagicMock(return_value=fake_exec)
        fake_container.put_archive = MagicMock()

        runtime = DockerRuntime()
        runtime.container = fake_container
        runtime.execute_command = AsyncMock(
            side_effect=AssertionError("execute_command (bash -c) must not be called")
        )

        await runtime.copy_to_container(local_file, container_path)

        expected_dir = PurePosixPath(container_path).parent.as_posix()
        assert runtime.execute_command.call_count == 0
        fake_container.exec_run.assert_called_once()
        exec_cmd = fake_container.exec_run.call_args.kwargs.get("cmd")
        assert exec_cmd == ["mkdir", "-p", "--", expected_dir]
        fake_container.put_archive.assert_called_once()
        assert fake_container.put_archive.call_args.args[0] == expected_dir

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_path", ["", "   ", "/tmp/bad\x00path/file.txt"])
    async def test_copy_to_container_rejects_empty_or_null_path(
        self, tmp_path: Path, bad_path: str
    ):
        local_file = tmp_path / "payload.txt"
        local_file.write_text("hello", encoding="utf-8")

        fake_container = MagicMock()
        fake_container.exec_run = MagicMock()
        fake_container.put_archive = MagicMock()

        runtime = DockerRuntime()
        runtime.container = fake_container

        with pytest.raises(ValueError):
            await runtime.copy_to_container(local_file, bad_path)

        fake_container.exec_run.assert_not_called()
        fake_container.put_archive.assert_not_called()


# ---------------------------------------------------------------------------
# Cycle 2: LocalRuntime browser_action / proxy_action unsafe-local gate
# ---------------------------------------------------------------------------


class TestLocalRuntimeBrowserProxyGate:
    @pytest.mark.asyncio
    async def test_browser_action_blocked_without_opt_in(self, monkeypatch):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        runtime = LocalRuntime()
        ensure_spy = AsyncMock(
            side_effect=AssertionError("_ensure_browser must not be called")
        )
        runtime._ensure_browser = ensure_spy

        result = await runtime.browser_action("navigate", url="http://127.0.0.1")

        assert "error" in result
        err = result["error"].lower()
        assert "allow_unsafe_local" in err or "dockerruntime" in err
        assert ensure_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_proxy_action_blocked_without_opt_in(self, monkeypatch):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        import httpx

        client_spy = MagicMock(
            side_effect=AssertionError("httpx.AsyncClient must not be called")
        )
        monkeypatch.setattr(httpx, "AsyncClient", client_spy)

        runtime = LocalRuntime()
        result = await runtime.proxy_action("get", url="http://127.0.0.1")

        assert "error" in result
        err = result["error"].lower()
        assert "allow_unsafe_local" in err or "dockerruntime" in err
        assert client_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_browser_and_proxy_allowed_with_opt_in_and_warn_once(
        self, monkeypatch, caplog
    ):
        monkeypatch.delenv("PENTESTAGENT_UNSAFE_LOCAL", raising=False)
        import httpx

        fake_page = MagicMock()
        fake_page.url = "http://127.0.0.1/"
        fake_page.goto = AsyncMock()
        fake_page.title = AsyncMock(return_value="ok")

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {}
        fake_resp.text = "ok"

        fake_client = MagicMock()
        fake_client.get = AsyncMock(return_value=fake_resp)
        fake_client.__aenter__ = AsyncMock(return_value=fake_client)
        fake_client.__aexit__ = AsyncMock(return_value=None)
        monkeypatch.setattr(httpx, "AsyncClient", MagicMock(return_value=fake_client))

        runtime = LocalRuntime(allow_unsafe_local=True)
        runtime._ensure_browser = AsyncMock()
        runtime._page = fake_page

        with caplog.at_level(logging.WARNING):
            b_res = await runtime.browser_action("navigate", url="http://127.0.0.1")
            p_res = await runtime.proxy_action("get", url="http://127.0.0.1")

        assert "error" not in b_res
        assert p_res.get("status_code") == 200
        unsafe_warnings = [
            rec
            for rec in caplog.records
            if "allow_unsafe_local" in rec.message.lower()
            or "unsafe local" in rec.message.lower()
        ]
        assert len(unsafe_warnings) == 1
