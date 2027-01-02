"""Security tests for text secret redaction and protected LocalRuntime control paths."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentestagent.runtime.runtime import LocalRuntime
from pentestagent.store import redact_secrets_in_text


class TestRedactSecretsInText:
    def test_redacts_env_keys_tokens_jwt_pem_and_ntlm(self):
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAtokenbody\n"
            "-----END RSA PRIVATE KEY-----"
        )
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_456-789"
        ntlm = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        sample = (
            "OPENAI_API_KEY=sk-nano-1477c5d4-dc16-495d-9f19-1ceabe053268\n"
            "ANTHROPIC_API_KEY=sk-ant-api03-secretvalue123456\n"
            "token=sk-proj-abcdef1234567890\n"
            f"jwt={jwt}\n"
            f"hash={ntlm}\n"
            f"{pem}\n"
        )
        out = redact_secrets_in_text(sample)

        assert "sk-nano-1477c5d4" not in out
        assert "sk-ant-api03-secretvalue123456" not in out
        assert "sk-proj-abcdef1234567890" not in out
        assert jwt not in out
        assert ntlm not in out
        assert "MIIEowIBAAKCAQEAtokenbody" not in out
        assert "OPENAI_API_KEY=[REDACTED]" in out
        assert "ANTHROPIC_API_KEY=[REDACTED]" in out
        assert "[REDACTED:jwt]" in out
        assert "[REDACTED:ntlm]" in out
        assert "[REDACTED:private_key]" in out

    def test_preserves_normal_nmap_and_http_output(self):
        nmap = (
            "Nmap scan report for dc-ac.academy.ninja.lan (192.168.128.134)\n"
            "88/tcp open kerberos-sec Microsoft Windows Kerberos\n"
            "389/tcp open ldap Active Directory LDAP\n"
            "HTTP/1.1 200 OK\n"
        )
        assert redact_secrets_in_text(nmap) == nmap


class TestLocalRuntimeProtectedPathsAndRedaction:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cmd",
        [
            "cat .env",
            "cat ./.env",
            "head -n 20 .env.local",
            "cat workspaces/.active",
            "cat workspaces/nha-lab/meta.yaml",
            'python3 -c "open(\'workspaces/nha-lab/meta.yaml\').read()"',
        ],
    )
    async def test_blocks_protected_secret_and_control_files(
        self, cmd: str, monkeypatch: pytest.MonkeyPatch
    ):
        exec_spy = AsyncMock(
            side_effect=AssertionError("subprocess must not run for protected files")
        )
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command(cmd)

        assert result.exit_code == -1
        assert result.success is False
        assert "protected Blackwall control" in result.stderr
        assert exec_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_blocks_active_budget_ledger_path(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("PENTESTAGENT_BUDGET_LEDGER", "/tmp/session_budget.json")
        exec_spy = AsyncMock(
            side_effect=AssertionError("subprocess must not read active ledger")
        )
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command("cat /tmp/session_budget.json")

        assert result.exit_code == -1
        assert result.success is False
        assert exec_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_allows_env_example_and_normal_commands_and_redacts_output(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(
            return_value=(
                b"OPENAI_API_KEY=sk-nano-1234567890abcdef\n",
                b"warn: sk-proj-9876543210fedcba\n",
            )
        )
        exec_spy = AsyncMock(return_value=fake_proc)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command("cat .env.example")

        assert result.exit_code == 0
        assert exec_spy.call_count == 1
        assert "sk-nano-1234567890abcdef" not in result.stdout
        assert "OPENAI_API_KEY=[REDACTED]" in result.stdout
        assert "sk-proj-9876543210fedcba" not in result.stderr
        assert "[REDACTED]" in result.stderr


class TestLocalRuntimeDisallowedCommands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cmd",
        [
            "sudo nmap -Pn -sU -p 53 192.168.128.133",
            "sudo -n true",
            "su root",
            "pkexec id",
            "apt-get install -y libxml-writer-perl",
            "sudo apt-get install -y libxml-writer-perl",
            "env PERL_MM_USE_DEFAULT=1 cpan -T XML::Writer",
            "timeout 10 sudo nmap -sU -p 53 192.168.128.133",
            "pip install requests",
            "python3 -m pip install requests",
            'bash -c "sudo nmap -sU 127.0.0.1"',
            'sh -c "su root"',
            'zsh -c "pkexec id"',
            'powershell -Command "sudo id"',
            'bash -c "apt-get install -y nmap"',
            'sh -c "pip install requests"',
            "setsid sleep 60",
            "nohup sleep 60",
            "env FOO=1 nohup sleep 60",
            "disown",
            "screen -dmS s1 sleep 60",
            "tmux new -d sleep 60",
            "bash -lc 'setsid nohup python3 -m http.server 8000 >/dev/null 2>&1 &'",
            'bash -c "sleep 60 &"',
            'sh -c "nc -lvnp 4444 >/tmp/out 2>&1 &"',
            'bash -c "sleep 60; disown"',
        ],
    )
    async def test_blocks_privilege_escalation_and_package_installers(
        self, cmd: str, monkeypatch: pytest.MonkeyPatch
    ):
        exec_spy = AsyncMock(
            side_effect=AssertionError("subprocess must not run for blocked binaries")
        )
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command(cmd)

        assert result.exit_code == -1
        assert result.success is False
        assert "Command rejected:" in result.stderr
        assert exec_spy.call_count == 0

    @pytest.mark.asyncio
    async def test_rejects_literal_newlines_with_actionable_single_line_message(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        exec_spy = AsyncMock(
            side_effect=AssertionError("subprocess must not run for multiline command")
        )
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command('python3 -c "import os\nprint(1)"')

        assert result.exit_code == -1
        assert result.success is False
        assert "single-line" in result.stderr.lower()
        assert "';'" in result.stderr
        assert exec_spy.call_count == 0

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cmd",
        [
            "env PERL5LIB=/tmp/perl5 nikto -h http://127.0.0.1",
            "timeout 15 openssl s_client -connect 127.0.0.1:636 -brief",
            'python3 -c "print(123)"',
            'bash -c "echo hello"',
            'bash -c "echo a && echo b"',
            'bash -c "echo ok 2>&1"',
            'bash -c "curl \'http://127.0.0.1/?a=1&b=2\'"',
        ],
    )
    async def test_allows_wrapped_non_mutating_commands(
        self, cmd: str, monkeypatch: pytest.MonkeyPatch
    ):
        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
        exec_spy = AsyncMock(return_value=fake_proc)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command(cmd)

        assert result.exit_code == 0
        assert exec_spy.call_count == 1

    @pytest.mark.asyncio
    async def test_injects_non_interactive_env_vars(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import os

        monkeypatch.delenv("DEBIAN_FRONTEND", raising=False)
        monkeypatch.delenv("GIT_TERMINAL_PROMPT", raising=False)
        monkeypatch.delenv("PIP_NO_INPUT", raising=False)

        fake_proc = MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
        exec_spy = AsyncMock(return_value=fake_proc)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_spy)

        runtime = LocalRuntime(allow_unsafe_local=True)
        result = await runtime.execute_command("echo ok")

        assert result.exit_code == 0
        passed_env = exec_spy.call_args.kwargs["env"]
        assert passed_env["DEBIAN_FRONTEND"] == "noninteractive"
        assert passed_env["GIT_TERMINAL_PROMPT"] == "0"
        assert passed_env["PIP_NO_INPUT"] == "1"
        if os.name != "nt":
            assert passed_env["SUDO_ASKPASS"] == "/bin/false"
            assert passed_env["SSH_ASKPASS"] == "/bin/false"
            assert passed_env["SSH_ASKPASS_REQUIRE"] == "force"


class TestPythonInlineScopePrecision:
    def test_allows_python_attribute_s_info_when_target_in_scope(self):
        from pentestagent.workspaces.validation import enforce_scope

        decision = enforce_scope(
            "terminal",
            {
                "command": (
                    'python3 -c "import ldap3; '
                    "s=ldap3.Server('192.168.128.134'); print(s.info)\""
                )
            },
            explicit_scope=["192.168.128.134"],
        )
        assert decision.allowed is True
        assert "192.168.128.134" in decision.candidates
        assert "s.info" not in decision.candidates

    @pytest.mark.parametrize(
        "cmd",
        [
            "python3 -c \"import urllib.request; urllib.request.urlopen('http://evil.info/a')\"",
            "python3 -c \"import socket; socket.create_connection(('10.0.0.5', 80))\"",
            'python3 -c "def ( evil.info"',
            "python3 -c \"x=1; u=f'http://evil.com/{x}'\"",
        ],
    )
    def test_blocks_out_of_scope_and_unparseable_python_inline(self, cmd: str):
        from pentestagent.workspaces.validation import ScopeError, enforce_scope

        with pytest.raises(ScopeError):
            enforce_scope(
                "terminal",
                {"command": cmd},
                explicit_scope=["192.168.128.134"],
            )
