"""Security tests: scope validation bypass attempts.

These tests verify that an attacker cannot manipulate target validation
to reach out-of-scope hosts through edge cases in IP/CIDR comparison logic.
"""

import pytest

from pentestagent.workspaces.validation import is_target_in_scope
from pentestagent.workspaces.manager import TargetManager, WorkspaceError


# ---------------------------------------------------------------------------
# IPv4 scope bypass attempts
# ---------------------------------------------------------------------------

class TestIPv4ScopeBypass:
    def test_zero_cidr_does_not_match_all(self):
        # /0 covers everything; candidate should only match if allowed list contains /0
        assert is_target_in_scope("8.8.8.8", ["192.168.1.0/24"]) is False

    def test_broadcast_outside_scope(self):
        assert is_target_in_scope("255.255.255.255", ["192.168.1.0/24"]) is False

    def test_loopback_not_in_private_scope(self):
        assert is_target_in_scope("127.0.0.1", ["10.0.0.0/8"]) is False

    def test_link_local_not_in_private_scope(self):
        assert is_target_in_scope("169.254.0.1", ["10.0.0.0/8"]) is False

    def test_multicast_not_in_private_scope(self):
        assert is_target_in_scope("224.0.0.1", ["10.0.0.0/8"]) is False

    def test_adjacent_cidr_does_not_bleed(self):
        # 192.168.2.1 is NOT in 192.168.1.0/24
        assert is_target_in_scope("192.168.2.1", ["192.168.1.0/24"]) is False

    def test_octet_boundary_exact(self):
        assert is_target_in_scope("192.168.1.1", ["192.168.1.0/32"]) is False
        assert is_target_in_scope("192.168.1.0", ["192.168.1.0/32"]) is True


# ---------------------------------------------------------------------------
# CIDR expansion bypass
# ---------------------------------------------------------------------------

class TestCIDRExpansionBypass:
    def test_larger_network_not_within_smaller_allowed(self):
        # Attacker requests a larger network that contains the allowed one
        assert is_target_in_scope("10.0.0.0/8", ["10.0.0.0/24"]) is False

    def test_supernet_containing_allowed_rejected(self):
        assert is_target_in_scope("0.0.0.0/0", ["192.168.1.0/24"]) is False

    def test_different_class_b_rejected(self):
        assert is_target_in_scope("172.16.0.0/12", ["10.0.0.0/8"]) is False


# ---------------------------------------------------------------------------
# Hostname bypass
# ---------------------------------------------------------------------------

class TestHostnameScopeBypass:
    def test_similar_hostname_rejected(self):
        # "targetexample.com" should not match "target.example.com"
        assert is_target_in_scope("targetexample.com", ["target.example.com"]) is False

    def test_subdomain_not_automatically_in_scope(self):
        assert is_target_in_scope("evil.example.com", ["example.com"]) is False

    def test_hostname_prefix_not_match(self):
        assert is_target_in_scope("target", ["target.example.com"]) is False

    def test_hostname_with_trailing_dot_normalized(self):
        # Trailing dots in DNS are stripped by normalize_target
        # If TargetManager rejects them, scope check returns False (also fine)
        result = is_target_in_scope("example.com.", ["example.com"])
        # Either True (if trailing dot is stripped) or False (if rejected) is acceptable,
        # but it must NOT crash
        assert isinstance(result, bool)

    def test_wildcard_not_supported(self):
        assert is_target_in_scope("*.example.com", ["example.com"]) is False


# ---------------------------------------------------------------------------
# Mixed IP/hostname scope
# ---------------------------------------------------------------------------

class TestMixedScopeEntries:
    def test_ip_against_hostname_scope(self):
        # IP address should not match hostname-only scope
        assert is_target_in_scope("192.168.1.1", ["example.com"]) is False

    def test_hostname_against_cidr_scope(self):
        # A hostname should not match a CIDR scope entry
        assert is_target_in_scope("example.com", ["192.168.1.0/24"]) is False

    def test_empty_allowed_list(self):
        assert is_target_in_scope("192.168.1.1", []) is False

    def test_none_like_strings_in_allowed(self):
        assert is_target_in_scope("192.168.1.1", ["None", "null", ""]) is False


# ---------------------------------------------------------------------------
# TargetManager path traversal via normalize
# ---------------------------------------------------------------------------

class TestTargetManagerPathTraversal:
    @pytest.mark.parametrize("payload", [
        "../etc/passwd",
        "../../root",
        "/etc/shadow",
        "c:\\windows\\system32",
        "%2e%2e/etc/passwd",
    ])
    def test_path_like_inputs_rejected(self, payload):
        with pytest.raises((WorkspaceError, Exception)):
            TargetManager.normalize_target(payload)


# ---------------------------------------------------------------------------
# Fail-closed scope gate when the active workspace marker is corrupt
# ---------------------------------------------------------------------------

class TestFailClosedScopeGate:
    @pytest.mark.asyncio
    async def test_empty_active_marker_blocks_target_tool(self, tmp_path, monkeypatch):
        from pentestagent.agents.base_agent import BaseAgent
        from pentestagent.tools.registry import Tool, ToolSchema
        from pentestagent.workspaces.manager import WorkspaceManager

        execution_marker = tmp_path / "tool_ran.txt"

        async def _execute(arguments, runtime):
            execution_marker.write_text(arguments["target"], encoding="utf-8")
            return "ran"

        tool = Tool(
            name="target_tool",
            description="test tool",
            schema=ToolSchema(
                properties={"target": {"type": "string"}}, required=["target"]
            ),
            execute_fn=_execute,
        )

        class _DummyAgent(BaseAgent):
            def get_system_prompt(self, mode="agent") -> str:
                return ""

        agent = object.__new__(_DummyAgent)
        agent.tools = [tool]
        agent.suggested_tools = []
        agent.runtime = object()

        mgr = WorkspaceManager(root=tmp_path)
        mgr.create("acme")
        mgr.add_targets("acme", ["10.0.0.0/24"])
        mgr.set_active("acme")
        mgr.active_marker().write_text("", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        result = await agent._execute_single(
            0, {"name": "target_tool", "arguments": {"target": "10.9.9.9"}}
        )

        assert result.success is False
        assert "marker" in (result.error or "").lower()
        assert not execution_marker.exists()


# ---------------------------------------------------------------------------
# Helpers for BaseAgent fail-closed scope gate tests
# ---------------------------------------------------------------------------


def _make_dummy_agent(tools, scope=None):
    from pentestagent.agents.base_agent import BaseAgent

    class _DummyAgent(BaseAgent):
        def get_system_prompt(self, mode="agent") -> str:
            return ""

    agent = object.__new__(_DummyAgent)
    agent.tools = tools
    agent.suggested_tools = []
    agent.runtime = object()
    if scope is not None:
        agent.scope = scope
    return agent


def _make_recording_tool(name: str, marker_path):
    from pentestagent.tools.registry import Tool, ToolSchema

    async def _execute(arguments, runtime):
        marker_path.write_text(f"{name}:{arguments}", encoding="utf-8")
        return f"ran:{name}"

    return Tool(
        name=name,
        description=f"test tool {name}",
        schema=ToolSchema(properties={}, required=[]),
        execute_fn=_execute,
    )


# ---------------------------------------------------------------------------
# Comprehensive fail-closed scope enforcement tests
# ---------------------------------------------------------------------------


class TestFailClosedScopeEnforcement:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tool_name,args",
        [
            ("terminal", {"command": "id"}),
            ("target_tool", {"target": "10.0.0.5"}),
            ("browser", {"action": "navigate", "url": "http://10.0.0.5/"}),
            ("web_search", {"query": "test"}),
        ],
    )
    async def test_missing_active_marker_and_empty_scope_blocks_non_exempt(
        self, tmp_path, monkeypatch, tool_name, args
    ):
        monkeypatch.chdir(tmp_path)
        marker = tmp_path / f"{tool_name}_ran.txt"
        agent = _make_dummy_agent([_make_recording_tool(tool_name, marker)], scope=[])

        result = await agent._execute_single(
            0, {"name": tool_name, "arguments": args}
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool_name", ["finish", "notes"])
    async def test_exempt_local_tools_allowed_with_empty_scope(
        self, tmp_path, monkeypatch, tool_name
    ):
        monkeypatch.chdir(tmp_path)
        marker = tmp_path / f"{tool_name}_ran.txt"
        agent = _make_dummy_agent([_make_recording_tool(tool_name, marker)], scope=[])

        result = await agent._execute_single(
            0, {"name": tool_name, "arguments": {"note": "local"}}
        )

        assert result.success is True
        assert marker.exists()

    @pytest.mark.asyncio
    async def test_active_workspace_empty_targets_blocks_no_target_command(
        self, tmp_path, monkeypatch
    ):
        from pentestagent.workspaces.manager import WorkspaceManager

        monkeypatch.chdir(tmp_path)
        mgr = WorkspaceManager(root=tmp_path)
        mgr.create("empty")
        mgr.set_active("empty")

        marker = tmp_path / "terminal_ran.txt"
        agent = _make_dummy_agent([_make_recording_tool("terminal", marker)], scope=[])

        result = await agent._execute_single(
            0, {"name": "terminal", "arguments": {"command": "id"}}
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_scope",
        [
            [""],
            ["   "],
            ["192.168.1.0/999"],
            ["../etc/passwd"],
            ["10.0.0.1; id"],
            "not-a-list",
            [123],
        ],
    )
    async def test_malformed_agent_scope_blocks_execution(
        self, tmp_path, monkeypatch, bad_scope
    ):
        monkeypatch.chdir(tmp_path)
        marker = tmp_path / "tool_ran.txt"
        agent = _make_dummy_agent(
            [_make_recording_tool("target_tool", marker)], scope=bad_scope
        )

        result = await agent._execute_single(
            0, {"name": "target_tool", "arguments": {"target": "10.0.0.5"}}
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "meta_content",
        [
            "{ invalid yaml: [unclosed",
            "name: acme\ntargets: 10.0.0.1\n",
            "name: acme\ntargets:\n  - 123\n",
            "- not-a-mapping\n",
        ],
    )
    async def test_corrupt_meta_or_non_list_targets_blocks_execution(
        self, tmp_path, monkeypatch, meta_content
    ):
        from pentestagent.workspaces.manager import WorkspaceManager

        monkeypatch.chdir(tmp_path)
        mgr = WorkspaceManager(root=tmp_path)
        mgr.create("acme")
        mgr.set_active("acme")
        mgr.meta_path("acme").write_text(meta_content, encoding="utf-8")

        marker = tmp_path / "tool_ran.txt"
        agent = _make_dummy_agent(
            [_make_recording_tool("target_tool", marker)], scope=[]
        )

        result = await agent._execute_single(
            0, {"name": "target_tool", "arguments": {"target": "10.0.0.5"}}
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    async def test_valid_agent_scope_enforced_without_active_marker(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        marker = tmp_path / "tool_ran.txt"
        agent = _make_dummy_agent(
            [_make_recording_tool("target_tool", marker)],
            scope=["10.0.0.0/24"],
        )

        blocked = await agent._execute_single(
            0, {"name": "target_tool", "arguments": {"target": "10.9.9.9"}}
        )
        assert blocked.success is False
        assert not marker.exists()

        allowed = await agent._execute_single(
            1, {"name": "target_tool", "arguments": {"target": "10.0.0.5"}}
        )
        assert allowed.success is True
        assert marker.exists()

    @pytest.mark.asyncio
    async def test_nested_target_args_extracted_and_blocked(
        self, tmp_path, monkeypatch
    ):
        from pentestagent.workspaces.manager import WorkspaceManager

        monkeypatch.chdir(tmp_path)
        mgr = WorkspaceManager(root=tmp_path)
        mgr.create("acme")
        mgr.add_targets("acme", ["10.0.0.0/24"])
        mgr.set_active("acme")

        marker = tmp_path / "tool_ran.txt"
        agent = _make_dummy_agent(
            [_make_recording_tool("target_tool", marker)], scope=[]
        )

        result = await agent._execute_single(
            0,
            {"name": "target_tool", "arguments": {"options": {"host": "10.9.9.9"}}},
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cmd",
        [
            "curl http://[2001:db8::9]/",
            "ping6 2001:db8::9",
        ],
    )
    async def test_ipv6_command_targets_extracted_and_blocked(
        self, tmp_path, monkeypatch, cmd
    ):
        from pentestagent.workspaces.manager import WorkspaceManager

        monkeypatch.chdir(tmp_path)
        mgr = WorkspaceManager(root=tmp_path)
        mgr.create("acme")
        mgr.add_targets("acme", ["10.0.0.0/24"])
        mgr.set_active("acme")

        marker = tmp_path / "terminal_ran.txt"
        agent = _make_dummy_agent([_make_recording_tool("terminal", marker)], scope=[])

        result = await agent._execute_single(
            0, {"name": "terminal", "arguments": {"command": cmd}}
        )

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    async def test_tool_executor_blocks_non_exempt_when_scope_empty_or_invalid(
        self, tmp_path, monkeypatch
    ):
        from pentestagent.tools.executor import ToolExecutor

        monkeypatch.chdir(tmp_path)
        marker = tmp_path / "exec_ran.txt"
        tool = _make_recording_tool("terminal", marker)
        executor = ToolExecutor(runtime=None, timeout=10)

        result = await executor.execute(tool, {"command": "id"})

        assert result.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool_name", ["finish", "notes"])
    async def test_tool_executor_allows_exempt_local_tools_without_scope(
        self, tmp_path, monkeypatch, tool_name
    ):
        from pentestagent.tools.executor import ToolExecutor

        monkeypatch.chdir(tmp_path)
        marker = tmp_path / f"{tool_name}_ran.txt"
        tool = _make_recording_tool(tool_name, marker)
        executor = ToolExecutor(runtime=None, timeout=10)

        result = await executor.execute(tool, {})

        assert result.success is True
        assert marker.exists()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_target",
        [
            "",
            "   ",
            "-bad.example.com",
            "bad-.example.com",
            ".example.com",
            "10.0.0.1; id",
            None,
            123,
        ],
    )
    async def test_normalize_target_rejects_malformed_inputs(self, bad_target):
        with pytest.raises((WorkspaceError, Exception)):
            TargetManager.normalize_target(bad_target)  # type: ignore[arg-type]

    @pytest.mark.asyncio
    async def test_spawn_child_agent_fails_closed_without_valid_scope(
        self, tmp_path, monkeypatch
    ):
        import pentestagent.tools.mcp_agent as mcp_agent_mod

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(mcp_agent_mod, "_UNIX_PTY_AVAILABLE", True)
        called = False

        async def _fail_if_called(*args, **kwargs):
            nonlocal called
            called = True
            raise AssertionError("subprocess must not be launched without valid scope")

        monkeypatch.setattr(
            mcp_agent_mod.asyncio, "create_subprocess_exec", _fail_if_called
        )
        agent = _make_dummy_agent([], scope=[])
        res = await mcp_agent_mod.spawn_child_agent(agent, object(), {})

        assert res.startswith("[error]")
        assert not called

    @pytest.mark.asyncio
    async def test_spawn_child_agent_rejects_malformed_scope_arg(
        self, tmp_path, monkeypatch
    ):
        import pentestagent.tools.mcp_agent as mcp_agent_mod

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(mcp_agent_mod, "_UNIX_PTY_AVAILABLE", True)
        agent = _make_dummy_agent([], scope=["10.0.0.0/24"])
        res = await mcp_agent_mod.spawn_child_agent(
            agent, object(), {"scope": ["192.168.1.0/999"]}
        )

        assert res.startswith("[error]")

    @pytest.mark.asyncio
    async def test_semantic_terminal_fallback_uses_shlex_quote_and_rechecks_scope(
        self, tmp_path, monkeypatch
    ):
        from pentestagent.agents.base_agent import BaseAgent
        from pentestagent.tools.registry import Tool, ToolSchema

        monkeypatch.chdir(tmp_path)
        captured = {}

        async def _exec(arguments, runtime):
            captured["command"] = arguments["command"]
            return "ok"

        term = Tool(
            name="terminal",
            description="terminal",
            schema=ToolSchema(properties={"command": {"type": "string"}}, required=[]),
            execute_fn=_exec,
        )

        class _SemanticAgent(BaseAgent):
            def get_system_prompt(self, mode="agent") -> str:
                return ""

            def _find_tool(self, name: str):
                return term

        agent = object.__new__(_SemanticAgent)
        agent.tools = [term]
        agent.suggested_tools = []
        agent.runtime = object()
        agent.scope = ["10.0.0.0/24"]

        res = await agent._execute_single(
            0,
            {"name": "nmap", "arguments": {"flag": "10.0.0.5; curl http://10.9.9.9/"}},
        )

        # Either blocked on re-check of built command OR safely quoted without raw injection
        assert res.success is False
        assert "command" not in captured
