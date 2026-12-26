"""Security and STDIO E2E tests for ad-guardian MCP server (Cycle 3).

Covers:
1. Real JSON-RPC 2.0 STDIO subprocess round-trip via MCPManager + StdioTransport
   with Spanish UTF-8 characters and guaranteed disconnect_all() cleanup.
2. Automatic PENTESTAGENT_FACTS_DB propagation from set_facts_db_path() without
   overriding explicit config.env values.
3. Fail-closed scope gate enforcement for all 5 adg_* tools (none in
   EXEMPT_LOCAL_TOOLS; blocked without scope; target validated when scoped).
4. Static AST/source audit confirming zero shell=True, create_subprocess_shell,
   os.system, eval, or exec in mcp_servers/ad_guardian_mcp.py.
"""

from __future__ import annotations

import ast
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pentestagent.mcp.manager import MCPManager
from pentestagent.store import FactStore, render_facts_markdown, set_facts_db_path
from pentestagent.workspaces.validation import (
    EXEMPT_LOCAL_TOOLS,
    ScopeError,
    enforce_scope,
)
from tests.unit.mcp.test_ad_guardian_mcp_core import DOMAIN_SID
from tests.unit.mcp.test_ad_guardian_remediation_and_poc import (
    _setup_audit_with_remediation,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SERVER_SCRIPT = REPO_ROOT / "mcp_servers" / "ad_guardian_mcp.py"
EXPECTED_TOOL_NAMES = {
    "adg_run_audit",
    "adg_list_findings",
    "adg_get_finding",
    "adg_suggest_remediation",
    "adg_attach_poc",
}


def _parse_mcp_text_content(content: Any) -> dict[str, Any]:
    assert isinstance(content, list) and len(content) >= 1
    first = content[0]
    assert isinstance(first, dict) and first.get("type") == "text"
    return json.loads(first["text"])


class TestStdioEndToEndAndFactsPropagation:
    @pytest.mark.asyncio
    async def test_stdio_round_trip_utf8_and_auto_facts_db_propagation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session_db = tmp_path / "session_facts.db"
        stale_db = tmp_path / "stale_env.db"
        set_facts_db_path(session_db)
        monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(stale_db))

        audit_path, _, _ = _setup_audit_with_remediation(
            tmp_path,
            remediate_text=(
                "#Requires -Version 5.1\n"
                "# Remediación de configuración Kerberoasting (español: áéíóú ñ)\n"
                "Write-Host 'Simulación -WhatIf'\n"
            ),
            rollback_text=(
                "#Requires -Version 5.1\n"
                "# Reversión segura (español: áéíóú ñ)\n"
                "Write-Host 'Rollback'\n"
            ),
        )

        config_path = tmp_path / "mcp_servers.json"
        config_path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ad-guardian": {
                            "command": sys.executable,
                            "args": [str(SERVER_SCRIPT)],
                            "env": {"AD_GUARDIAN_WORKDIR": str(tmp_path / "work")},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        manager = MCPManager(config_path=config_path)
        try:
            tools = await manager.connect_all()
            server = manager.get_server("ad-guardian")
            assert server is not None and server.connected
            listed_names = {t["name"] for t in server.tools}
            assert listed_names == EXPECTED_TOOL_NAMES
            assert {t.name for t in tools} == {
                f"mcp_ad-guardian_{name}" for name in EXPECTED_TOOL_NAMES
            }

            # 1. Run audit (load pre-generated audit_result.json)
            run_res = _parse_mcp_text_content(
                await manager.call_tool(
                    "ad-guardian",
                    "adg_run_audit",
                    {"audit_result_path": str(audit_path)},
                )
            )
            assert run_res["risk_score"] == 68
            assert run_res["remediation_dir_available"] is True

            # 2. List findings
            list_res = _parse_mcp_text_content(
                await manager.call_tool("ad-guardian", "adg_list_findings", {})
            )
            assert list_res["count"] == 4

            # 3. Get finding
            obj_id = f"{DOMAIN_SID}-1101"
            get_res = _parse_mcp_text_content(
                await manager.call_tool(
                    "ad-guardian",
                    "adg_get_finding",
                    {"rule_id": "AD-001", "object_id": obj_id},
                )
            )
            assert get_res["total_affected"] == 1
            assert (
                get_res["affected_objects"][0]["external_ref"]
                == f"adg:{DOMAIN_SID}:AD-001:{obj_id}"
            )

            # 4. Suggest remediation (verify Spanish UTF-8 survives Windows STDIO)
            rem_res = _parse_mcp_text_content(
                await manager.call_tool(
                    "ad-guardian",
                    "adg_suggest_remediation",
                    {"rule_id": "AD-001"},
                )
            )
            assert rem_res["execution_performed"] is False
            assert rem_res["requires_human_review"] is True
            assert rem_res["integrity_verified"] is True
            assert "Remediación de configuración Kerberoasting (español: áéíóú ñ)" in rem_res[
                "remediate_script_content"
            ]

            # 5. Attach verified PoC -> must land in session_db, NOT stale_db
            attach_res = _parse_mcp_text_content(
                await manager.call_tool(
                    "ad-guardian",
                    "adg_attach_poc",
                    {
                        "action": "attach",
                        "rule_id": "AD-001",
                        "object_id": obj_id,
                        "target": "dc01.corp.local",
                        "verified": True,
                        "evidence_cmd": "GetUserSPNs corp.local/reader -dc-ip 10.10.0.10",
                        "evidence_output": "SPN confirmada: MSSQLSvc/sql01.corp.local:1433",
                    },
                )
            )
            assert attach_res["finding"]["verified"] is True

            assert session_db.exists()
            assert not stale_db.exists()
            store = FactStore(session_db)
            md = render_facts_markdown(store)
            assert "## Verified Findings" in md
            assert f"adg:{DOMAIN_SID}:AD-001:{obj_id}" in md
            assert "ad-guardian" in md
        finally:
            await manager.disconnect_all()
            set_facts_db_path(None)

    @pytest.mark.asyncio
    async def test_explicit_config_env_facts_db_is_not_overwritten(
        self, tmp_path: Path
    ) -> None:
        session_db = tmp_path / "session_facts.db"
        override_db = tmp_path / "override_facts.db"
        set_facts_db_path(session_db)

        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        config_path = tmp_path / "mcp_servers.json"
        config_path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ad-guardian": {
                            "command": sys.executable,
                            "args": [str(SERVER_SCRIPT)],
                            "env": {
                                "PENTESTAGENT_FACTS_DB": str(override_db),
                                "AD_GUARDIAN_WORKDIR": str(tmp_path / "work"),
                            },
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        manager = MCPManager(config_path=config_path)
        try:
            await manager.connect_all()
            await manager.call_tool(
                "ad-guardian",
                "adg_run_audit",
                {"audit_result_path": str(audit_path)},
            )
            await manager.call_tool(
                "ad-guardian",
                "adg_attach_poc",
                {
                    "action": "attach",
                    "rule_id": "AD-007",
                    "verified": True,
                    "evidence_cmd": "ldapsearch MAQ",
                    "evidence_output": "ms-DS-MachineAccountQuota: 10",
                },
            )
            assert override_db.exists()
            assert not session_db.exists()
            rows = FactStore(override_db).query_findings(
                external_ref=f"adg:{DOMAIN_SID}:AD-007"
            )
            assert len(rows) == 1
        finally:
            await manager.disconnect_all()
            set_facts_db_path(None)


class TestScopeGateEnforcement:
    def test_no_ad_guardian_tool_is_exempt(self) -> None:
        for name in EXPECTED_TOOL_NAMES:
            assert name not in EXEMPT_LOCAL_TOOLS
            assert f"mcp_ad-guardian_{name}" not in EXEMPT_LOCAL_TOOLS

    @pytest.mark.parametrize("tool_name", sorted(EXPECTED_TOOL_NAMES))
    def test_all_five_tools_fail_closed_without_scope(self, tool_name: str) -> None:
        prefixed = f"mcp_ad-guardian_{tool_name}"
        with pytest.raises(ScopeError):
            enforce_scope(prefixed, {}, explicit_scope=[])

    def test_scoped_enforcement_blocks_out_of_scope_targets(self) -> None:
        scope = ["10.10.0.10", "dc01.corp.local"]

        # Live audit out-of-scope target blocked
        with pytest.raises(ScopeError):
            enforce_scope(
                "mcp_ad-guardian_adg_run_audit",
                {"target": "dc02.evil.local"},
                explicit_scope=scope,
            )

        # Live audit in-scope target allowed
        decision = enforce_scope(
            "mcp_ad-guardian_adg_run_audit",
            {"target": "dc01.corp.local"},
            explicit_scope=scope,
        )
        assert decision.allowed is True
        assert decision.exempt is False

        # Offline calls without target allowed when valid scope exists
        assert (
            enforce_scope(
                "mcp_ad-guardian_adg_run_audit",
                {"audit_result_path": "audit_result.json"},
                explicit_scope=scope,
            ).allowed
            is True
        )
        assert (
            enforce_scope(
                "mcp_ad-guardian_adg_list_findings",
                {},
                explicit_scope=scope,
            ).allowed
            is True
        )

        # Attach PoC with out-of-scope target blocked
        with pytest.raises(ScopeError):
            enforce_scope(
                "mcp_ad-guardian_adg_attach_poc",
                {"action": "attach", "rule_id": "AD-001", "target": "8.8.8.8"},
                explicit_scope=scope,
            )


class TestStaticSecurityAudit:
    def test_no_unsafe_exec_primitives_in_mcp_server(self) -> None:
        source = SERVER_SCRIPT.read_text(encoding="utf-8")
        assert "shell=True" not in source
        assert "create_subprocess_shell" not in source
        assert "os.system" not in source

        tree = ast.parse(source, filename=str(SERVER_SCRIPT))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                    raise AssertionError(f"Forbidden call to {node.func.id} at line {node.lineno}")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        raise AssertionError(f"Forbidden shell=True at line {node.lineno}")


class TestStdioTransportOverrunAndPackaging:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "exc",
        [
            asyncio.LimitOverrunError("Separator is not found, and chunk exceed the limit", 1024),
            ValueError("Separator is not found, and chunk exceed the limit"),
        ],
    )
    async def test_stdio_transport_send_wraps_overrun_errors_cleanly(
        self, exc: Exception
    ) -> None:
        from unittest.mock import AsyncMock, MagicMock

        from pentestagent.mcp.transport import StdioTransport

        transport = StdioTransport(command="dummy", args=[], env={})
        fake_stdin = MagicMock()
        fake_stdin.write = MagicMock()
        fake_stdin.drain = AsyncMock()
        fake_stdout = MagicMock()
        fake_stdout.readline = AsyncMock(side_effect=exc)
        transport.process = MagicMock(stdin=fake_stdin, stdout=fake_stdout)

        with pytest.raises(RuntimeError, match="buffer limit"):
            await transport.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    def test_pyproject_packages_mcp_servers_and_entry_point_without_new_deps(self) -> None:
        import tomllib

        repo_root = Path(__file__).resolve().parent.parent.parent
        data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))

        scripts = data["project"]["scripts"]
        assert (
            scripts.get("blackwall-ad-guardian-mcp")
            == "mcp_servers.ad_guardian_mcp:main"
        )

        wheel_pkgs = data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
        assert "pentestagent" in wheel_pkgs
        assert "mcp_servers" in wheel_pkgs

        sdist_inc = data["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
        assert "mcp_servers/**" in sdist_inc

        # Must not add any new runtime dependencies beyond a24cf37 baseline
        assert len(data["project"]["dependencies"]) == 22
