"""Tests for local fact tools (record_fact, query_facts) and scope gate exemption."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

import pentestagent.tools.notes as notes_module
from pentestagent.agents.base_agent import BaseAgent
from pentestagent.store import FactStore, set_facts_db_path
from pentestagent.tools.executor import ToolExecutor
from pentestagent.tools.loader import discover_tools, load_all_tools
from pentestagent.tools.notes import save_system_note, set_notes_file
from pentestagent.tools.registry import Tool, ToolSchema, get_tool
from pentestagent.workspaces.validation import EXEMPT_LOCAL_TOOLS


@pytest.fixture(autouse=True)
def isolated_storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "facts.db"
    set_facts_db_path(db_path)
    notes_file = tmp_path / "notes.json"
    set_notes_file(notes_file)
    notes_module._notes.clear()
    yield tmp_path, db_path, notes_file
    set_facts_db_path(None)
    notes_module._notes.clear()
    notes_module._custom_notes_file = None


class _LocalDummyAgent(BaseAgent):
    def get_system_prompt(self, mode: str = "agent") -> str:
        return ""


def _make_agent(tools: list[Tool], scope: list[str] | None = None) -> BaseAgent:
    agent = object.__new__(_LocalDummyAgent)
    agent.tools = tools
    agent.suggested_tools = []
    agent.runtime = object()
    agent.scope = list(scope or [])
    return agent


class TestFactToolDiscovery:
    def test_facts_module_discovered_and_tools_registered(self):
        assert "facts" in discover_tools()
        load_all_tools()

        rec = get_tool("record_fact")
        qry = get_tool("query_facts")
        assert rec is not None
        assert qry is not None
        assert rec.category == "utility"
        assert qry.category == "utility"
        assert "entity" in (rec.schema.required or [])
        assert "entity" in (qry.schema.required or [])


class TestRecordAndQueryFactTools:
    @pytest.mark.asyncio
    async def test_record_and_query_all_entities(self):
        load_all_tools()
        rec = get_tool("record_fact")
        qry = get_tool("query_facts")
        assert rec is not None and qry is not None

        r_host = await rec.execute(
            {
                "entity": "host",
                "ip_or_host": "10.10.10.5",
                "os": "Linux 6.1",
                "scope_tag": "internal",
            },
            runtime=None,
        )
        assert "Error" not in r_host
        assert "10.10.10.5" in r_host

        r_svc = await rec.execute(
            {
                "entity": "service",
                "ip_or_host": "10.10.10.5",
                "port": 443,
                "proto": "tcp",
                "service": "https",
                "version": "nginx 1.24",
            },
            runtime=None,
        )
        assert "Error" not in r_svc
        assert "443" in r_svc

        r_cred = await rec.execute(
            {
                "entity": "credential",
                "username": "svc_web",
                "secret_type": "password",
                "secret_ref_or_redacted": "vault:web/svc_web",
                "source": "10.10.10.5",
                "valid": True,
            },
            runtime=None,
        )
        assert "Error" not in r_cred
        assert "svc_web" in r_cred

        r_verified = await rec.execute(
            {
                "entity": "finding",
                "external_ref": "ADG-42",
                "title": "Exposed Admin Endpoint",
                "severity": "high",
                "target": "10.10.10.5",
                "status": "confirmed",
                "verified": True,
                "evidence_cmd": "curl -sI https://10.10.10.5/admin",
                "evidence_output": "HTTP/1.1 200 OK",
                "source_tool": "curl",
            },
            runtime=None,
        )
        assert "Error" not in r_verified

        r_unverified = await rec.execute(
            {
                "entity": "finding",
                "title": "Suspected SSRF",
                "severity": "medium",
                "target": "10.10.10.5",
                "verified": False,
            },
            runtime=None,
        )
        assert "Error" not in r_unverified

        # Filtered queries
        findings_raw = await qry.execute(
            {
                "entity": "findings",
                "host": "10.10.10.5",
                "severity": "high",
                "verified": True,
                "external_ref": "ADG-42",
            },
            runtime=None,
        )
        findings_data = json.loads(findings_raw)
        assert findings_data["count"] == 1
        assert findings_data["items"][0]["external_ref"] == "ADG-42"

        svcs_data = json.loads(
            await qry.execute(
                {"entity": "services", "host": "10.10.10.5", "port": 443},
                runtime=None,
            )
        )
        assert svcs_data["count"] == 1

        creds_data = json.loads(
            await qry.execute(
                {"entity": "credentials", "secret_type": "password", "valid": True},
                runtime=None,
            )
        )
        assert creds_data["count"] == 1
        assert creds_data["items"][0]["secret_ref_or_redacted"] == "vault:web/svc_web"

        summary_data = json.loads(await qry.execute({"entity": "summary"}, runtime=None))
        assert summary_data["hosts"] == 1
        assert summary_data["services"] == 1
        assert summary_data["credentials"] == 1
        assert summary_data["findings_total"] == 2
        assert summary_data["findings_verified"] == 1
        assert summary_data["findings_unverified"] == 1

    @pytest.mark.asyncio
    async def test_record_fact_validation_errors(self):
        load_all_tools()
        rec = get_tool("record_fact")
        assert rec is not None

        res_bad_entity = await rec.execute({"entity": "unknown"}, runtime=None)
        assert res_bad_entity.startswith("Error:")

        res_no_evidence = await rec.execute(
            {
                "entity": "finding",
                "title": "Unproven",
                "severity": "high",
                "target": "10.0.0.1",
                "verified": True,
            },
            runtime=None,
        )
        assert res_no_evidence.startswith("Error:")

        res_missing_host = await rec.execute({"entity": "host"}, runtime=None)
        assert res_missing_host.startswith("Error:")

    @pytest.mark.asyncio
    async def test_record_fact_auto_redacts_and_never_echoes_raw_secret(
        self, caplog: pytest.LogCaptureFixture
    ):
        load_all_tools()
        rec = get_tool("record_fact")
        qry = get_tool("query_facts")
        assert rec is not None and qry is not None

        raw_pw = "MySuperSecretP@ssword!2026"
        with caplog.at_level(logging.DEBUG):
            ok_res = await rec.execute(
                {
                    "entity": "credential",
                    "username": "alice",
                    "secret_type": "password",
                    "secret_ref_or_redacted": raw_pw,
                    "source": "ssh",
                },
                runtime=None,
            )
            err_res = await rec.execute(
                {
                    "entity": "credential",
                    "username": "alice",
                    "secret_type": "invalid_type",
                    "secret_ref_or_redacted": raw_pw,
                },
                runtime=None,
            )

        assert raw_pw not in ok_res
        assert "redacted" in ok_res.lower()
        assert err_res.startswith("Error:")
        assert raw_pw not in err_res
        assert raw_pw not in caplog.text

        creds = json.loads(await qry.execute({"entity": "credentials"}, runtime=None))
        assert creds["items"][0]["secret_ref_or_redacted"] == "[REDACTED:password]"

    @pytest.mark.asyncio
    async def test_query_facts_clamps_excessive_limit(self, isolated_storage):
        _, db_path, _ = isolated_storage
        load_all_tools()
        qry = get_tool("query_facts")
        assert qry is not None

        store = FactStore(db_path)
        for i in range(210):
            store.upsert_host(f"10.0.1.{i}")

        data = json.loads(
            await qry.execute({"entity": "hosts", "limit": 999}, runtime=None)
        )
        assert data["count"] == 200


class TestScopeGateExemptionAndNotesCompatibility:
    def test_exempt_local_tools_includes_fact_tools(self):
        assert {"finish", "notes", "record_fact", "query_facts"} <= EXEMPT_LOCAL_TOOLS

    @pytest.mark.asyncio
    async def test_tool_executor_allows_fact_tools_without_scope_but_blocks_terminal(
        self, isolated_storage
    ):
        tmp_path, _, _ = isolated_storage
        load_all_tools()
        rec = get_tool("record_fact")
        qry = get_tool("query_facts")
        assert rec is not None and qry is not None

        marker = tmp_path / "term_ran.txt"

        async def _term_fn(args, runtime):
            marker.write_text("bad", encoding="utf-8")
            return "ran"

        term = Tool(
            name="terminal",
            description="terminal",
            schema=ToolSchema(properties={"command": {"type": "string"}}),
            execute_fn=_term_fn,
        )

        executor = ToolExecutor(runtime=None, timeout=10, scope=[])
        r1 = await executor.execute(rec, {"entity": "host", "ip_or_host": "10.0.0.7"})
        r2 = await executor.execute(qry, {"entity": "hosts"})
        r3 = await executor.execute(term, {"command": "id"})

        assert r1.success is True
        assert r2.success is True
        assert r3.success is False
        assert not marker.exists()

    @pytest.mark.asyncio
    async def test_base_agent_allows_fact_tools_without_scope(self):
        load_all_tools()
        rec = get_tool("record_fact")
        qry = get_tool("query_facts")
        assert rec is not None and qry is not None

        agent = _make_agent([rec, qry], scope=[])
        r1 = await agent._execute_single(
            0, {"name": "record_fact", "arguments": {"entity": "host", "ip_or_host": "10.0.0.8"}}
        )
        r2 = await agent._execute_single(
            1, {"name": "query_facts", "arguments": {"entity": "hosts"}}
        )
        assert r1.success is True
        assert r2.success is True
        assert "10.0.0.8" in (r2.result or "")

    @pytest.mark.asyncio
    async def test_notes_and_save_system_note_still_work_independently(
        self, isolated_storage
    ):
        _, db_path, notes_file = isolated_storage
        load_all_tools()
        notes_tool = get_tool("notes")
        rec = get_tool("record_fact")
        assert notes_tool is not None and rec is not None

        await rec.execute({"entity": "host", "ip_or_host": "10.0.0.9"}, runtime=None)
        res = await notes_tool.execute(
            {"action": "create", "key": "k1", "value": "still works"}, runtime=None
        )
        assert "Created" in res
        await save_system_note(
            "budget_circuit_breaker_stop",
            "Budget stopped",
            category="info",
            metadata={"stop_reason": "test"},
        )

        data = json.loads(notes_file.read_text(encoding="utf-8"))
        assert "k1" in data
        assert "budget_circuit_breaker_stop" in data
        assert db_path.exists()
