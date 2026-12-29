"""Tests for structured SQLite facts report separation and redaction (Cycle 3)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import pentestagent.tools.notes as notes_module
from pentestagent.interface.tui import PentestAgentTUI
from pentestagent.store import (
    FactStore,
    render_facts_markdown,
    render_facts_summary_for_prompt,
    set_facts_db_path,
)
from pentestagent.tools.notes import set_notes_file


@pytest.fixture
def isolated_report_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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


def _populate_sample_store(store: FactStore) -> None:
    store.upsert_host("10.10.10.5", os="Linux 6.1", scope_tag="internal")
    store.upsert_service(
        "10.10.10.5", 443, proto="tcp", service="https", version="nginx 1.24"
    )
    store.upsert_credential(
        "svc_web", "password", "vault:web/svc_web", source="10.10.10.5", valid=True
    )
    store.upsert_finding(
        "Verified SQL Injection",
        "critical",
        "10.10.10.5",
        status="confirmed",
        verified=True,
        evidence_cmd="sqlmap -u https://10.10.10.5/item?id=1 --batch",
        evidence_output="V" * 2500,
        source_tool="sqlmap",
        external_ref="ADG-101",
    )
    store.upsert_finding(
        "Unverified SSRF Hypothesis",
        "high",
        "10.10.10.5",
        status="potential",
        verified=False,
    )


class TestRenderFactsMarkdown:
    def test_empty_store_returns_empty_string(self, isolated_report_env):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        assert render_facts_markdown(store) == ""
        assert render_facts_summary_for_prompt(store) == ""

    def test_separates_verified_from_unverified_and_truncates_output(
        self, isolated_report_env
    ):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        _populate_sample_store(store)

        md = render_facts_markdown(store)
        assert "## Verified Findings" in md
        assert "## Unverified Findings / Hypotheses" in md
        assert "## Discovered Hosts & Services" in md
        assert "## Discovered Credentials (Redacted)" in md

        ver_section = md.split("## Verified Findings", 1)[1].split(
            "## Unverified Findings / Hypotheses", 1
        )[0]
        unver_section = md.split("## Unverified Findings / Hypotheses", 1)[1].split(
            "## Discovered Hosts & Services", 1
        )[0]

        assert "Verified SQL Injection" in ver_section
        assert "ADG-101" in ver_section
        assert "sqlmap -u https://10.10.10.5/item?id=1 --batch" in ver_section
        assert "truncated" in ver_section.lower()
        assert "V" * 2100 not in ver_section
        assert "Unverified SSRF Hypothesis" not in ver_section

        assert "Unverified SSRF Hypothesis" in unver_section
        assert "Verified SQL Injection" not in unver_section

        assert "10.10.10.5" in md
        assert "443/tcp" in md
        assert "nginx 1.24" in md
        assert "svc_web" in md
        assert "vault:web/svc_web" in md

    def test_tampered_verified_without_evidence_demoted_to_unverified(
        self, isolated_report_env
    ):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)

        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """
                INSERT INTO findings (
                    external_ref, title, severity, target, status, verified,
                    evidence_cmd, evidence_output, source_tool, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    None,
                    "Tampered Without Proof",
                    "critical",
                    "10.10.10.9",
                    "confirmed",
                    1,
                    None,
                    None,
                    "manual",
                    "2026-12-26T00:00:00+00:00",
                ),
            )
            conn.commit()
        finally:
            conn.close()

        md = render_facts_markdown(store)
        ver_section = md.split("## Verified Findings", 1)[1].split(
            "## Unverified Findings / Hypotheses", 1
        )[0]
        unver_section = md.split("## Unverified Findings / Hypotheses", 1)[1].split(
            "## Discovered Hosts & Services", 1
        )[0]

        assert "Tampered Without Proof" not in ver_section
        assert "Tampered Without Proof" in unver_section

    def test_render_time_redaction_blocks_tampered_plaintext_secrets(
        self, isolated_report_env
    ):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)

        raw_pw = "SuperSecretP@ss123!"
        raw_ntlm = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """
                INSERT INTO credentials (
                    username, secret_type, secret_ref_or_redacted, source, valid, discovered_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("admin", "password", raw_pw, "dc01", 1, "2026-12-26T00:00:00+00:00"),
            )
            conn.execute(
                """
                INSERT INTO credentials (
                    username, secret_type, secret_ref_or_redacted, source, valid, discovered_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("krbtgt", "ntlm", raw_ntlm, "dc01", 1, "2026-12-26T00:00:00+00:00"),
            )
            conn.commit()
        finally:
            conn.close()

        md = render_facts_markdown(store)
        summary = render_facts_summary_for_prompt(store)

        assert raw_pw not in md
        assert raw_ntlm not in md
        assert raw_pw not in summary
        assert raw_ntlm not in summary
        assert "[REDACTED:password]" in md
        assert "[REDACTED:ntlm]" in md


class TestCliAndTuiReportIntegration:
    @pytest.mark.asyncio
    async def test_cli_run_report_includes_structured_facts_without_secrets(
        self, isolated_report_env
    ):
        from pentestagent.interface.cli import run_cli

        tmp_path, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        _populate_sample_store(store)
        store.upsert_credential("root", "password", "LeakMeNow!999", source="ssh")

        report_file = tmp_path / "cli_report.md"

        fake_runtime = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())

        class _FakeAgent:
            def __init__(self, **kwargs):
                pass

            async def agent_loop(self, task_msg: str):
                yield SimpleNamespace(
                    content="Assessment complete.",
                    tool_calls=[],
                    tool_results=[],
                    usage={},
                    metadata={},
                )

        with (
            patch(
                "pentestagent.runtime.runtime.LocalRuntime",
                return_value=fake_runtime,
            ),
            patch(
                "pentestagent.agents.pa_agent.PentestAgentAgent",
                _FakeAgent,
            ),
            patch("pentestagent.llm.LLM", MagicMock()),
            patch("pentestagent.tools.get_all_tools", return_value=[]),
        ):
            await run_cli(
                target="10.10.10.5",
                model="openai/z-ai/glm-5.3-flash-cybersecurity",
                task="verify report",
                report=str(report_file),
                use_docker=False,
                unsafe_local=True,
                facts_db=str(db_path),
            )

        assert report_file.exists()
        content = report_file.read_text(encoding="utf-8")
        assert "## Verified Findings" in content
        assert "## Unverified Findings / Hypotheses" in content
        assert "## Discovered Hosts & Services" in content
        assert "## Discovered Credentials (Redacted)" in content
        assert "LeakMeNow!999" not in content

    @pytest.mark.asyncio
    async def test_tui_report_works_with_facts_only_and_separates_sections(
        self, isolated_report_env
    ):
        tmp_path, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        _populate_sample_store(store)
        store.upsert_credential("ops", "password", "DoNotLeak!888", source="winrm")

        app = PentestAgentTUI(
            target="10.10.10.5",
            model="openai/z-ai/glm-5.3-flash-cybersecurity",
            facts_db=str(db_path),
        )
        captured_messages: list[str] = []

        async def _fake_generate(system_prompt, messages, tools=None, max_tokens=None):
            captured_messages.extend(m["content"] for m in messages)
            return SimpleNamespace(content="# Executive Summary\nMocked summary.")

        app.agent = SimpleNamespace(
            llm=SimpleNamespace(generate=_fake_generate),
            conversation_history=[],
        )
        system_msgs: list[str] = []
        app._add_system = lambda msg: system_msgs.append(msg)  # type: ignore[method-assign]

        # Call underlying coroutine directly (bypass Textual @work runner)
        await PentestAgentTUI._run_report_generation.__wrapped__(app)  # type: ignore[attr-defined]

        reports = list((tmp_path / "loot" / "reports").glob("report_*.md"))
        assert len(reports) == 1
        report_text = reports[0].read_text(encoding="utf-8")

        assert "## Verified Findings" in report_text
        assert "## Unverified Findings / Hypotheses" in report_text
        assert "## Discovered Hosts & Services" in report_text
        assert "## Discovered Credentials (Redacted)" in report_text
        assert "DoNotLeak!888" not in report_text
        assert "DoNotLeak!888" not in "\n".join(captured_messages)
        assert any("Report saved:" in m for m in system_msgs)

    @pytest.mark.asyncio
    async def test_tui_report_preserves_notes_and_shadow_graph_with_facts(
        self, isolated_report_env
    ):
        tmp_path, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        _populate_sample_store(store)
        await notes_module.save_system_note(
            "existing_note", "Preserved note content", category="info"
        )

        app = PentestAgentTUI(
            target="10.10.10.5",
            model="openai/z-ai/glm-5.3-flash-cybersecurity",
            facts_db=str(db_path),
        )
        captured_prompts: list[str] = []

        async def _fake_generate(system_prompt, messages, tools=None, max_tokens=None):
            captured_prompts.extend(m["content"] for m in messages)
            return SimpleNamespace(content="# Executive Summary\nCombined report.")

        app.agent = SimpleNamespace(
            llm=SimpleNamespace(generate=_fake_generate),
            conversation_history=[],
        )
        app._add_system = lambda msg: None  # type: ignore[method-assign]

        await PentestAgentTUI._run_report_generation.__wrapped__(app)  # type: ignore[attr-defined]

        assert any("Preserved note content" in p for p in captured_prompts)
        reports = list((tmp_path / "loot" / "reports").glob("report_*.md"))
        assert len(reports) == 1
        report_text = reports[0].read_text(encoding="utf-8")
        assert "## Verified Findings" in report_text
        assert "## Unverified Findings / Hypotheses" in report_text


class TestReportSummaryAndSorting:
    def test_verified_severity_summary_and_collapsible_info(
        self, isolated_report_env
    ):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        store.upsert_finding(
            "SMB signing disabled",
            "medium",
            "192.168.128.136",
            status="confirmed",
            verified=True,
            evidence_cmd="netexec smb 192.168.128.136",
            evidence_output="signing:False",
        )
        store.upsert_finding(
            "IIS banner disclosure",
            "info",
            "192.168.128.133",
            status="confirmed",
            verified=True,
            evidence_cmd="curl -sI http://192.168.128.133/",
            evidence_output="Server: Microsoft-IIS/10.0",
        )
        store.upsert_finding(
            "RDP NTLM disclosure",
            "info",
            "192.168.128.134",
            status="confirmed",
            verified=True,
            evidence_cmd="nmap --script rdp-ntlm-info -p 3389 192.168.128.134",
            evidence_output="Target_Name: ACADEMY",
        )

        md = render_facts_markdown(store)
        assert (
            "**Summary:** 3 verified (0 Critical · 0 High · 1 Medium · 0 Low · 2 Info)"
            in md
        )
        idx_med = md.index("SMB signing disabled")
        idx_details = md.index("<summary>Informational Findings (2)</summary>")
        idx_info1 = md.index("IIS banner disclosure")
        idx_info2 = md.index("RDP NTLM disclosure")
        assert idx_med < idx_details < idx_info1 < idx_info2
        assert "</details>" in md

    def test_hosts_sorted_by_ip_and_scope_normalized(self, isolated_report_env):
        _, db_path, _ = isolated_report_env
        store = FactStore(db_path)
        store.upsert_host("192.168.128.137", scope_tag="in_scope")
        store.upsert_host("192.168.128.133", scope_tag="dc-vil.ninja.hack")
        store.upsert_host("192.168.128.135", scope_tag="in-scope")
        store.upsert_host("192.168.128.134", scope_tag="dc-ac.academy.ninja.lan")
        store.upsert_host("192.168.128.10", scope_tag="in_scope")

        md = render_facts_markdown(store)
        hosts_section = md.split("## Discovered Hosts & Services", 1)[1].split(
            "## Discovered Credentials (Redacted)", 1
        )[0]
        positions = [
            hosts_section.index("`192.168.128.10`"),
            hosts_section.index("`192.168.128.133`"),
            hosts_section.index("`192.168.128.134`"),
            hosts_section.index("`192.168.128.135`"),
            hosts_section.index("`192.168.128.137`"),
        ]
        assert positions == sorted(positions)
        assert "| in_scope |" not in hosts_section
        assert "| in-scope |" in hosts_section
