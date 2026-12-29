"""Unit tests for executive-first CLI Markdown report formatting and redaction."""

from __future__ import annotations

import time

from pentestagent.interface.cli import _render_cli_report


def test_report_orders_facts_before_appendix_excludes_internal_and_redacts():
    facts_md = (
        "## Verified Findings\n\n"
        "### [INFO] DC Identified\n\n"
        "## Unverified Findings / Hypotheses\n\n"
        "## Discovered Hosts & Services\n\n"
        "| Host | OS | Scope | Open Services |\n"
        "|------|----|-------|---------------|\n"
        "| `192.168.128.134` | Windows | in-scope | 88/tcp kerberos-sec |\n"
    )
    tool_log = [
        {
            "ts": "00:10",
            "name": "terminal",
            "command": "nmap -sV -Pn 192.168.128.134",
            "result": "88/tcp open kerberos-sec\nOPENAI_API_KEY=sk-nano-secret999999999\n",
            "exit_code": 0,
        },
        {
            "ts": "00:20",
            "name": "record_fact",
            "command": "",
            "result": "Recorded host #1: 192.168.128.134",
            "exit_code": None,
        },
        {
            "ts": "00:25",
            "name": "notes",
            "command": "",
            "result": "Created note",
            "exit_code": None,
        },
        {
            "ts": "00:30",
            "name": "finish",
            "command": "",
            "result": "All steps complete",
            "exit_code": None,
        },
    ]

    report = _render_cli_report(
        target="192.168.128.134",
        task_msg="Enumerate target",
        start_time=time.time() - 30,
        tool_log=tool_log,
        findings=["## Executive Summary\n\nFound Domain Controller DC-AC."],
        stopped_reason=None,
        total_tokens=12345,
        budget_breaker=None,
        scope=["192.168.128.134", "192.168.128.135"],
        facts_markdown=facts_md,
    )

    assert "# Blackwall Penetration Test Report" in report
    assert report.count("## Executive Summary") == 1
    assert "| **Execution Commands** | 1 |" in report
    assert "| **Tokens** | 12,345 |" in report
    assert "| **Scope** | `192.168.128.134, 192.168.128.135` |" in report

    # Facts must appear before the technical appendix
    idx_verified = report.index("## Verified Findings")
    idx_hosts = report.index("## Discovered Hosts & Services")
    idx_appendix = report.index("## Technical Command Appendix")
    assert idx_verified < idx_appendix
    assert idx_hosts < idx_appendix

    # Collapsible appendix excludes internal tools and redacts secrets
    assert "<details>" in report
    assert "nmap -sV -Pn 192.168.128.134" in report
    assert "record_fact" not in report
    assert "Created note" not in report
    assert "All steps complete" not in report
    assert "sk-nano-secret999999999" not in report
    assert "OPENAI_API_KEY=[REDACTED]" in report


def test_report_demotes_summary_headings_outside_code_fences():
    summary = (
        "# Defensive Posture Summary\n\n"
        "## Host Profiles\n\n"
        "### Details\n\n"
        "```bash\n"
        "# comment inside code block stays untouched\n"
        "nmap -sV 192.168.128.133\n"
        "```\n"
    )
    report = _render_cli_report(
        target="192.168.128.133",
        task_msg="Check headings",
        start_time=time.time() - 5,
        tool_log=[],
        findings=[summary],
        stopped_reason=None,
        total_tokens=10,
        budget_breaker=None,
    )

    assert "\n# Defensive Posture Summary" not in report
    assert "\n## Host Profiles" not in report
    assert "### Defensive Posture Summary" in report
    assert "#### Host Profiles" in report
    assert "##### Details" in report
    assert "# comment inside code block stays untouched" in report


def test_report_strips_duplicate_h3_executive_summary():
    summary = "### Executive Summary\n\nFive hosts assessed across two domains."
    report = _render_cli_report(
        target="192.168.128.133",
        task_msg="Check summary dedup",
        start_time=time.time() - 5,
        tool_log=[],
        findings=[summary],
        stopped_reason=None,
        total_tokens=10,
        budget_breaker=None,
    )

    assert report.count("Executive Summary") == 1
    assert "### Executive Summary" not in report
    assert "Five hosts assessed across two domains." in report
